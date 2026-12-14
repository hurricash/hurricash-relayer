use super::Worker;
use crate::{
    chain::{self, Core, Directory},
    http_client, key, wire,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, UnparsedPublicKey},
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval, sleep},
};
use url::Url;

#[derive(Default)]
struct Observed {
    checked: Option<Instant>,
    signature: String,
    reason: Option<&'static str>,
}

#[derive(Default)]
pub(super) struct Health(Mutex<Observed>);

impl Observed {
    fn ready(&self) -> bool {
        self.reason.is_none()
            && self
                .checked
                .is_some_and(|v| v.elapsed() < Duration::from_secs(110))
    }
}

fn health_message(core: &Core, nonce: &str) -> String {
    format!(
        "HURRI/health/1/{}/{}/{}/{}",
        core.rpc.genesis(),
        core.record,
        core.signer.address(),
        nonce
    )
}

impl Health {
    pub(super) fn ready(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).ready()
    }

    fn unavailable(&self, reason: &'static str) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.reason != Some(reason) {
            eprintln!("Worker unavailable ({reason}).");
        }
        *state = Observed {
            reason: Some(reason),
            ..Default::default()
        };
    }

    pub(super) fn response(&self, worker: &Worker, nonce: Option<&str>) -> (u16, Value) {
        if let Some(s) = nonce
            && !super::is_hex(s, 32)
        {
            return (400, json!({"error":"Invalid challenge."}));
        }
        let c = &worker.core;
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let available = state.ready();
        let mut body = json!({"worker":c.signer.address(),"record":c.record,"genesis":c.rpc.genesis(),
            "available":available,"heartbeatSignature":state.signature});
        if let Some(classic) = &worker.classic {
            body["classic"] = classic.release();
        }
        if let Some(reason) = state.reason {
            body["reason"] = json!(reason);
        }
        if c.on_demand {
            body["liveness"] = json!("on-demand");
        }
        if let Some(n) = nonce {
            let msg = health_message(c, n);
            body["challenge"] = json!(n);
            body["signature"] = json!(STANDARD.encode(c.signer.sign(msg.as_bytes())));
            if c.on_demand {
                // The additional signature covers readiness as well as the nonce.
                // A reply from a periodic worker cannot be used to claim this mode.
                let payload = format!(
                    "HURRI/availability/2/{}/{}/{}/{}/on-demand/{}",
                    c.rpc.genesis(),
                    c.record,
                    c.signer.address(),
                    n,
                    u8::from(available)
                );
                body["availabilitySignature"] =
                    json!(STANDARD.encode(c.signer.sign(payload.as_bytes())));
            }
        }
        (
            if nonce.is_some() || available {
                200
            } else {
                503
            },
            body,
        )
    }
}

pub(super) fn registration(core: &Core, d: &Directory) -> Result<()> {
    ensure!(
        d.staked
            && d.worker == core.signer.address()
            && d.record == core.record
            && d.genesis == core.rpc.genesis()
            && Url::parse(&d.endpoint)? == Url::parse(&core.endpoint)?,
        "Operator registration unavailable."
    );
    Ok(())
}

async fn challenge(core: &Core, client: &reqwest::Client, url: &Url) -> Result<()> {
    let mut random = [0u8; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| anyhow::anyhow!("Randomness unavailable."))?;
    let nonce = hex::encode(random);
    let mut link = url.clone();
    link.query_pairs_mut().append_pair("challenge", &nonce);
    let mut res = client
        .get(link)
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Endpoint unavailable."))?;
    ensure!(res.status().is_success(), "Challenge rejected.");
    let mut data = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("Invalid challenge response."))?
    {
        ensure!(
            data.len() + chunk.len() <= 8192,
            "Challenge response oversized."
        );
        data.extend_from_slice(&chunk);
    }
    let body: Value = serde_json::from_slice(&data)?;
    ensure!(
        body["worker"] == core.signer.address()
            && body["genesis"] == core.rpc.genesis()
            && body["record"] == core.record
            && body["challenge"] == nonce,
        "Wrong worker challenge."
    );
    let signature = STANDARD.decode(
        body["signature"]
            .as_str()
            .context("Missing challenge signature.")?,
    )?;
    UnparsedPublicKey::new(&ED25519, key(core.signer.address())?)
        .verify(health_message(core, &nonce).as_bytes(), &signature)
        .map_err(|_| anyhow::anyhow!("Invalid endpoint signature."))?;
    Ok(())
}

async fn send_heartbeat(c: &Core, d: &Directory) -> Result<String> {
    ensure!(!c.on_demand, "Periodic heartbeats disabled.");
    let head = chain::head(&c.rpc).await?;
    let mut wire = wire::legacy(
        c.signer.address(),
        &head.blockhash,
        &[c.heartbeat(d, head.slot)],
    )?;
    c.signer.sign_wire(&mut wire)?;
    let sig = chain::submit(&c.rpc, &wire).await?;
    for _ in 0..120 {
        let result = chain::receipt(&c.rpc, &sig).await?;
        if result["state"] == "finalized" {
            return Ok(sig);
        }
        ensure!(result["state"] != "failed", "Heartbeat rejected.");
        sleep(Duration::from_millis(500)).await;
    }
    anyhow::bail!("Heartbeat finality timed out.")
}

// Only the periodic legacy path can submit a transaction here. Signed health
// challenges and the Classic on-demand path never enqueue or pay for one.
async fn check(worker: &Worker, client: &reqwest::Client, url: &Url) -> Result<()> {
    let c = &worker.core;
    challenge(c, client, url).await?;
    let (directory, balance) = tokio::try_join!(
        c.directory(),
        c.rpc.call(
            "getBalance",
            json!([
        c.signer.address(),{"commitment":"confirmed"}])
        )
    )?;
    if registration(c, &directory).is_err() {
        worker.health.unavailable("registration_unavailable");
        return Ok(());
    }
    let live = balance["value"].as_u64().context("Missing balance.")?;
    let minimum = directory
        .reserve
        .checked_add(5000)
        .context("Invalid worker reserve.")?;
    if live.min(directory.balance) < minimum {
        worker.health.unavailable("operating_balance_low");
        return Ok(());
    }
    let signature = if c.on_demand {
        String::new()
    } else {
        send_heartbeat(c, &directory).await?
    };
    {
        let mut status = worker.health.0.lock().unwrap_or_else(|e| e.into_inner());
        if c.on_demand && !status.ready() {
            println!("Worker ready for on-demand payouts.");
        }
        if !c.on_demand {
            println!("Heartbeat finalized {signature}");
        }
        *status = Observed {
            checked: Some(Instant::now()),
            signature,
            reason: None,
        };
    }
    worker.archive.expire();
    Ok(())
}

pub(super) async fn run(
    worker: Arc<Worker>,
    url: Url,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let client = if worker.core.rpc.is_local()
        && super::flag("HC_QUALIFY_WITHDRAWALS")
        && matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        && let Some(ca) = super::optional("HC_QUALIFICATION_CA")
    {
        let ca = reqwest::Certificate::from_pem(&tokio::fs::read(ca).await?)?;
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .add_root_certificate(ca)
            .build()?
    } else {
        http_client()?
    };
    let mut timer = interval(Duration::from_secs(30));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! { _=stop.changed()=>return Ok(()), _=timer.tick()=>() }
        let started = Instant::now();
        if check(&worker, &client, &url).await.is_err() {
            eprintln!("Endpoint or registry check deferred.");
        }
        if started.elapsed() >= Duration::from_secs(30) {
            timer.reset();
        }
        if *stop.borrow() {
            return Ok(());
        }
    }
}
