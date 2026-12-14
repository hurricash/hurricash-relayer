//! The sponsored v1 workflow is confined to networks that explicitly enable it.
//! A single durable job owns the temporary verifier accounts until cleanup.
use crate::{
    chain::{self, Core, Quote},
    journal, prepared,
    staged::{self, Hooks, Journal, Limits, Source},
    transport, wire,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::{fs, sync::Semaphore, time::sleep};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub job: String,
    pub id: String,
    pub recipient: String,
    pub expiry: u64,
    pub terms: Quote,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    signature: String,
    last_valid_block_height: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    wire: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Status {
    job: String,
    state: String,
    phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Job {
    request: Request,
    progress: Journal,
    status: Status,
    quote: staged::Quote,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt: Option<Attempt>,
}

pub struct Sponsor {
    core: Core,
    directory: PathBuf,
    active: Mutex<Option<Status>>,
    admission: Semaphore,
    v1: bool,
}

fn intent(packet: &[u8]) -> Result<String> {
    Ok(hex::encode(Sha256::digest(
        packet.get(..240).context("Missing statement.")?,
    )))
}

pub fn job_id(request: &Request, packet: &[u8]) -> String {
    let t = &request.terms;
    let prefix = format!(
        "HURRI/job/1/{}/{}/{}/{}/{}/",
        t.genesis, t.relayer, request.id, request.recipient, request.expiry
    );
    hex::encode(
        Sha256::new()
            .chain_update(prefix)
            .chain_update(packet)
            .finalize(),
    )
}

fn estimate(terms: &Quote, quote: &staged::Quote, occupied: bool) -> Value {
    let reason = if occupied {
        Some("busy")
    } else if !quote.affordable {
        Some("fee-budget")
    } else if !quote.sufficient_balance {
        Some("insufficient-balance")
    } else if !quote.sufficient_time {
        Some("expiry-too-soon")
    } else {
        None
    };
    let needed =
        u128::from(quote.total_rent) + u128::from(quote.irreversible) + u128::from(quote.reserve);
    json!({"worker":terms.worker,"feeLamports":terms.fee_lamports.to_string(),"feeBps":terms.fee_bps,
        "uploadTransport":quote.transport,"refundableRentLamports":quote.total_rent.to_string(),
        "networkFeeAllowanceLamports":quote.fees.to_string(),"irreversibleAllowanceLamports":quote.irreversible.to_string(),
        "minimumBalanceLamports":needed.to_string(),"minimumSlots":quote.workload.minimum_slots,"eligible":reason.is_none(),"reason":reason})
}

impl Sponsor {
    pub async fn open(core: Core, dir: &Path, v1: bool) -> Result<Arc<Self>> {
        ensure!(prepared::enabled(&core), "Sponsorship is disabled.");
        journal::private_directory(&dir.join("outcomes"))?;
        let sponsor = Arc::new(Self {
            core,
            directory: dir.to_owned(),
            active: Mutex::new(None),
            admission: Semaphore::new(1),
            v1,
        });
        if fs::try_exists(sponsor.path()).await? {
            let (job, _) = sponsor.load().await?;
            *sponsor.state() = Some(job.status);
        }
        Ok(sponsor)
    }

    pub fn resume(self: &Arc<Self>) {
        if self.state().is_some() {
            self.launch();
        }
    }
    fn state(&self) -> MutexGuard<'_, Option<Status>> {
        self.active.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn path(&self) -> PathBuf {
        self.directory.join("active.json")
    }
    fn packet_path(&self) -> PathBuf {
        self.directory.join("public-proof.bin")
    }
    fn outcome(&self, key: &str) -> PathBuf {
        self.directory.join("outcomes").join(key)
    }

    async fn save(&self, job: &Job) -> Result<()> {
        journal::persist(&self.path(), &serde_json::to_vec(job)?).await?;
        *self.state() = Some(job.status.clone());
        Ok(())
    }

    async fn load(&self) -> Result<(Job, Vec<u8>)> {
        let job: Job = serde_json::from_slice(&fs::read(self.path()).await?)?;
        let packet = fs::read(self.packet_path()).await?;
        let r = &job.request;
        ensure!(
            (241..=staged::MAX_PACKET).contains(&packet.len())
                && r.job == job_id(r, &packet)
                && r.job == job.status.job
                && r.terms.genesis == self.core.rpc.genesis()
                && r.terms.worker == self.core.signer.address()
                && r.terms.relayer == self.core.record
                && r.expiry <= chain::MAX_SAFE
                && job.quote.workload.signatures > 0,
            "Stored public proof does not match the request."
        );
        crate::key(&r.recipient)?;
        chain::amount(&r.id)?;
        Ok((job, packet))
    }

    pub async fn status(&self, id: &str) -> Result<Option<Value>> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Ok(None);
        }
        if let Some(s) = self.state().as_ref().filter(|s| s.job == id) {
            return Ok(Some(json!(s)));
        }
        let p = self.outcome(&format!("job-{id}"));
        if !fs::try_exists(&p).await? {
            return Ok(None);
        }
        let status: Status = serde_json::from_slice(&fs::read(p).await?)?;
        ensure!(status.job == id, "Invalid sponsored status.");
        Ok(Some(json!(status)))
    }

    fn limits(&self, fee: u64, expiry: u64, slot: u64, reserve: u64) -> Limits {
        Limits {
            cap: self.core.cap,
            subsidy: self.core.subsidy,
            fee,
            reserve,
            expiry,
            slot,
        }
    }

    pub async fn estimate(&self, id: &str, length: usize, expiry: u64) -> Result<Value> {
        ensure!(
            (241..=staged::MAX_PACKET).contains(&length) && (1..=chain::MAX_SAFE).contains(&expiry),
            "Invalid quote dimensions."
        );
        let core = &self.core;
        let (head, directory) = tokio::try_join!(chain::head(&core.rpc), core.directory())?;
        let terms = directory.quote(id)?;
        ensure!(
            terms.worker == core.signer.address()
                && terms.endpoint.trim_end_matches('/') == core.endpoint.trim_end_matches('/'),
            "Relayer terms changed."
        );
        let source = Source {
            rpc: &core.rpc,
            worker: &core.signer,
            blockhash: &head.blockhash,
            job: "estimate",
            packet: &[],
            limits: self.limits(terms.fee_lamports, expiry, head.slot, directory.reserve),
            try_v1: self.v1,
        };
        let q = source.quote(length, true).await?;
        Ok(estimate(
            &terms,
            &q,
            self.state().is_some() || self.admission.available_permits() == 0,
        ))
    }

    pub async fn admit(self: &Arc<Self>, request: Request, packet: &[u8]) -> Result<Value> {
        const BUSY: &str = "The worker is processing another sponsored withdrawal.";
        let _permit = self.admission.try_acquire().context(BUSY)?;
        if let Some(status) = self.state().as_ref() {
            ensure!(status.job == request.job, BUSY);
            return Ok(json!(status));
        }
        ensure!(
            request.job == job_id(&request, packet),
            "Mismatched sponsored request."
        );
        let prior = self.outcome(&format!("intent-{}", intent(packet)?));
        if fs::try_exists(&prior).await? {
            let previous: Status = serde_json::from_slice(&fs::read(prior).await?)?;
            ensure!(
                previous.state != "finalized",
                "This withdrawal already settled."
            );
            anyhow::bail!(
                "This authorization has already incurred verification expenses. Generate a fresh proof with a new expiry."
            );
        }
        let core = &self.core;
        let (head, directory) = tokio::try_join!(chain::head(&core.rpc), core.directory())?;
        let terms = directory.quote(&request.id)?;
        ensure!(
            terms == request.terms && terms.worker == core.signer.address(),
            "Relayer terms changed."
        );
        let source = Source {
            rpc: &core.rpc,
            worker: &core.signer,
            blockhash: &head.blockhash,
            job: &request.job,
            packet,
            limits: self.limits(
                terms.fee_lamports,
                request.expiry,
                head.slot,
                directory.reserve,
            ),
            try_v1: self.v1,
        };
        let quote = source.quote(packet.len(), false).await?;
        ensure!(
            quote.affordable,
            "The pool fee and worker subsidy cannot cover the quoted transaction costs."
        );
        ensure!(
            quote.sufficient_balance,
            "The worker balance cannot cover refundable rent, fees and its operating reserve."
        );
        ensure!(
            quote.sufficient_time,
            "The proof expires too soon for sponsored verification; allow at least {} slots.",
            quote.workload.minimum_slots
        );
        let status = Status {
            job: request.job.clone(),
            phase: "accepted".into(),
            state: "verifying".into(),
            session: None,
            signature: None,
            reason: None,
        };
        let job = Job {
            request,
            progress: Journal::default(),
            status,
            quote,
            attempt: None,
        };
        journal::persist(&self.packet_path(), packet).await?;
        self.save(&job).await?;
        self.launch();
        Ok(json!(job.status))
    }

    fn launch(self: &Arc<Self>) {
        let sponsor = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match sponsor.step().await {
                    Ok(true) => break,
                    Ok(false) => sleep(Duration::from_millis(1000)).await,
                    Err(_) => {
                        eprintln!("Sponsored withdrawal paused. Retrying the persisted state.");
                        sleep(Duration::from_millis(2500)).await;
                    }
                }
            }
        });
    }

    async fn step(&self) -> Result<bool> {
        let (mut job, packet) = self.load().await?;
        let core = &self.core;
        let req = job.request.clone();
        let head = chain::head(&core.rpc).await?;
        let q = job.quote.clone();
        if !job.progress.cleanup
            && job.attempt.is_none()
            && (!prepared::enabled(core)
                || q.irreversible > core.cap
                || q.irreversible > req.terms.fee_lamports.saturating_add(core.subsidy))
        {
            job.status.state = "stopped".into();
            job.status.reason = Some("Worker settlement authorization changed.".into());
            job.progress.cleanup = true;
            self.save(&job).await?;
        }
        let source = Source {
            rpc: &core.rpc,
            worker: &core.signer,
            blockhash: &head.blockhash,
            job: &req.job,
            packet: &packet,
            limits: self.limits(req.terms.fee_lamports, req.expiry, head.slot, 0),
            try_v1: q.transport == "v1",
        };
        let nullifier = &packet[96..144];
        let root = &packet[192..240];
        if !job.progress.cleanup {
            if let Some(spent) = prepared::payout_receipt(&core.rpc, &req.id, nullifier).await? {
                let settled = spent["kind"] == "payout"
                    && spent["recipient"] == req.recipient
                    && spent["feeRecipient"] == core.signer.address()
                    && spent["feeLamports"].as_str()
                        == Some(req.terms.fee_lamports.to_string().as_str())
                    && spent["expirySlot"].as_str() == Some(req.expiry.to_string().as_str())
                    && spent["root"] == hex::encode(root);
                job.status.state = if settled { "finalized" } else { "stopped" }.into();
                job.progress.cleanup = true;
                self.save(&job).await?;
            } else if let Some(a) = &job.attempt {
                let (receipt, height) = tokio::try_join!(
                    chain::receipt(&core.rpc, &a.signature),
                    core.rpc
                        .call("getBlockHeight", json!([{"commitment":"finalized"}]))
                )?;
                let failed = receipt["state"] == "failed";
                if failed
                    || (chain::number(&height)? > a.last_valid_block_height
                        && receipt["state"] != "finalized")
                {
                    job.status.state = "stopped".into();
                    job.status.reason = Some(
                        if failed {
                            "Payout transaction failed."
                        } else {
                            "Payout transaction expired."
                        }
                        .into(),
                    );
                    job.progress.cleanup = true;
                    self.save(&job).await?;
                } else {
                    if let Some(encoded) = &a.wire
                        && receipt["state"] != "finalized"
                    {
                        let bytes = STANDARD.decode(encoded)?;
                        ensure!(
                            wire::signature(&bytes)? == a.signature,
                            "Unexpected payout signature."
                        );
                        let _=core.rpc.call("sendTransaction",json!([encoded,{"encoding":"base64","skipPreflight":true,"maxRetries":0}])).await;
                    }
                    return Ok(false);
                }
            } else {
                if let Err(e) = self.verify_and_pay(&source, &mut job, &q).await {
                    let message = e.to_string();
                    if job.attempt.is_some()
                        || job.progress.expense.pending.is_some()
                        || transport::retry_after(&e).is_some()
                        || ["rpc ", "network", "unavailable", "timeout", "aborted"]
                            .iter()
                            .any(|s| message.to_ascii_lowercase().contains(s))
                    {
                        return Err(e);
                    }
                    job.status.state = if message.contains("expired") {
                        "expired"
                    } else {
                        "stopped"
                    }
                    .into();
                    job.status.reason = Some(if message.len() < 180 && !message.contains('/') {
                        message
                    } else {
                        "Verification did not complete.".into()
                    });
                    job.progress.cleanup = true;
                    self.save(&job).await?;
                }
                if !job.progress.cleanup {
                    return Ok(false);
                }
            }
        }
        let mut progress = job.progress.clone();
        let mut hooks = Updates {
            owner: self,
            job: &mut job,
            root,
        };
        source.verify(&q, &mut progress, &mut hooks).await?;
        job.status.phase = "rent_reclaimed".into();
        let bytes = serde_json::to_vec(&job.status)?;
        journal::persist(&self.outcome(&format!("job-{}", req.job)), &bytes).await?;
        journal::persist(
            &self.outcome(&format!("intent-{}", intent(&packet)?)),
            &bytes,
        )
        .await?;
        journal::remove(&self.path()).await?;
        journal::remove(&self.packet_path()).await?;
        *self.state() = None;
        Ok(true)
    }

    async fn verify_and_pay(
        &self,
        source: &Source<'_>,
        job: &mut Job,
        q: &staged::Quote,
    ) -> Result<()> {
        let core = &self.core;
        let root = &source.packet[192..240];
        let mut progress = job.progress.clone();
        let mut hooks = Updates {
            owner: self,
            job,
            root,
        };
        let target = source
            .verify(q, &mut progress, &mut hooks)
            .await?
            .context("Verification stopped before acceptance.")?;
        job.progress = progress;
        job.status.session = Some(target.session.clone());
        let req = &job.request;
        let point = prepared::checkpoint(&core.rpc, &req.id, root).await?;
        let remaining = (|| {
            let sequence = q
                .irreversible
                .checked_sub(q.fees)?
                .checked_sub(q.receipt_rent)?;
            let cleanup = (q.fees / q.workload.signatures).checked_mul(8)?;
            let total = job
                .progress
                .expense
                .spent
                .checked_add(sequence)?
                .checked_add(cleanup)?;
            core.cap
                .min(req.terms.fee_lamports.checked_add(core.subsidy)?)
                .checked_sub(total)
        })()
        .context("Worker fee budget exhausted.")?;
        let payout = prepared::Request {
            core,
            id: &req.id,
            terms: &req.terms,
            buffer: &target.buffer,
            session: Some(&target.session),
            packet: source.packet,
            recipient: &req.recipient,
            expiry: req.expiry,
            point: &point,
            cap: remaining,
        };
        let prepared::Prepared::Signed {
            wire,
            signature,
            last_valid_block_height,
            fee,
        } = prepared::build(payout, None).await?
        else {
            anyhow::bail!("Unexpected rent ticket.")
        };
        job.attempt = Some(Attempt {
            signature: signature.clone(),
            last_valid_block_height,
            wire: Some(STANDARD.encode(&wire)),
        });
        job.progress.expense.spent = job
            .progress
            .expense
            .spent
            .checked_add(fee)
            .context("Fee overflow.")?;
        job.status.state = "submitted".into();
        job.status.signature = Some(signature);
        self.save(job).await?;
        let _ = chain::submit(&core.rpc, &wire).await;
        Ok(())
    }
}

struct Updates<'a> {
    owner: &'a Sponsor,
    job: &'a mut Job,
    root: &'a [u8],
}

impl Hooks for Updates<'_> {
    async fn save(&mut self, progress: &Journal) -> Result<()> {
        self.job.progress = progress.clone();
        self.owner.save(self.job).await
    }
    async fn check(&mut self) -> Result<()> {
        let core = &self.owner.core;
        let req = &self.job.request;
        let q = &self.job.quote;
        let (head, dir, balance) = tokio::try_join!(
            chain::head(&core.rpc),
            core.directory(),
            core.rpc.call(
                "getBalance",
                json!([core.signer.address(),{"commitment":"confirmed"}])
            )
        )?;
        let reserve = dir
            .reserve
            .checked_add(
                (q.fees / q.workload.signatures)
                    .checked_mul(9)
                    .context("Invalid allowance.")?,
            )
            .context("Invalid reserve.")?;
        ensure!(
            balance["value"].as_u64().is_some_and(|v| v >= reserve),
            "Worker reserve no longer covers the withdrawal."
        );
        ensure!(head.slot < req.expiry, "Withdrawal expired.");
        ensure!(dir.quote(&req.id)? == req.terms, "Relayer terms changed.");
        prepared::checkpoint(&core.rpc, &req.id, self.root).await?;
        Ok(())
    }
    fn notify(&mut self, phase: &str) {
        self.job.status.phase = phase.into();
        *self.owner.state() = Some(self.job.status.clone());
    }
}
