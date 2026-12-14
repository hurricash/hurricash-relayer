//! HTTP worker for a single registered operator. Production services bind to loopback.
mod archive;
mod health;
mod legacy;

use crate::{
    DEVNET, MAINNET, chain::Core, classic::Classic, http, journal, key, sponsor::Sponsor,
    transport::Rpc, wire::Signer,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use legacy::Pending;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
};
use tokio_rustls::TlsAcceptor;
use url::Url;
use zeroize::Zeroizing;

fn optional(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}
fn required(name: &str) -> Result<String> {
    optional(name).with_context(|| format!("Missing {name}"))
}
fn flag(name: &str) -> bool {
    optional(name).as_deref() == Some("1")
}

fn on_demand(genesis: &str, setting: Option<&str>) -> Result<bool> {
    match (genesis, setting) {
        (_, Some("1")) | (MAINNET, None) => Ok(true),
        (MAINNET, _) => anyhow::bail!("Mainnet requires on-demand liveness."),
        (_, None | Some("0")) => Ok(false),
        _ => anyhow::bail!("Invalid HC_CLASSIC_ON_DEMAND."),
    }
}
fn limit(name: &str) -> Result<u64> {
    let v = optional(name).unwrap_or_else(|| "0".into());
    ensure!(
        v.len() <= 16 && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0')),
        "Invalid {name}."
    );
    Ok(v.parse()?)
}
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

struct Worker {
    core: Core,
    classic: Option<Classic>,
    sponsor: Option<Arc<Sponsor>>,
    health: health::Health,
    origin: HeaderValue,
    archive: archive::Archive,
    active: Arc<Semaphore>,
    pending: Arc<Mutex<Option<Pending>>>,
    pending_file: Option<PathBuf>,
    ticket_key: Zeroizing<[u8; 32]>,
}

pub struct Service {
    worker: Arc<Worker>,
    bind: SocketAddr,
    tls: Option<TlsAcceptor>,
    health_url: Url,
}

impl Service {
    pub async fn load() -> Result<Self> {
        let genesis = required("HC_GENESIS")?;
        let record = required("HC_RELAYER_RECORD")?;
        key(&genesis)?;
        key(&record)?;
        let public = Url::parse(&required("HC_PUBLIC_ENDPOINT")?)
            .map_err(|_| anyhow::anyhow!("Invalid endpoint."))?;
        ensure!(
            public.scheme() == "https"
                && public.username().is_empty()
                && public.password().is_none()
                && public.fragment().is_none()
                && public.query().is_none(),
            "HC_PUBLIC_ENDPOINT must be an HTTPS URL."
        );
        let rpc = Rpc::from_env(&genesis)?;
        let fixture = flag("HC_QUALIFY_WITHDRAWALS")
            && rpc.is_local()
            && !matches!(
                genesis.as_str(),
                MAINNET | DEVNET | "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"
            );
        let core = Core {
            rpc,
            signer: Signer::load(Path::new(&required("HC_WORKER_KEYPAIR")?))?,
            record,
            endpoint: public.as_str().to_owned(),
            cap: limit("HC_WITHDRAWAL_CAP_LAMPORTS")?,
            subsidy: limit("HC_WITHDRAWAL_SUBSIDY_LAMPORTS")?,
            on_demand: on_demand(&genesis, optional("HC_CLASSIC_ON_DEMAND").as_deref())?,
        };
        let release = optional("HC_CLASSIC_RELEASE");
        let classic_dir = optional("HC_CLASSIC_STATE_DIR").map(PathBuf::from);
        let sponsor_dir = optional("HC_SPONSOR_STATE_DIR").map(PathBuf::from);
        let prepared_dir = optional("HC_PREPARED_STATE_DIR").map(PathBuf::from);
        if genesis == MAINNET {
            ensure!(
                flag("HC_CLASSIC_MAINNET")
                    && release.is_some()
                    && classic_dir.is_some()
                    && sponsor_dir.is_none()
                    && prepared_dir.is_none()
                    && core.subsidy == 0
                    && core.rpc.is_https()
                    && optional("HC_PUBLIC_DEVNET_SETTLEMENT").is_none()
                    && optional("HC_QUALIFY_WITHDRAWALS").is_none(),
                "Configure a dedicated Classic mainnet worker and release."
            );
        }
        if core.on_demand {
            ensure!(
                release.is_some()
                    && sponsor_dir.is_none()
                    && prepared_dir.is_none()
                    && (genesis == MAINNET || fixture || genesis == DEVNET),
                "On-demand operation requires a dedicated Classic worker."
            );
        }
        let pending_dir = prepared_dir
            .as_deref()
            .or(sponsor_dir.as_deref().filter(|_| core.cap > 0));
        let pending_file = pending_dir.map(|dir| dir.join("prepared-payout.json"));
        if let Some(dir) = pending_dir {
            journal::private_directory(dir)?;
        }
        let pending = Pending::load(&core, pending_file.as_deref()).await?;
        let classic = if let Some(config) = release {
            ensure!(
                matches!(genesis.as_str(), MAINNET | DEVNET) || fixture,
                "Invalid release network."
            );
            Some(Classic::open(&core, &config, classic_dir.as_deref().or(pending_dir)).await?)
        } else {
            None
        };
        let sponsor = if let Some(dir) = sponsor_dir.filter(|_| core.cap > 0) {
            Some(Sponsor::open(core.clone(), &dir, flag("HC_SPONSOR_V1_UPLOAD")).await?)
        } else {
            None
        };
        let port = optional("HC_WORKER_PORT")
            .unwrap_or_else(|| "8792".into())
            .parse::<u16>()?;
        let bind = match optional("HC_WORKER_BIND").as_deref() {
            None | Some("localhost") => "127.0.0.1".parse::<IpAddr>()?,
            Some(ip) => ip.parse()?,
        };
        let tls = match (optional("HC_TLS_CERT"), optional("HC_TLS_KEY")) {
            (None, None) => None,
            (Some(cert), Some(k)) => Some(http::tls(Path::new(&cert), Path::new(&k))?),
            _ => anyhow::bail!("Configure both TLS files."),
        };
        ensure!(
            bind.is_loopback() || tls.is_some(),
            "Public listeners require TLS."
        );
        let health_url = if cfg!(debug_assertions)
            && fixture
            && flag("HC_TEST_LOOPBACK_HEALTH")
            && bind.is_loopback()
            && tls.is_none()
        {
            Url::parse(&format!("http://{}/health", SocketAddr::new(bind, port)))?
        } else {
            Url::parse(&format!("{}/health", core.endpoint.trim_end_matches('/')))?
        };
        let mut ticket_key = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(&mut *ticket_key)
            .map_err(|_| anyhow::anyhow!("Randomness unavailable."))?;
        let worker = Arc::new(Worker {
            core,
            classic,
            sponsor,
            health: health::Health::default(),
            origin: optional("HC_WEB_ORIGIN")
                .unwrap_or_else(|| "*".into())
                .parse()?,
            archive: archive::Archive::new(optional("HC_WORKER_DB").as_deref().map(Path::new)),
            active: Arc::new(Semaphore::new(2)),
            pending: Arc::new(Mutex::new(pending)),
            pending_file,
            ticket_key,
        });
        Ok(Self {
            worker,
            bind: SocketAddr::new(bind, port),
            health_url,
            tls,
        })
    }

    /// Verify registration, release and state on an inactive candidate without sending a transaction.
    pub async fn check(&self) -> Result<Value> {
        let core = &self.worker.core;
        let d = core.directory().await?;
        health::registration(core, &d)?;
        Ok(
            json!({"worker":core.signer.address(),"genesis":core.rpc.genesis(),"record":core.record,
            "balanceLamports":d.balance,"reserveLamports":d.reserve,"fresh":d.fresh,
            "onDemand":core.on_demand,"classic":self.worker.classic.is_some(),"sponsored":self.worker.sponsor.is_some()}),
        )
    }

    pub async fn run(self) -> Result<()> {
        let stop = http::shutdown()?;
        let listener = TcpListener::bind(self.bind).await?;
        let app = Router::new()
            .fallback(handle)
            .with_state(self.worker.clone());
        if let Some(sponsor) = &self.worker.sponsor {
            sponsor.resume();
        }
        let checks = health::run(self.worker, self.health_url, stop.clone());
        let server = http::serve_with_tls(listener, app, 8, stop, self.tls);
        tokio::pin!(server);
        tokio::select! {
            result = &mut server => result,
            result = checks => {
                result.context("Worker health monitor stopped.")?;
                server.await
            }
        }
    }
}

type Reply = (u16, Value);
fn denied(code: u16, error: &str) -> Reply {
    (code, json!({"error":error}))
}
fn query(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

async fn dispatch(worker: &Arc<Worker>, req: Request) -> Result<Reply> {
    let method = req.method().clone();
    if method == Method::OPTIONS {
        return Ok((200, json!({})));
    }
    let raw_path = req
        .uri()
        .path_and_query()
        .context("Missing route.")?
        .as_str();
    let url = Url::parse(&format!("http://localhost{raw_path}"))?;
    let path = url.path();
    if method == Method::GET && path == "/health" {
        return Ok(worker
            .health
            .response(worker, query(&url, "challenge").as_deref()));
    }
    if method == Method::POST && path == "/v2/withdrawals" {
        let Some(classic) = worker.classic.as_ref().filter(|_| worker.health.ready()) else {
            return Ok(denied(503, "The v2 worker is unavailable."));
        };
        if url.query().is_some() || !http::json_type(req.headers()) {
            return Ok(denied(400, "Submit a v2 withdrawal as JSON."));
        }
        let Ok(_permit) = worker.active.try_acquire() else {
            return Ok(denied(429, "The worker is busy."));
        };
        let body = match http::read(req.into_body(), 2048, 15).await {
            Ok(b) => b,
            Err(code) => {
                return Ok(denied(
                    code.as_u16(),
                    "The v2 request exceeds the size limit.",
                ));
            }
        };
        let Ok(data) = serde_json::from_slice(&body) else {
            return Ok(denied(400, "Invalid JSON."));
        };
        return classic.submit(&worker.core, data).await;
    }
    if worker.core.rpc.genesis() == MAINNET && path.starts_with("/v1/") {
        return Ok(denied(404, "Unknown worker route."));
    }
    legacy::handle(worker, &url, req).await
}

async fn handle(State(worker): State<Arc<Worker>>, req: Request) -> Response {
    let (code, body) = dispatch(&worker, req).await.unwrap_or_else(|_| {
        denied(
            422,
            "The request could not be verified against current network data.",
        )
    });
    let retry = body.get("retry").and_then(Value::as_u64);
    let mut body = body;
    if let Some(obj) = body.as_object_mut() {
        obj.remove("retry");
    }
    let mut response = (
        StatusCode::from_u16(code).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY),
        Json(body),
    )
        .into_response();
    let h = response.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("access-control-allow-origin", worker.origin.clone());
    h.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET,POST,OPTIONS"),
    );
    h.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("Content-Type"),
    );
    if let Some(seconds) = retry
        && let Ok(header) = HeaderValue::from_str(&seconds.to_string())
    {
        h.insert("retry-after", header);
        h.insert(
            "access-control-expose-headers",
            HeaderValue::from_static("Retry-After"),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_cannot_start_a_periodic_heartbeat() -> Result<()> {
        assert!(on_demand(MAINNET, None)?);
        assert!(on_demand(MAINNET, Some("1"))?);
        for value in ["0", "false", "true", "yes", "01", " "] {
            assert!(on_demand(MAINNET, Some(value)).is_err());
        }
        assert!(!on_demand(DEVNET, None)?);
        assert!(!on_demand(DEVNET, Some("0"))?);
        assert!(on_demand(DEVNET, Some("1"))?);
        assert!(on_demand(DEVNET, Some("yes")).is_err());
        Ok(())
    }
}
