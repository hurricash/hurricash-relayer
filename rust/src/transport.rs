//! Cluster-pinned JSON-RPC for the three worker services.
//!
//! Routes share provider quotas. Every write checks its destination before
//! sending. If an acknowledgement is lost, the only safe retry is the same
//! signed message after querying its signature on the next provider.

use crate::{DEVNET, MAINNET, helius_url, http_client, wire};
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    path::Path,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{
    sync::{Mutex as AsyncMutex, watch},
    time::{Instant, sleep, timeout},
};
use url::Url;

const DEVNET_URLS: &[&str] = &[
    "https://api.devnet.solana.com",
    "https://solana-devnet.gateway.tatum.io",
];
const MAINNET_URLS: &[&str] = &[
    "https://solana-rpc.publicnode.com",
    "https://solana.api.pocket.network",
    "https://solana-mainnet.gateway.tatum.io",
];
const MAX_SAFE: u64 = (1 << 53) - 1;
// The worker can fetch an entire legacy proof buffer, base64-encoded, along
// with several related accounts in the same finalized snapshot.
const MAX_REPLY: usize = 16 * 1024 * 1024;
const VALID_FOR: Duration = Duration::from_secs(60);
const CALL_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_WAIT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Network,
    Http,
    Rpc,
    Genesis,
    Stale,
    Cooldown,
    Response,
    Unknown,
    Unsupported,
}

#[derive(Clone, Debug)]
struct RouteError {
    kind: Failure,
    retryable: bool,
    code: Option<i64>,
    wait: Duration,
    signature: Option<String>,
}

impl RouteError {
    fn new(kind: Failure) -> Self {
        Self {
            kind,
            retryable: true,
            code: None,
            wait: Duration::ZERO,
            signature: None,
        }
    }

    fn fatal(mut self) -> Self {
        self.retryable = false;
        self
    }

    fn unknown(signature: String) -> Self {
        Self {
            signature: Some(signature),
            ..Self::new(Failure::Unknown)
        }
    }

    fn uncertain(&self) -> bool {
        matches!(
            self.kind,
            Failure::Network | Failure::Response | Failure::Unknown
        ) || (self.kind == Failure::Http && matches!(self.code, Some(408 | 500..=599)))
    }
}

// Provider error text can include the authenticated URL. Store only the
// classification and numeric status so neither Display nor Debug can leak it.
impl fmt::Display for RouteError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.kind {
            Failure::Network => "network",
            Failure::Http => "http",
            Failure::Rpc => "rpc",
            Failure::Genesis => "genesis",
            Failure::Stale => "stale",
            Failure::Cooldown => "cooldown",
            Failure::Response => "response",
            Failure::Unknown => "submission_unknown",
            Failure::Unsupported => "unsupported transaction version or transaction too large",
        };
        write!(out, "RPC {reason}")?;
        if let Some(code) = self.code {
            write!(out, " ({code})")?;
        }
        Ok(())
    }
}

impl std::error::Error for RouteError {}

pub fn retry_after(error: &anyhow::Error) -> Option<u64> {
    let e = error.downcast_ref::<RouteError>()?;
    if !e.retryable
        || matches!(
            e.kind,
            Failure::Genesis | Failure::Unknown | Failure::Unsupported
        )
    {
        return None;
    }
    Some(
        e.wait
            .as_secs()
            .saturating_add(u64::from(e.wait.subsec_nanos() != 0))
            .max(1),
    )
}

pub fn cooldown(seconds: u64) -> anyhow::Error {
    RouteError {
        wait: Duration::from_secs(seconds),
        ..RouteError::new(Failure::Cooldown)
    }
    .into()
}

pub fn unsupported(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<RouteError>()
        .is_some_and(|e| e.kind == Failure::Unsupported)
}

pub fn unknown_signature(error: &anyhow::Error) -> Option<&str> {
    error.downcast_ref::<RouteError>()?.signature.as_deref()
}

pub fn unsupported_message(message: &str) -> bool {
    let text = message.to_ascii_lowercase();
    [
        "unsupported transaction version",
        "transaction too large",
        "transaction version mismatch",
        "unsupportedversion",
    ]
    .iter()
    .any(|s| text.contains(s))
        || text.split("transaction version").skip(1).any(|tail| {
            ["not supported", "unsupported"].iter().any(|suffix| {
                tail.split_once(suffix).is_some_and(|(gap, _)| {
                    gap.encode_utf16().count() <= 30
                        && !gap.contains(['\r', '\n', '\u{2028}', '\u{2029}'])
                })
            })
        })
}

fn transient(code: i64, message: &str) -> bool {
    match code {
        429 | -16401 | -32001 | -32004 | -32005 | -32007 | -32009 | -32010 | -32011 | -32014
        | -32016 | -32601 | -32603 => true,
        -32000 | -32002 => {
            let text = message.to_ascii_lowercase();
            [
                "too many requests",
                "rate limit",
                "node is behind",
                "blockhash not found",
            ]
            .iter()
            .any(|s| text.contains(s))
        }
        _ => false,
    }
}

fn backoff_hint(headers: &reqwest::header::HeaderMap) -> Duration {
    let Some(text) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|h| h.to_str().ok())
    else {
        return Duration::ZERO;
    };
    if let Ok(seconds) = text.parse::<u64>() {
        return Duration::from_secs(seconds);
    }
    httpdate::parse_http_date(text)
        .ok()
        .and_then(|when| when.duration_since(SystemTime::now()).ok())
        .unwrap_or_default()
}

fn config_index(method: &str) -> Option<usize> {
    match method {
        "getBlockHeight" | "getEpochInfo" | "getSlot" | "getLatestBlockhash" => Some(0),
        "getAccountInfo"
        | "getBalance"
        | "getMultipleAccounts"
        | "getProgramAccounts"
        | "getSignaturesForAddress"
        | "getFeeForMessage"
        | "isBlockhashValid"
        | "sendTransaction"
        | "simulateTransaction" => Some(1),
        "getTokenAccountsByOwner" | "getTokenAccountsByDelegate" => Some(2),
        _ => None,
    }
}

fn slot(value: &Value) -> Option<u64> {
    value.as_u64().filter(|n| *n <= MAX_SAFE)
}

fn with_floor(method: &str, params: &Value, floor: u64) -> Value {
    let mut result = params.clone();
    if floor != 0
        && let Some(index) = config_index(method)
        && let Some(args) = result.as_array_mut()
    {
        if args.len() <= index {
            args.resize(index + 1, Value::Null);
        }
        if !args[index].is_object() {
            args[index] = json!({});
        }
        let minimum = slot(&args[index]["minContextSlot"])
            .unwrap_or_default()
            .max(floor);
        args[index]["minContextSlot"] = Value::from(minimum);
    }
    result
}

fn signature_of(params: &Value) -> Result<String, RouteError> {
    let invalid = || RouteError::new(Failure::Response).fatal();
    let text = params[0]
        .as_str()
        .filter(|s| s.len() <= 5600)
        .ok_or_else(invalid)?;
    let encoding = match &params[1]["encoding"] {
        Value::Null => "base58",
        Value::String(name) => name.as_str(),
        _ => return Err(invalid()),
    };
    let bytes = match encoding {
        "base64" => STANDARD.decode(text).map_err(|_| invalid())?,
        "base58" => bs58::decode(text).into_vec().map_err(|_| invalid())?,
        _ => return Err(invalid()),
    };
    wire::signature(&bytes).map_err(|_| invalid())
}

fn local(url: &Url) -> bool {
    matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
}

fn normalize(value: &str, public: bool) -> Result<Url> {
    let url = Url::parse(value).map_err(|_| anyhow::anyhow!("Invalid RPC endpoint."))?;
    ensure!(
        (url.scheme() == "https" || (!public && url.scheme() == "http" && local(&url)))
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "Use an HTTPS RPC endpoint or a pinned loopback HTTP address."
    );
    Ok(url)
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Budget {
    next: Instant,
    cooldown: Instant,
}

type SharedBudget = Arc<Mutex<Budget>>;
type BudgetTable = HashMap<[u8; 32], Weak<Mutex<Budget>>>;

fn quota(url: &Url) -> (SharedBudget, Duration) {
    static BUDGETS: LazyLock<Mutex<BudgetTable>> = LazyLock::new(Mutex::default);
    let anonymous = url.scheme() == "https"
        && url.query().is_none()
        && url.path() == "/"
        && url.port().is_none();
    let (key, spacing) = match url.host_str() {
        Some("solana-devnet.gateway.tatum.io" | "solana-mainnet.gateway.tatum.io") if anonymous => {
            ("tatum-public", 12_100)
        }
        Some(
            "api.devnet.solana.com" | "api.mainnet.solana.com" | "api.mainnet-beta.solana.com",
        ) if anonymous => (url.as_str(), 320),
        _ if local(url) => (url.as_str(), 0),
        // The worker's normal interval is longer than Pocket's 32 ms floor.
        _ => (url.as_str(), 180),
    };
    let key = Sha256::digest(key.as_bytes()).into();
    let mut table = lock(&BUDGETS);
    table.retain(|_, budget| budget.strong_count() != 0);
    let budget = table.get(&key).and_then(Weak::upgrade).unwrap_or_else(|| {
        let now = Instant::now();
        let budget = Arc::new(Mutex::new(Budget {
            next: now,
            cooldown: now,
        }));
        table.insert(key, Arc::downgrade(&budget));
        budget
    });
    (budget, Duration::from_millis(spacing))
}

struct Provider {
    url: Url,
    budget: SharedBudget,
    spacing: Duration,
    probe: AsyncMutex<()>,
}

struct Health {
    verified_until: Instant,
    quarantined: bool,
    deferred: bool,
    cooldown: Instant,
    failures: u32,
    unavailable: HashMap<String, Instant>,
}

impl Health {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            verified_until: now,
            quarantined: false,
            deferred: false,
            cooldown: now,
            failures: 0,
            unavailable: HashMap::new(),
        }
    }

    fn ready_at(&self, provider: &Provider) -> Instant {
        let budget = lock(&provider.budget);
        self.cooldown.max(budget.cooldown).max(budget.next)
    }

    fn healthy(&self, provider: &Provider, now: Instant) -> bool {
        !self.quarantined && self.cooldown <= now && lock(&provider.budget).cooldown <= now
    }

    fn failed(&mut self, provider: &Provider, method: &str, reason: &RouteError) {
        let now = Instant::now();
        match reason.kind {
            Failure::Genesis => self.quarantined = true,
            Failure::Unsupported => (),
            Failure::Rpc if matches!(reason.code, Some(-16401 | -32601 | -32010 | -32011)) => {
                self.unavailable
                    .insert(method.to_owned(), now + Duration::from_secs(600));
            }
            _ => {
                let delay = Duration::from_millis((250 << self.failures.min(6)).min(10_000));
                self.failures = self.failures.saturating_add(1);
                let until = now
                    .checked_add(delay.max(reason.wait))
                    .unwrap_or_else(|| now + Duration::from_secs(86_400));
                self.cooldown = self.cooldown.max(until);
                if reason.code == Some(429) || !reason.wait.is_zero() {
                    let mut budget = lock(&provider.budget);
                    budget.cooldown = budget.cooldown.max(self.cooldown);
                }
            }
        }
    }
}

#[derive(Default)]
struct History<T> {
    keys: VecDeque<String>,
    entries: HashMap<String, T>,
}

impl<T> History<T> {
    fn remember(&mut self, key: &str, item: T) {
        if let Some(value) = self.entries.get_mut(key) {
            *value = item;
            return;
        }
        if self.keys.len() == 1024
            && let Some(oldest) = self.keys.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(key.to_owned(), item);
        self.keys.push_back(key.to_owned());
    }
}

#[derive(Default)]
struct State {
    peers: Vec<Health>,
    cursor: usize,
    high_slot: u64,
    high_height: u64,
    accepted: History<usize>,
    finalized: History<u64>,
}

impl State {
    fn observe(&mut self, method: &str, params: &Value, result: &Value) -> Result<(), RouteError> {
        let invalid = || RouteError::new(Failure::Response);
        let stale = || RouteError::new(Failure::Stale);
        let args = params.as_array().ok_or_else(invalid)?;
        let cfg = config_index(method)
            .and_then(|i| args.get(i))
            .or_else(|| args.last());
        let floor = cfg
            .and_then(|v| slot(&v["minContextSlot"]))
            .unwrap_or_default()
            .max(self.high_slot);
        let context = result
            .get("context")
            .map(|ctx| slot(&ctx["slot"]).ok_or_else(invalid))
            .transpose()?;
        if context.is_some_and(|n| n < floor) {
            return Err(stale());
        }
        if method == "getSignatureStatuses" {
            let ids = params[0].as_array().ok_or_else(invalid)?;
            let statuses = result["value"].as_array().ok_or_else(invalid)?;
            if ids.len() != statuses.len() || context.is_none() {
                return Err(invalid());
            }
            let mut updates = Vec::new();
            for (id, status) in ids.iter().zip(statuses) {
                let sig = id.as_str().ok_or_else(invalid)?;
                let known = self.finalized.entries.get(sig);
                if !status.is_null() && !status.is_object() {
                    return Err(invalid());
                }
                if status["confirmationStatus"] == "finalized" {
                    let n = slot(&status["slot"])
                        .filter(|n| *n > 0 && Some(*n) <= context)
                        .ok_or_else(invalid)?;
                    if known.is_some_and(|old| *old != n) {
                        return Err(stale());
                    }
                    updates.push((sig, n));
                } else if known.is_some() {
                    return Err(stale());
                }
            }
            for (sig, n) in updates {
                self.finalized.remember(sig, n);
                self.high_slot = self.high_slot.max(n);
            }
            return Ok(());
        }
        let first = params[0].as_str().unwrap_or_default();
        if method == "getTransaction"
            && result.is_null()
            && self.finalized.entries.contains_key(first)
        {
            return Err(stale());
        }
        if matches!(method, "simulateTransaction" | "sendTransaction")
            || cfg
                .and_then(|v| v.get("commitment"))
                .is_some_and(|v| v != "finalized")
        {
            return Ok(());
        }
        match method {
            "getSlot" => {
                let n = slot(result).ok_or_else(invalid)?;
                if n < floor {
                    return Err(stale());
                }
                self.high_slot = n;
            }
            "getBlockHeight" => {
                let height = slot(result).ok_or_else(invalid)?;
                if height < self.high_height {
                    return Err(stale());
                }
                self.high_height = height;
            }
            "getTransaction" if !result.is_null() => {
                let n = slot(&result["slot"]).ok_or_else(invalid)?;
                if self
                    .finalized
                    .entries
                    .get(first)
                    .is_some_and(|old| *old != n)
                {
                    return Err(stale());
                }
                self.finalized.remember(first, n);
                self.high_slot = self.high_slot.max(n);
            }
            _ => (),
        }
        self.high_slot = self.high_slot.max(context.unwrap_or_default());
        Ok(())
    }
}

type Outcome = Result<Value, RouteError>;
type Reads = HashMap<[u8; 32], watch::Sender<Option<Outcome>>>;

struct Cluster {
    genesis: String,
    http: Client,
    providers: Vec<Provider>,
    primary: bool,
    lifetime: Duration,
    serial: AtomicU64,
    state: Mutex<State>,
    reads: Mutex<Reads>,
}

#[derive(Clone)]
pub struct Rpc(Arc<Cluster>);

impl Rpc {
    pub fn from_env(genesis: &str) -> Result<Self> {
        Self::configured(genesis, |name| {
            std::env::var(name).ok().filter(|s| !s.is_empty())
        })
    }

    fn configured(genesis: &str, get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        if let Some(pinned) = get("HC_RPC")
            && !pinned.trim().is_empty()
        {
            return Self::new(genesis, vec![pinned.trim().to_owned()], false);
        }
        let (variable, defaults, credential) = match genesis {
            MAINNET => (
                "HC_PUBLIC_MAINNET_RPC_URLS",
                MAINNET_URLS,
                get("HC_HELIUS_KEY_FILE"),
            ),
            DEVNET => ("HC_PUBLIC_DEVNET_RPC_URLS", DEVNET_URLS, None),
            _ => bail!("Set HC_RPC or configure RPC selection for a public network genesis."),
        };
        let listed = get(variable);
        ensure!(
            listed.is_some()
                || credential.is_some()
                || get("HC_RPC_MODE").as_deref() == Some("public"),
            "Set HC_RPC or configure RPC selection for a public network genesis."
        );
        let mut urls: Vec<String> = match listed {
            Some(raw) => serde_json::from_str(&raw).map_err(|_| {
                anyhow::anyhow!("{variable} must contain a JSON array of HTTPS URLs.")
            })?,
            None => defaults.iter().map(|s| s.to_string()).collect(),
        };
        ensure!(!urls.is_empty(), "Missing public RPC endpoints.");
        for url in &urls {
            normalize(url, true)?;
        }
        if let Some(file) = &credential {
            urls.insert(0, helius_url(Path::new(file))?.to_string());
        }
        Self::new(genesis, urls, credential.is_some())
    }

    pub fn new(genesis: &str, endpoints: Vec<String>, prefer_first: bool) -> Result<Self> {
        ensure!(
            !genesis.is_empty() && !endpoints.is_empty(),
            "Supply an RPC endpoint and the expected genesis."
        );
        let mut providers = Vec::new();
        let mut lifetime = Duration::from_secs(20);
        for input in endpoints {
            let url = normalize(&input, false)?;
            if providers.iter().any(|p: &Provider| p.url == url) {
                continue;
            }
            let (budget, spacing) = quota(&url);
            lifetime = lifetime.max(spacing * 9);
            providers.push(Provider {
                url,
                budget,
                spacing,
                probe: AsyncMutex::new(()),
            });
        }
        let peers = providers.iter().map(|_| Health::new()).collect();
        Ok(Self(Arc::new(Cluster {
            genesis: genesis.to_owned(),
            http: http_client()?,
            primary: prefer_first && providers.len() > 1,
            providers,
            lifetime,
            serial: AtomicU64::new(1),
            state: Mutex::new(State {
                peers,
                ..State::default()
            }),
            reads: Mutex::default(),
        })))
    }

    pub fn genesis(&self) -> &str {
        &self.0.genesis
    }

    pub fn is_local(&self) -> bool {
        self.0.providers.iter().all(|p| local(&p.url))
    }

    pub fn is_https(&self) -> bool {
        self.0.providers.iter().all(|p| p.url.scheme() == "https")
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        ensure!(params.is_array(), "Expected RPC parameters in an array.");
        if method.starts_with("get") || method.starts_with("is") || method.starts_with("minimum") {
            let mut reader = self.share_read(method, params)?;
            reader
                .changed()
                .await
                .map_err(|_| RouteError::new(Failure::Network))?;
            let reply = reader
                .borrow()
                .clone()
                .ok_or_else(|| RouteError::new(Failure::Network))?;
            return Ok(reply?);
        }
        let signature = match method {
            "sendTransaction" => Some(signature_of(&params)?),
            "simulateTransaction" => None,
            _ => bail!("Unexpected worker RPC method."),
        };
        Ok(self.0.bounded(method, params, signature).await?)
    }

    // A canceled request drops only its receiver. The underlying read is
    // canceled once all callers have gone away. Writes never enter this table.
    fn share_read(&self, method: &str, params: Value) -> Result<watch::Receiver<Option<Outcome>>> {
        let key: [u8; 32] = Sha256::digest(serde_json::to_vec(&(method, &params))?).into();
        let mut reads = lock(&self.0.reads);
        if let Some(active) = reads.get(&key)
            && active.receiver_count() > 0
        {
            return Ok(active.subscribe());
        }
        let (tx, rx) = watch::channel(None);
        reads.insert(key, tx.clone());
        let cluster = self.0.clone();
        let method = method.to_owned();
        tokio::spawn(async move {
            let response = tokio::select! {
                _ = tx.closed() => None,
                result = cluster.bounded(&method, params, None) => Some(result),
            };
            let mut reads = lock(&cluster.reads);
            if reads
                .get(&key)
                .is_some_and(|current| current.same_channel(&tx))
            {
                reads.remove(&key);
            }
            if response.is_some() {
                let _ = tx.send(response);
            }
        });
        Ok(rx)
    }
}

fn parse_response(mut reply: Value, id: &str, method: &str) -> Outcome {
    let invalid = || RouteError::new(Failure::Response);
    if reply["jsonrpc"] != "2.0"
        || reply["id"] != id
        || reply.get("result").is_some() == reply.get("error").is_some()
    {
        return Err(invalid());
    }
    if let Some(error) = reply.get("error") {
        let code = error["code"].as_i64().ok_or_else(invalid)?;
        let message = error["message"].as_str().unwrap_or_default();
        let kind = if code == -32015 || unsupported_message(message) {
            Failure::Unsupported
        } else {
            Failure::Rpc
        };
        return Err(RouteError {
            code: Some(code),
            retryable: kind == Failure::Unsupported || transient(code, message),
            ..RouteError::new(kind)
        });
    }
    let value = reply["result"].take();
    if method == "simulateTransaction"
        && !value["value"]["err"].is_null()
        && unsupported_message(&value["value"]["err"].to_string())
    {
        return Err(RouteError::new(Failure::Unsupported));
    }
    Ok(value)
}

impl Cluster {
    fn reserve(&self, index: usize) -> Result<(), RouteError> {
        let state = lock(&self.state);
        let health = &state.peers[index];
        if health.quarantined {
            return Err(RouteError::new(Failure::Genesis));
        }
        let provider = &self.providers[index];
        let mut budget = lock(&provider.budget);
        let now = Instant::now();
        let ready = health.cooldown.max(budget.cooldown).max(budget.next);
        if ready > now {
            return Err(RouteError {
                wait: ready - now,
                ..RouteError::new(Failure::Cooldown)
            });
        }
        budget.next = now + provider.spacing;
        Ok(())
    }

    async fn exchange(&self, index: usize, method: &str, params: &Value) -> Outcome {
        self.reserve(index)?;
        let id = format!("hc-{}", self.serial.fetch_add(1, Ordering::Relaxed));
        let network = |_| RouteError::new(Failure::Network);
        let invalid = || RouteError::new(Failure::Response);
        let mut response = self
            .http
            .post(self.providers[index].url.clone())
            .timeout(CALL_TIMEOUT)
            .json(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .send()
            .await
            .map_err(network)?;
        if response.status().is_redirection() {
            return Err(RouteError::new(Failure::Network));
        }
        if !response.status().is_success() {
            let code = i64::from(response.status().as_u16());
            return Err(RouteError {
                code: Some(code),
                retryable: matches!(code, 401 | 403 | 404 | 408 | 413 | 425 | 429 | 500..=599),
                wait: backoff_hint(response.headers()),
                ..RouteError::new(if code == 413 {
                    Failure::Unsupported
                } else {
                    Failure::Http
                })
            });
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_REPLY as u64)
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network)? {
            if chunk.len() > MAX_REPLY - bytes.len() {
                return Err(invalid());
            }
            bytes.extend_from_slice(&chunk);
        }
        let reply = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        parse_response(reply, &id, method)
    }

    async fn verify(&self, index: usize, method: &str, write: bool) -> Result<(), RouteError> {
        let provider = &self.providers[index];
        let _probe = provider.probe.lock().await;
        if !write && lock(&self.state).peers[index].verified_until > Instant::now() {
            return Ok(());
        }
        let genesis = self
            .exchange(index, "getGenesisHash", &json!([]))
            .await
            .map_err(|mut err| {
                err.retryable = true;
                err
            })?;
        let found = genesis
            .as_str()
            .ok_or_else(|| RouteError::new(Failure::Response))?;
        let mut state = lock(&self.state);
        let health = &mut state.peers[index];
        if found != self.genesis {
            health.quarantined = true;
            return Err(RouteError::new(Failure::Genesis));
        }
        let now = Instant::now();
        health.verified_until = now + VALID_FOR;
        health.deferred = !write && method != "getGenesisHash" && health.ready_at(provider) > now;
        Ok(())
    }

    async fn reconcile(&self, index: usize, signature: &str) -> Result<bool, RouteError> {
        let params = json!([[signature], {"searchTransactionHistory": true}]);
        let method = "getSignatureStatuses";
        let data = self
            .exchange(index, method, &params)
            .await
            .map_err(|mut err| {
                err.retryable = true;
                err
            })?;
        let mut state = lock(&self.state);
        state.observe(method, &params, &data)?;
        if data["value"][0].is_null() {
            return Ok(false);
        }
        // A malformed non-null status is inconclusive. Neither acknowledge the
        // packet nor repeat a submission that may already have landed.
        if !matches!(
            (slot(&data["value"][0]["slot"]), slot(&data["context"]["slot"])),
            (Some(n), Some(tip)) if n > 0 && n <= tip
        ) {
            return Err(RouteError::new(Failure::Response));
        }
        state.accepted.remember(signature, index);
        Ok(true)
    }

    fn order(&self, method: &str, params: &Value, write: bool) -> (Vec<usize>, bool) {
        let mut state = lock(&self.state);
        let now = Instant::now();
        let first = usize::from(self.primary);
        let mut order = (first..self.providers.len()).collect::<Vec<_>>();
        let start = state.cursor % order.len();
        order.rotate_left(start);
        if self.primary {
            order.insert(0, 0);
        } else {
            state.cursor = state.cursor.wrapping_add(1);
        }
        order.retain(|&i| {
            let peer = &state.peers[i];
            !peer.quarantined
                && peer
                    .unavailable
                    .get(method)
                    .is_none_or(|until| *until <= now)
        });
        let signature = match method {
            "getTransaction" => params[0].as_str(),
            "getSignatureStatuses" => params[0][0].as_str(),
            _ => None,
        };
        let preferred = signature
            .and_then(|s| state.accepted.entries.get(s))
            .copied();
        // A genesis probe can consume the only quota slot for a slow endpoint.
        // Give it a real read as soon as possible during this verification window.
        let choice = preferred.or_else(|| {
            if self.primary || write || method == "getGenesisHash" {
                return None;
            }
            order.iter().copied().find(|&i| {
                let peer = &state.peers[i];
                peer.deferred
                    && peer.verified_until > now
                    && peer.ready_at(&self.providers[i]) <= now
            })
        });
        if let Some(index) = choice
            && let Some(pos) = order.iter().position(|&i| i == index)
        {
            order[..=pos].rotate_right(1);
        }
        (order, preferred.is_some())
    }

    fn choose(&self, order: &[usize]) -> Result<usize, Duration> {
        let state = lock(&self.state);
        let now = Instant::now();
        let candidates = if self.primary
            && order.first() == Some(&0)
            && state.peers[0].healthy(&self.providers[0], now)
        {
            &order[..1]
        } else {
            order
        };
        let mut least = Duration::MAX;
        for &i in candidates {
            if state.peers[i].quarantined {
                continue;
            }
            let ready = state.peers[i].ready_at(&self.providers[i]);
            if ready <= now {
                return Ok(i);
            }
            least = least.min(ready - now);
        }
        Err(least)
    }

    async fn bounded(&self, method: &str, params: Value, signature: Option<String>) -> Outcome {
        timeout(
            self.lifetime,
            self.dispatch(method, params, signature.as_deref()),
        )
        .await
        .unwrap_or_else(|_| {
            Err(signature
                .map(RouteError::unknown)
                .unwrap_or_else(|| RouteError::new(Failure::Network)))
        })
    }

    async fn dispatch(&self, method: &str, params: Value, signature: Option<&str>) -> Outcome {
        let genesis_only = method == "getGenesisHash";
        if genesis_only {
            let now = Instant::now();
            let state = lock(&self.state);
            if state
                .peers
                .iter()
                .zip(&self.providers)
                .any(|(peer, p)| peer.verified_until > now && peer.healthy(p, now))
            {
                return Ok(json!(self.genesis));
            }
        }
        let write = signature.is_some();
        let (mut candidates, preferred) = self.order(method, &params, write);
        if candidates.is_empty() && lock(&self.state).peers.iter().any(|s| !s.quarantined) {
            return Err(RouteError {
                code: Some(-32601),
                ..RouteError::new(Failure::Rpc).fatal()
            });
        }
        let mut used_backup = false;
        let mut verified = HashSet::new();
        let mut reconciled = HashSet::new();
        let mut uncertain = false;
        let mut pending = None;
        let mut all_unsupported = true;
        let mut last = RouteError::new(Failure::Cooldown);

        while !candidates.is_empty() {
            let index = match self.choose(&candidates) {
                Ok(i) => i,
                Err(_) if pending.is_some() => break,
                Err(wait) if wait > MAX_WAIT => {
                    last = RouteError::new(Failure::Cooldown);
                    break;
                }
                Err(wait) => {
                    sleep(wait).await;
                    continue;
                }
            };
            if self.primary && index != 0 && !used_backup {
                let mut state = lock(&self.state);
                state.cursor = state.cursor.wrapping_add(1);
                used_backup = true;
            }
            let expired = lock(&self.state).peers[index].verified_until <= Instant::now();
            let mut broadcast = false;
            let failure = if expired || (write && !verified.contains(&index)) {
                match self.verify(index, method, write).await {
                    Ok(()) if genesis_only => return Ok(json!(self.genesis)),
                    Ok(()) => {
                        verified.insert(index);
                        continue;
                    }
                    Err(err) => err,
                }
            } else if genesis_only {
                return Ok(json!(self.genesis));
            } else if uncertain
                && let Some(sig) = signature
                && !reconciled.contains(&index)
            {
                match self.reconcile(index, sig).await {
                    Ok(true) => return Ok(json!(sig)),
                    Ok(false) => {
                        reconciled.insert(index);
                        continue;
                    }
                    Err(err) => err,
                }
            } else {
                let floor = {
                    let mut state = lock(&self.state);
                    state.peers[index].deferred = false;
                    state.high_slot
                };
                let sent = with_floor(method, &params, floor);
                broadcast = write;
                let reply = self.exchange(index, method, &sent).await.and_then(|data| {
                    let mut state = lock(&self.state);
                    if let Some(sig) = signature {
                        if data != sig {
                            return Err(RouteError::unknown(sig.to_owned()));
                        }
                        state.accepted.remember(sig, index);
                    }
                    state.observe(method, &sent, &data)?;
                    state.peers[index].failures = 0;
                    Ok(data)
                });
                match reply {
                    Ok(data)
                        if preferred
                            && (data.is_null()
                                || (method == "getSignatureStatuses"
                                    && data["value"].as_array().is_some_and(|values| {
                                        values.iter().any(Value::is_null)
                                    }))) =>
                    {
                        pending = Some(data);
                        candidates.retain(|&i| i != index);
                        continue;
                    }
                    Ok(data) => return Ok(data),
                    Err(err) => err,
                }
            };
            if failure.kind == Failure::Cooldown {
                continue;
            }
            uncertain |= broadcast && failure.uncertain();
            if !failure.retryable && !uncertain {
                return Err(failure);
            }
            all_unsupported &= failure.kind == Failure::Unsupported;
            lock(&self.state).peers[index].failed(&self.providers[index], method, &failure);
            candidates.retain(|&i| i != index);
            last = failure;
        }
        if let Some(reply) = pending {
            return Ok(reply);
        }
        if uncertain && let Some(sig) = signature {
            return Err(RouteError::unknown(sig.to_owned()));
        }
        let state = lock(&self.state);
        let available = state
            .peers
            .iter()
            .zip(&self.providers)
            .filter(|(health, _)| !health.quarantined)
            .map(|(health, provider)| health.ready_at(provider))
            .min()
            .ok_or_else(|| RouteError::new(Failure::Genesis).fatal())?;
        if last.kind == Failure::Unsupported {
            if all_unsupported {
                return Err(last.fatal());
            }
            last.kind = Failure::Network;
        }
        last.wait = available.saturating_duration_since(Instant::now());
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, RETRY_AFTER};

    // Isolate the worker selection rules from the developer's shell.
    fn configured(genesis: &str, values: &[(&str, &str)]) -> Result<Rpc> {
        Rpc::configured(genesis, |name| {
            values
                .iter()
                .find(|(key, _)| name == *key)
                .map(|(_, s)| (*s).into())
        })
    }

    #[test]
    fn pinned_endpoint_wins_for_all_clusters() -> Result<()> {
        let pin = "http://127.0.0.1:8899/";
        for genesis in [MAINNET, DEVNET, crate::SYSTEM] {
            let rpc = configured(
                genesis,
                &[
                    ("HC_RPC", " http://127.0.0.1:8899 "),
                    ("HC_PUBLIC_MAINNET_RPC_URLS", "invalid"),
                    ("HC_PUBLIC_DEVNET_RPC_URLS", "invalid"),
                    ("HC_HELIUS_KEY_FILE", "missing"),
                    ("HC_RPC_MODE", "public"),
                ],
            )?;
            assert_eq!(rpc.genesis(), genesis);
            assert_eq!(rpc.0.providers.len(), 1);
            assert_eq!(rpc.0.providers[0].url.as_str(), pin);
            assert!(rpc.is_local() && !rpc.is_https() && !rpc.0.primary);
        }
        let rpc = configured(MAINNET, &[("HC_RPC", "https://pinned.invalid")])?;
        assert!(rpc.is_https() && !rpc.is_local());
        assert!(configured(crate::SYSTEM, &[("HC_RPC_MODE", "public")]).is_err());
        assert!(configured(DEVNET, &[]).is_err());
        assert!(configured(MAINNET, &[]).is_err());
        Ok(())
    }

    #[test]
    fn public_routes_have_shared_anonymous_quotas_and_explicit_primary_only_on_mainnet()
    -> Result<()> {
        let public = [("HC_RPC_MODE", "public")];
        let dev = configured(DEVNET, &public)?;
        let main = configured(MAINNET, &public)?;
        let a = &dev.0.providers;
        let b = &main.0.providers;
        assert_eq!((a.len(), b.len()), (2, 3));
        assert!(!dev.0.primary && !main.0.primary);
        assert_eq!(a[0].spacing, Duration::from_millis(320));
        assert_eq!(b[1].spacing, Duration::from_millis(180));
        assert_eq!(a[1].spacing, Duration::from_millis(12_100));
        assert!(Arc::ptr_eq(&a[1].budget, &b[2].budget));
        assert!(!Arc::ptr_eq(&a[0].budget, &b[0].budget));
        assert_eq!(main.0.lifetime, Duration::from_millis(108_900));

        let file = tempfile::NamedTempFile::new()?;
        std::fs::write(file.path(), "synthetic-test-credential\n")?;
        let path = file.path().to_string_lossy();
        let overrides = [
            ("HC_HELIUS_KEY_FILE", path.as_ref()),
            (
                "HC_PUBLIC_MAINNET_RPC_URLS",
                r#"["https://backup.invalid","https://backup.invalid:443/"]"#,
            ),
        ];
        let main = configured(MAINNET, &overrides)?;
        assert!(main.0.primary && main.is_https());
        assert_eq!(main.0.providers.len(), 2);
        assert_eq!(
            main.0.providers[0].url.host_str(),
            Some("mainnet.helius-rpc.com")
        );
        assert_eq!(main.0.providers[1].url.host_str(), Some("backup.invalid"));
        assert!(configured(DEVNET, &overrides).is_err());
        Ok(())
    }

    #[test]
    fn invalid_public_configuration_never_echoes_supplied_credentials() {
        for input in [
            "http://127.0.0.1:8899",
            "http://remote.invalid",
            "https://synthetic:credential@remote.invalid",
            "https://remote.invalid/#synthetic",
            "not a url",
        ] {
            let list = json!([input]).to_string();
            let err = configured(DEVNET, &[("HC_PUBLIC_DEVNET_RPC_URLS", &list)]).err();
            assert!(err.is_some() && !format!("{err:?}").contains("synthetic"));
        }
        for input in ["[]", "not JSON", "{}", "[null]"] {
            assert!(configured(MAINNET, &[("HC_PUBLIC_MAINNET_RPC_URLS", input)]).is_err());
        }
        assert!(configured(DEVNET, &[("HC_RPC", "http://remote.invalid")]).is_err());
    }

    #[test]
    fn a_slow_provider_gets_a_read_before_its_genesis_check_expires() -> Result<()> {
        let clients = ["first", "second", "deferred"]
            .map(|name| format!("https://{name}.invalid"))
            .to_vec();
        let rpc = Rpc::new(MAINNET, clients, false)?;
        let cluster = &rpc.0;
        let now = Instant::now();
        {
            let mut state = lock(&cluster.state);
            state.peers[2].deferred = true;
            state.peers[2].verified_until = now + VALID_FOR;
        }
        let budget = &cluster.providers[2].budget;
        lock(budget).next = now + Duration::from_millis(12_100);
        let (first, _) = cluster.order("getSlot", &json!([]), false);
        assert_eq!(cluster.choose(&first), Ok(0));
        // The next rotation would start with provider 1, but provider 2 has
        // finished waiting for its quota after the genesis probe.
        lock(budget).next = now;
        let (next, _) = cluster.order("getSlot", &json!([]), false);
        assert_eq!(cluster.choose(&next), Ok(2));
        lock(&cluster.state).peers[2].verified_until = now;
        lock(&cluster.state).cursor = 0;
        let (expired, _) = cluster.order("getSlot", &json!([]), false);
        assert_eq!(cluster.choose(&expired), Ok(0));
        Ok(())
    }

    #[test]
    fn retry_and_version_diagnostics_match_sdk_limits() -> Result<()> {
        for code in [
            429, -16401, -32001, -32004, -32005, -32007, -32009, -32010, -32011, -32014, -32016,
            -32601, -32603,
        ] {
            assert!(transient(code, ""));
        }
        for code in [-32000, -32002] {
            for text in [
                "Too Many Requests",
                "rate LIMIT",
                "Node is behind",
                "blockhash not FOUND",
            ] {
                assert!(transient(code, text));
            }
            assert!(!transient(code, "insufficient funds"));
        }
        assert!(!transient(-32602, "rate limit"));
        let prefix = "Transaction version";
        assert!(unsupported_message(&format!(
            "{prefix}{}not supported",
            "🙂".repeat(15)
        )));
        assert!(!unsupported_message(&format!(
            "{prefix}{}not supported",
            "🙂".repeat(16)
        )));
        assert!(!unsupported_message("transaction version\nnot supported"));
        assert_eq!(retry_after(&cooldown(0)), Some(1));
        assert_eq!(retry_after(&cooldown(u64::MAX)), Some(u64::MAX));
        let mut headers = HeaderMap::new();
        let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(35));
        headers.insert(RETRY_AFTER, date.parse()?);
        assert!((33..=35).contains(&backoff_hint(&headers).as_secs()));
        headers.insert(RETRY_AFTER, "bad value".parse()?);
        assert!(backoff_hint(&headers).is_zero());
        Ok(())
    }

    #[test]
    fn status_batches_are_atomic_and_finality_history_is_bounded() {
        let mut state = State::default();
        let params = json!([["first", "second"]]);
        let invalid = json!({"context":{"slot":70},"value":[
            {"slot":60,"confirmationStatus":"finalized"},
            {"slot":71,"confirmationStatus":"finalized"}
        ]});
        assert!(
            state
                .observe("getSignatureStatuses", &params, &invalid)
                .is_err()
        );
        assert_eq!(state.high_slot, 0);
        assert!(state.finalized.entries.is_empty());
        for n in 1..=1025 {
            state.finalized.remember(&n.to_string(), n);
        }
        assert_eq!(state.finalized.entries.len(), 1024);
        assert!(!state.finalized.entries.contains_key("1"));
        assert_eq!(state.finalized.entries["1025"], 1025);
    }
}
