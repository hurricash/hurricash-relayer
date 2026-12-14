//! Compare a native worker to synthetic TypeScript captures. Every test starts
//! a fresh loopback RPC and uses a key derived from the public fixture label.
mod common;
use anyhow::{Context, Result};
use axum::{Json, Router, extract::State, routing::post};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::FIXTURE_GENESIS;
use hurricash_server::{
    CLASSIC, POOL,
    chain::Core,
    classic::Classic,
    key, pda,
    transport::Rpc,
    wire::{Signer, signature},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    fs,
    net::TcpListener,
    sync::{Mutex, Notify},
    task::JoinHandle,
    time::timeout,
};

fn fixture() -> Result<Value> {
    Ok(serde_json::from_str(include_str!(
        "../compat/classic.json"
    ))?)
}

#[derive(Default)]
struct Trace {
    sent: Vec<String>,
    previews: Vec<String>,
    messages: Vec<String>,
    status_checked: bool,
    program_changed: bool,
    persisted_before_send: bool,
}

struct Mock {
    data: Value,
    controls: Value,
    trace: Mutex<Trace>,
    file: PathBuf,
    sent: Notify,
    resume: Notify,
}

impl Mock {
    async fn reply(&self, method: &str, params: &Value) -> Value {
        let ctl = &self.controls;
        let data = &self.data;
        let snapshot = |v: Value| json!({"context":{"slot":2000},"value":v});
        let mut trace = self.trace.lock().await;
        let lookup = |id: &Value| {
            if trace.program_changed && id == &ctl["changedProgram"] {
                return ctl["changedRecord"].clone();
            }
            if id == &data["spent"]
                && (ctl["paid"] == true || (ctl["late"] == true && trace.status_checked))
            {
                return data["paid"].clone();
            }
            if id == &data["pool"] && ctl["absentPool"] == true {
                return Value::Null;
            }
            data["accounts"][id.as_str().unwrap_or_default()].clone()
        };
        match method {
            "getGenesisHash" => json!(FIXTURE_GENESIS),
            "getSlot" => json!(2000),
            "getLatestBlockhash" => {
                let end = ctl.get("blockhashExpiry").cloned().unwrap_or(json!(900));
                snapshot(json!({"blockhash":data["blockhash"],"lastValidBlockHeight":end}))
            }
            "getMultipleAccounts" => snapshot(Value::Array(
                params[0]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(lookup)
                    .collect(),
            )),
            "getAccountInfo" => snapshot(lookup(&params[0])),
            "getBlockHeight" => ctl.get("height").cloned().unwrap_or(json!(850)),
            "getSignatureStatuses" => {
                trace.status_checked = true;
                let status = match ctl["receipt"].as_str() {
                    Some(value) => {
                        let error = if value == "failed" {
                            json!({"InstructionError":[2,"InvalidArgument"]})
                        } else {
                            Value::Null
                        };
                        json!({"slot":1900,"confirmationStatus":"finalized","confirmations":null,"err":error})
                    }
                    None => Value::Null,
                };
                snapshot(json!([status]))
            }
            "getFeeForMessage" => {
                assert_eq!(params[1]["commitment"], "finalized");
                assert_eq!(params[1]["minContextSlot"], 2000);
                trace
                    .messages
                    .push(params[0].as_str().unwrap_or_default().to_owned());
                snapshot(ctl.get("fee").cloned().unwrap_or(json!(5000)))
            }
            "getBalance" => {
                assert_eq!(params[0], data["worker"]);
                assert_eq!(params[1]["minContextSlot"], 2000);
                snapshot(ctl.get("balance").cloned().unwrap_or(json!(50_005_000)))
            }
            "simulateTransaction" => {
                assert_eq!(
                    params[1],
                    json!({"sigVerify":false,"encoding":"base64","commitment":"confirmed","minContextSlot":2000})
                );
                trace
                    .previews
                    .push(params[0].as_str().unwrap_or_default().to_owned());
                snapshot(if ctl["missing"] == true {
                    json!({})
                } else if ctl["decline"] == true {
                    json!({"err":"InvalidArgument"})
                } else {
                    json!({"err":null})
                })
            }
            "sendTransaction" => {
                assert_eq!(params[1]["skipPreflight"], false);
                assert_eq!(params[1]["encoding"], "base64");
                let encoded = params[0].as_str().unwrap_or_default();
                let expected =
                    signature(&STANDARD.decode(encoded).unwrap_or_default()).unwrap_or_default();
                let stored: Value =
                    serde_json::from_slice(&fs::read(&self.file).await.unwrap_or_default())
                        .unwrap_or_default();
                trace.persisted_before_send =
                    stored["signature"] == expected && !expected.is_empty();
                trace.sent.push(encoded.to_owned());
                drop(trace);
                self.sent.notify_one();
                if ctl["hold"] == true {
                    self.resume.notified().await;
                }
                if ctl["lost"] == true {
                    json!(bs58::encode([77u8; 64]).into_string())
                } else {
                    json!(expected)
                }
            }
            _ => panic!("Unexpected method {method}"),
        }
    }
}

async fn proxy(State(mock): State<Arc<Mock>>, Json(request): Json<Value>) -> Json<Value> {
    let result = mock
        .reply(
            request["method"].as_str().unwrap_or_default(),
            &request["params"],
        )
        .await;
    Json(json!({"jsonrpc":"2.0","id":request["id"],"result":result}))
}

struct Harness {
    server: JoinHandle<()>,
    directory: TempDir,
    mock: Arc<Mock>,
    core: Core,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Harness {
    async fn start(data: Value, controls: Value, on_demand: bool) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let seed = Sha256::digest(b"Hurricash/Classic fixture/worker");
        let core = Core {
            rpc: Rpc::new(FIXTURE_GENESIS, vec![endpoint], false)?,
            signer: Signer::from_seed(&seed.into())?,
            record: data["record"]
                .as_str()
                .context("Missing record")?
                .to_owned(),
            endpoint: data["endpoint"]
                .as_str()
                .context("Missing endpoint")?
                .to_owned(),
            cap: 10_000,
            subsidy: 0,
            on_demand,
        };
        assert_eq!(core.signer.address(), data["worker"]);
        let file = directory.path().join("classic-payout.json");
        if controls["pending"] == true {
            let journal = data["entries"][0]["journal"]
                .as_str()
                .context("Missing pending attempt")?;
            fs::write(&file, journal).await?;
        }
        let mock = Arc::new(Mock {
            data,
            controls,
            trace: Mutex::default(),
            file,
            sent: Notify::new(),
            resume: Notify::new(),
        });
        let app = Router::new()
            .route("/", post(proxy))
            .with_state(mock.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            server,
            directory,
            mock,
            core,
        })
    }

    async fn open(&self) -> Result<Classic> {
        Classic::open(
            &self.core,
            &self.mock.data["pin"].to_string(),
            Some(self.directory.path()),
        )
        .await
    }

    fn request(&self) -> Value {
        self.mock.data["request"].clone()
    }
}

async fn captured_journal(path: &Path) -> Result<Value> {
    match fs::read_to_string(path).await {
        Ok(s) => Ok(Value::String(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(e.into()),
    }
}

#[tokio::test]
async fn matches_typescript_results_signed_wires_previews_and_restart_journals() -> Result<()> {
    let data = fixture()?;
    let cases = data["entries"].as_array().context("Missing cases")?;
    assert_eq!(cases.len(), 27);
    for case in cases {
        let name = case["name"].as_str().context("Missing name")?;
        let harness = Harness::start(data.clone(), case["controls"].clone(), false).await?;
        let worker = harness
            .open()
            .await
            .with_context(|| format!("{name} failed startup"))?;
        assert_eq!(worker.release(), data["release"], "{name}");
        let mut request = harness.request();
        for (key, value) in case["patch"].as_object().context("Missing patch")? {
            request[key] = value.clone();
        }
        let (status, body) = worker
            .submit(&harness.core, request)
            .await
            .with_context(|| format!("{name} failed submit"))?;
        assert_eq!(
            json!({"status":status,"body":body}),
            case["result"],
            "{name}"
        );
        let trace = harness.mock.trace.lock().await;
        assert_eq!(json!(trace.sent), case["sent"], "{name}");
        assert_eq!(json!(trace.previews), case["previews"], "{name}");
        assert_eq!(json!(trace.messages), case["messages"], "{name}");
        assert!(
            trace.sent.is_empty() || trace.persisted_before_send,
            "{name}"
        );
        assert_eq!(
            captured_journal(&harness.mock.file).await?,
            case["journal"],
            "{name}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_does_not_reopen_a_broadcast_window() -> Result<()> {
    let h = Harness::start(fixture()?, json!({"hold":true}), false).await?;
    let worker = Arc::new(h.open().await?);
    let tx = worker.clone();
    let request = h.request();
    let core = h.core.clone();
    let submit = tokio::spawn(async move { tx.submit(&core, request).await });
    timeout(Duration::from_secs(5), h.mock.sent.notified()).await?;
    submit.abort();
    let _ = submit.await;
    let busy = worker.submit(&h.core, h.request()).await?;
    assert_eq!(busy.0, 429);
    assert_eq!(busy.1["error"], "The relayer is checking another payout.");
    h.mock.resume.notify_one();
    let response = timeout(Duration::from_secs(4), async {
        loop {
            let reply = worker.submit(&h.core, h.request()).await?;
            if reply.0 != 429 {
                break Ok::<_, anyhow::Error>(reply);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    assert_eq!(response.0, 202);
    assert_eq!(response.1["state"], "submission_unknown");
    drop(worker);
    let restarted = h.open().await?;
    assert_eq!(restarted.submit(&h.core, h.request()).await?, response);
    assert_eq!(h.mock.trace.lock().await.sent.len(), 1);
    Ok(())
}

#[tokio::test]
async fn wrong_release_or_journal_cannot_start() -> Result<()> {
    let data = fixture()?;
    let h = Harness::start(data.clone(), json!({}), false).await?;
    for (field, wrong) in [
        ("genesis", json!(CLASSIC)),
        ("slot", json!(41)),
        ("authority", Value::Null),
        ("sha256", json!("00".repeat(32))),
    ] {
        let mut pin = data["pin"].clone();
        pin[field] = wrong;
        assert!(
            Classic::open(&h.core, &pin.to_string(), Some(h.directory.path()))
                .await
                .is_err()
        );
    }
    let raw = data["entries"][0]["journal"]
        .as_str()
        .context("Missing journal")?;
    for (name, wrong) in [
        ("worker", json!(CLASSIC)),
        ("genesis", json!(CLASSIC)),
        ("id", json!("GG".repeat(32))),
        ("lastValidBlockHeight", json!(0)),
        ("signature", json!("broken")),
    ] {
        let mut journal: Value = serde_json::from_str(raw)?;
        journal[name] = wrong;
        fs::write(&h.mock.file, journal.to_string()).await?;
        assert!(h.open().await.is_err(), "{name}");
    }
    assert!(h.mock.trace.lock().await.sent.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_program_change_after_startup_stops_the_next_payment() -> Result<()> {
    let data = fixture()?;
    for program in [CLASSIC, POOL] {
        let address = pda(
            "BPFLoaderUpgradeab1e11111111111111111111111",
            &[&key(program)?],
        )?;
        let mut record = data["accounts"][&address].clone();
        let mut bytes = STANDARD.decode(record["data"][0].as_str().context("Missing code")?)?;
        // Keep the ELF header, deployment slot and upgrade authority unchanged.
        bytes[50] ^= 1;
        record["data"][0] = json!(STANDARD.encode(bytes));
        let controls = json!({"changedProgram":address, "changedRecord":record});
        let h = Harness::start(data.clone(), controls, true).await?;
        let worker = h.open().await?;
        h.mock.trace.lock().await.program_changed = true;
        assert!(worker.submit(&h.core, h.request()).await.is_err());
        let trace = h.mock.trace.lock().await;
        assert!(trace.sent.is_empty() && trace.messages.is_empty() && trace.previews.is_empty());
        assert!(!h.mock.file.exists());
    }
    Ok(())
}

#[tokio::test]
async fn inconsistent_pool_or_spent_accounts_cannot_authorize_or_confirm_payments() -> Result<()> {
    for (spent, offset) in [
        (true, 8),   // pool address
        (true, 40),  // nullifier
        (true, 151), // settlement beyond this snapshot
        (false, 8),  // genesis
        (false, 40), // denomination
        (false, 55), // more spends than deposits
        (false, 56), // current root differs from the history head
    ] {
        let mut data = fixture()?;
        let pool = data["pool"].as_str().context("Missing pool")?.to_owned();
        let row = if spent {
            &mut data["paid"]
        } else {
            &mut data["accounts"][&pool]
        };
        let mut bytes = STANDARD.decode(row["data"][0].as_str().context("Missing account")?)?;
        bytes[offset] ^= 1;
        row["data"][0] = json!(STANDARD.encode(bytes));
        let h = Harness::start(data, json!({"paid":spent}), true).await?;
        let worker = h.open().await?;
        assert!(worker.submit(&h.core, h.request()).await.is_err());
        let trace = h.mock.trace.lock().await;
        assert!(trace.sent.is_empty() && trace.messages.is_empty() && trace.previews.is_empty());
        assert!(!h.mock.file.exists());
    }
    Ok(())
}

#[tokio::test]
async fn no_journal_write_means_no_broadcast() -> Result<()> {
    let h = Harness::start(fixture()?, json!({}), false).await?;
    let worker = h.open().await?;
    fs::create_dir(&h.mock.file).await?;
    assert!(worker.submit(&h.core, h.request()).await.is_err());
    assert!(h.mock.trace.lock().await.sent.is_empty());
    Ok(())
}

#[tokio::test]
async fn on_demand_restart_respects_a_typescript_attempt_at_its_last_valid_height() -> Result<()> {
    let data = fixture()?;
    let h = Harness::start(data, json!({"pending":true, "height":900}), true).await?;
    let first = &h.mock.data["entries"][0];
    let worker = h.open().await?;
    let mut other = h.request();
    other["expirySlot"] = json!(2501);
    assert_eq!(worker.submit(&h.core, other).await?.0, 429);
    let (status, body) = worker.submit(&h.core, h.request()).await?;
    assert_eq!(status, 202);
    assert_eq!(body["state"], "submission_unknown");
    assert_eq!(body["signature"], first["result"]["body"]["signature"]);
    assert_eq!(body["lastValidBlockHeight"], 900);
    assert_eq!(captured_journal(&h.mock.file).await?, first["journal"]);
    let trace = h.mock.trace.lock().await;
    assert!(trace.status_checked);
    assert!(trace.sent.is_empty() && trace.messages.is_empty() && trace.previews.is_empty());
    Ok(())
}

#[tokio::test]
async fn finalized_signature_without_its_spent_record_never_rebroadcasts_the_same_payment()
-> Result<()> {
    let controls =
        json!({"pending":true, "receipt":"finalized", "height":901, "blockhashExpiry":1050});
    let h = Harness::start(fixture()?, controls, true).await?;
    let first = &h.mock.data["entries"][0];
    for _ in 0..2 {
        let worker = h.open().await?;
        let (status, body) = worker.submit(&h.core, h.request()).await?;
        assert_eq!(status, 202);
        assert_eq!(body["state"], "submission_unknown");
        assert_eq!(body["signature"], first["result"]["body"]["signature"]);
        assert_eq!(body["lastValidBlockHeight"], 900);
        assert_eq!(captured_journal(&h.mock.file).await?, first["journal"]);
        let trace = h.mock.trace.lock().await;
        assert!(trace.status_checked);
        assert!(trace.sent.is_empty() && trace.messages.is_empty() && trace.previews.is_empty());
    }
    // An unrelated withdrawal is still allowed after that signature finalized.
    let mut other = h.request();
    other["nullifier"] = json!("01".repeat(32));
    let worker = h.open().await?;
    let (status, body) = worker.submit(&h.core, other).await?;
    assert_eq!(status, 202);
    assert_eq!(body["state"], "submitted");
    assert_ne!(body["signature"], first["result"]["body"]["signature"]);
    assert_eq!(h.mock.trace.lock().await.sent.len(), 1);
    assert_ne!(captured_journal(&h.mock.file).await?, first["journal"]);
    Ok(())
}

#[tokio::test]
async fn invalid_blockhash_lifetime_cannot_create_an_unreadable_journal() -> Result<()> {
    let h = Harness::start(fixture()?, json!({"blockhashExpiry":0}), true).await?;
    let worker = h.open().await?;
    assert!(worker.submit(&h.core, h.request()).await.is_err());
    assert!(h.mock.trace.lock().await.sent.is_empty());
    assert!(!h.mock.file.exists());
    Ok(())
}

#[tokio::test]
async fn endpoint_match_allows_one_optional_trailing_slash() -> Result<()> {
    for (suffix, code) in [("/", 202), ("//", 409), ("/other", 409)] {
        let mut h = Harness::start(fixture()?, json!({}), true).await?;
        h.core.endpoint.push_str(suffix);
        let worker = h.open().await?;
        assert_eq!(worker.submit(&h.core, h.request()).await?.0, code);
        assert_eq!(h.mock.trace.lock().await.sent.is_empty(), code != 202);
    }
    Ok(())
}

fn change_operator(data: &mut Value, replace: impl FnOnce(&mut [u8])) -> Result<()> {
    let record = data["record"]
        .as_str()
        .context("Missing record")?
        .to_string();
    let field = &mut data["accounts"][&record]["data"][0];
    let mut op = STANDARD.decode(field.as_str().context("Missing operator")?)?;
    replace(&mut op);
    *field = json!(STANDARD.encode(op));
    Ok(())
}

#[tokio::test]
async fn on_demand_enforces_the_stake_threshold_after_bootstrap() -> Result<()> {
    let registry = pda(POOL, &[b"registry", &key(FIXTURE_GENESIS)?])?;
    let supply = 1_000_000_000_000_001_u64;
    let minimum = 5_000_000_000_001_u64;
    for program in [
        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    ] {
        for units in [minimum - 1, minimum] {
            let mut data = fixture()?;
            let field = &mut data["accounts"][&registry]["data"][0];
            let mut reg = STANDARD.decode(field.as_str().context("Missing registry")?)?;
            reg[72..104].copy_from_slice(&key(program)?);
            reg[104] = 6;
            reg.extend_from_slice(&supply.to_le_bytes());
            *field = json!(STANDARD.encode(reg));
            change_operator(&mut data, |op| {
                op[104..112].copy_from_slice(&units.to_le_bytes());
                op[114..122].copy_from_slice(&1i64.to_le_bytes());
            })?;
            let h = Harness::start(data, json!({}), true).await?;
            let worker = h.open().await?;
            let outcome = worker.submit(&h.core, h.request()).await;
            let trace = h.mock.trace.lock().await;
            if units < minimum {
                assert!(outcome.is_err());
                assert!(
                    trace.messages.is_empty() && trace.previews.is_empty() && trace.sent.is_empty()
                );
                assert!(!h.mock.file.exists());
            } else {
                assert_eq!(outcome?.0, 202);
                assert_eq!(trace.sent.len(), 1);
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn on_demand_quotes_and_simulates_the_combined_message_then_signs_once() -> Result<()> {
    let kit: Value = serde_json::from_str(include_str!("../compat/classic-on-demand.json"))?;
    // The mock clock is 1000. Exercise a stale record, first launch and a fresh record.
    for last in [879_i64, 0, 990] {
        let mut data = fixture()?;
        change_operator(&mut data, |op| {
            op[114..122].copy_from_slice(&last.to_le_bytes())
        })?;
        let h = Harness::start(data, json!({}), true).await?;
        let worker = h.open().await?;
        let directory = h.core.directory().await?;
        assert_eq!(directory.fresh, last == 990);
        assert_eq!(directory.quote("0.1").is_ok(), last == 990);
        assert!(directory.classic_quote("0.1", true).is_ok());
        assert!(h.mock.trace.lock().await.sent.is_empty());
        let (status, body) = worker.submit(&h.core, h.request()).await?;
        assert_eq!(status, 202);
        assert_eq!(body["state"], "submitted");
        assert_eq!(body["signature"], kit["signature"]);
        let trace = h.mock.trace.lock().await;
        assert!(trace.persisted_before_send);
        assert_eq!(json!(trace.sent), json!([kit["wire"]]));
        assert_eq!(json!(trace.previews), json!([kit["preview"]]));
        assert_eq!(json!(trace.messages), json!([kit["message"]]));
        let raw = STANDARD.decode(&trace.sent[0])?;
        assert!(raw.len() <= 1232);
        assert_eq!(raw[0], 1);
        assert_eq!(raw[65..], STANDARD.decode(&trace.messages[0])?);
        let tx: wincode::ReadResult<solana_transaction::versioned::VersionedTransaction> =
            wincode::deserialize_exact(&raw);
        let tx = tx.map_err(|_| anyhow::anyhow!("Invalid wire"))?;
        let keys = tx.message.static_account_keys();
        let ixs = tx.message.instructions();
        assert_eq!(tx.signatures.len(), 1);
        assert_eq!(tx.message.header().num_required_signatures, 1);
        assert_eq!(ixs.len(), 4);
        assert_eq!(
            keys[ixs[2].program_id_index as usize].to_string(),
            hurricash_server::POOL
        );
        assert_eq!(
            ixs[2].data[0..8],
            hurricash_server::disc("global", "heartbeat")
        );
        assert_eq!(ixs[2].data[8..], 2000u64.to_le_bytes());
        assert_eq!(keys[ixs[3].program_id_index as usize].to_string(), CLASSIC);
        assert_eq!(ixs[3].data[0], 2);
        assert_eq!(ixs[2].accounts[2], ixs[3].accounts[7]);
        assert_eq!(ixs[2].accounts[0], 0);
        assert_eq!(ixs[3].accounts[0], 0);
        drop(trace);
        // No second signature after a process restart or a transition from idle.
        let restarted = h.open().await?;
        let second = restarted.submit(&h.core, h.request()).await?;
        assert_eq!(second.1["state"], "submission_unknown");
        assert_eq!(second.1["signature"], kit["signature"]);
        assert_eq!(h.mock.trace.lock().await.sent.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn on_demand_never_renews_or_charges_for_rejected_requests() -> Result<()> {
    let mut stale = fixture()?;
    change_operator(&mut stale, |op| {
        op[114..122].copy_from_slice(&1i64.to_le_bytes())
    })?;
    for (controls, code) in [
        (json!({"balance":50_004_999}), 409),
        (json!({"fee":10_001,"balance":100_000_000}), 409),
        (json!({"decline":true}), 422),
        (json!({"missing":true}), 422),
        (json!({"paid":true}), 200),
        (json!({"absentPool":true}), 409),
    ] {
        let h = Harness::start(stale.clone(), controls, true).await?;
        let worker = h.open().await?;
        assert_eq!(worker.submit(&h.core, h.request()).await?.0, code);
        assert!(h.mock.trace.lock().await.sent.is_empty());
        assert!(!h.mock.file.exists());
    }
    let mut unstaked = stale.clone();
    change_operator(&mut unstaked, |op| {
        op[104..112].copy_from_slice(&1u64.to_le_bytes())
    })?;
    let mut low = stale.clone();
    let worker = low["worker"].as_str().context("Missing worker")?.to_owned();
    low["accounts"][worker]["lamports"] = json!(49_999_999);
    for (data, on_demand) in [(stale, false), (unstaked, true), (low, true)] {
        let h = Harness::start(data, json!({}), on_demand).await?;
        let worker = h.open().await?;
        assert!(worker.submit(&h.core, h.request()).await.is_err());
        let trace = h.mock.trace.lock().await;
        assert!(trace.sent.is_empty());
        assert!(trace.previews.is_empty());
        assert!(trace.messages.is_empty());
    }
    Ok(())
}
