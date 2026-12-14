//! Offline comparison against the SDK transaction encoder and the original worker.
mod common;
use anyhow::{Context, Result};
use axum::{Json, Router, extract::State, routing::post};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::FIXTURE_GENESIS;
use hurricash_server::{
    MAINNET, POOL, SYSTEM,
    chain::{Core, Quote},
    key, pda,
    prepared::{self, Point, Prepared, Rent, Request},
    transport::Rpc,
    wire::{Signer, message},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    process::Command,
    sync::{Arc, Mutex},
};
use tokio::{net::TcpListener, task::JoinHandle};

fn fixtures() -> Value {
    serde_json::from_str(include_str!("../compat/prepared.json")).unwrap()
}
fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}
fn packet(data: &Value, field: &str) -> Vec<u8> {
    STANDARD.decode(text(&data[field])).unwrap()
}
fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("Hurricash v1 test {label}")).into()
}
fn bytes(row: &Value) -> Vec<u8> {
    STANDARD.decode(text(&row["data"][0])).unwrap()
}
fn edit(row: &mut Value, change: impl FnOnce(&mut [u8])) {
    let mut data = bytes(row);
    change(&mut data);
    row["data"][0] = json!(STANDARD.encode(data));
}

struct Bank {
    data: Value,
    options: Value,
    previews: Vec<Value>,
    charges: Vec<Value>,
    sent: usize,
    snapshots: Vec<Value>,
}

impl Bank {
    fn reply(&mut self, method: &str, p: &Value) -> Value {
        let d = &self.data;
        let cfg = &self.options;
        let snapshot = |value: Value| json!({"context":{"slot":d["slot"]},"value":value});
        let read = |address: &Value| {
            let mut row = d["accounts"][text(address)].clone();
            if !row.is_null()
                && let Some(length) = p[1]["dataSlice"]["length"].as_u64()
            {
                assert_eq!(p[1]["dataSlice"]["offset"], 0);
                let mut data = bytes(&row);
                data.truncate(length as usize);
                row["data"][0] = json!(STANDARD.encode(data));
            }
            row
        };
        match method {
            "getGenesisHash" => d["genesis"].clone(),
            "getSlot" => d["slot"].clone(),
            "getLatestBlockhash" => {
                snapshot(json!({"blockhash":d["blockhash"],"lastValidBlockHeight":300}))
            }
            "getBlockHeight" => json!(cfg["height"].as_u64().unwrap_or(250)),
            "getAccountInfo" => snapshot(read(&p[0])),
            "getMultipleAccounts" => {
                self.snapshots.push(p.clone());
                snapshot(Value::Array(
                    p[0].as_array().unwrap().iter().map(read).collect(),
                ))
            }
            "getSignaturesForAddress" => {
                assert_eq!(p[0], d["spent"]);
                assert_eq!(p[1]["limit"], 16);
                json!([{"signature":d["statusSignature"],"err":null,"slot":220}])
            }
            "getTransaction" => {
                assert_eq!(p[1]["maxSupportedTransactionVersion"], 1);
                assert_eq!(p[1]["encoding"], "json");
                d["tx"].clone()
            }
            "getSignatureStatuses" => snapshot(json!([null])),
            "getBalance" => {
                assert_eq!(p[1]["minContextSlot"], d["slot"]);
                snapshot(d["accounts"][text(&p[0])]["lamports"].clone())
            }
            "getMinimumBalanceForRentExemption" => {
                assert_eq!(p[0], 233);
                json!(cfg["rent"].as_u64().unwrap_or(929_575))
            }
            "getFeeForMessage" => {
                assert_eq!(p[1]["minContextSlot"], d["slot"]);
                self.charges.push(p[0].clone());
                let count = STANDARD.decode(text(&p[0])).unwrap()[0] as u64;
                snapshot(cfg.get("fee").cloned().unwrap_or(json!(5000 * count)))
            }
            "simulateTransaction" => {
                assert_eq!(
                    p[1],
                    json!({"encoding":"base64","sigVerify":false,"commitment":"confirmed","minContextSlot":d["slot"]})
                );
                self.previews.push(p[0].clone());
                snapshot(cfg.get("preview").cloned().unwrap_or(json!({"err":null})))
            }
            "sendTransaction" => {
                self.sent += 1;
                Value::Null
            }
            method => panic!("Unexpected RPC method {method}"),
        }
    }
}

type Shared = Arc<Mutex<Bank>>;
async fn handler(State(bank): State<Shared>, Json(request): Json<Value>) -> Json<Value> {
    let result = bank
        .lock()
        .unwrap()
        .reply(text(&request["method"]), &request["params"]);
    Json(json!({"jsonrpc":"2.0","id":request["id"],"result":result}))
}

struct Server {
    core: Core,
    bank: Shared,
    server: JoinHandle<()>,
}

impl Server {
    async fn start(data: &Value, options: Value) -> Result<Self> {
        let bank = Arc::new(Mutex::new(Bank {
            data: data.clone(),
            options,
            previews: vec![],
            charges: vec![],
            sent: 0,
            snapshots: vec![],
        }));
        let app = Router::new()
            .route("/", post(handler))
            .with_state(bank.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let core = Core {
            rpc: Rpc::new(text(&data["genesis"]), vec![url], false)?,
            signer: Signer::from_seed(&seed("worker"))?,
            record: text(&data["record"]).to_owned(),
            endpoint: text(&data["endpoint"]).to_owned(),
            cap: 1_000_000,
            subsidy: 0,
            on_demand: false,
        };
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Ok(Self { core, bank, server })
    }
    fn rpc(&self) -> &Rpc {
        &self.core.rpc
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.server.abort();
        if !std::thread::panicking() {
            assert_eq!(self.bank.lock().unwrap().sent, 0)
        }
    }
}

fn request<'a>(
    d: &'a Value,
    core: &'a Core,
    terms: &'a Quote,
    point: &'a Point,
    packet: &'a [u8],
) -> Request<'a> {
    Request {
        core,
        id: "1",
        terms,
        buffer: text(&d["buffer"]),
        session: Some(text(&d["session"])),
        packet,
        recipient: text(&d["recipient"]),
        expiry: d["expiry"].as_u64().unwrap(),
        point,
        cap: core.cap,
    }
}

// Run enabled-path tests in a child test process. Other tests retain their original environment.
fn isolated(name: &str, verifier: Option<&std::path::Path>) -> Result<bool> {
    if env::var("HC_PREPARED_SELFTEST").as_deref() == Ok(name) {
        return Ok(false);
    }
    let mut command = Command::new(env::current_exe()?);
    command
        .args(["--exact", name, "--nocapture"])
        .env_clear()
        .env("HC_PREPARED_SELFTEST", name)
        .env("HC_QUALIFY_WITHDRAWALS", "1");
    if let Some(path) = verifier {
        command.env("HC_PROOF_VERIFIER", path);
    }
    let run = command.output()?;
    assert!(
        run.status.success() && String::from_utf8_lossy(&run.stdout).contains("1 passed"),
        "{} {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    Ok(true)
}

#[tokio::test]
async fn settlement_vectors() -> Result<()> {
    if isolated("settlement_vectors", None)? {
        return Ok(());
    }
    let d = fixtures();
    let s = Server::start(&d, json!({})).await?;
    assert!(prepared::enabled(&s.core));
    let point = prepared::checkpoint(s.rpc(), "1", &[1; 48]).await?;
    assert_eq!(hex::encode(point.commitment), d["point"]["commitment"]);
    assert_eq!(point.slot, d["point"]["slot"].as_u64().unwrap());
    let quoted = s.core.directory().await?.quote("1")?;
    assert_eq!(serde_json::to_value(&quoted)?, d["terms"]);
    let statement = packet(&d, "statement");
    let full = packet(&d, "packet");
    let base = request(&d, &s.core, &quoted, &point, &statement);
    let rent = Rent {
        payer: text(&d["payer"]),
        key: &seed("ticket"),
        ticket: None,
        signature: None,
    };
    let Prepared::Ticket(template) = prepared::build(base, Some(rent)).await? else {
        panic!("Expected a rent-payer ticket")
    };
    assert_eq!(template, d["template"]);
    assert!(s.bank.lock().unwrap().previews.is_empty());
    let approval = Rent {
        ticket: Some(text(&template["ticket"])),
        signature: Some(text(&d["attempts"]["co-signed"]["rentSignature"])),
        ..rent
    };
    let full_request = Request {
        packet: &full,
        session: None,
        ..base
    };
    for (kind, request, rent) in [
        ("statement", base, None),
        ("full", full_request, None),
        ("co-signed", base, Some(approval)),
    ] {
        let Prepared::Signed {
            wire,
            signature,
            last_valid_block_height,
            fee,
        } = prepared::build(request, rent).await?
        else {
            panic!("Expected a signed transaction")
        };
        let expected = &d["attempts"][kind];
        assert_eq!(STANDARD.encode(&wire), expected["wire"], "{kind}");
        assert_eq!(signature, expected["signature"]);
        assert_eq!(
            last_valid_block_height,
            expected["lastValidBlockHeight"].as_u64().unwrap()
        );
        assert_eq!(fee, expected["fee"].as_u64().unwrap());
        let bank = s.bank.lock().unwrap();
        assert_eq!(
            bank.charges.last().context("Missing fee estimate.")?,
            &json!(STANDARD.encode(message(&wire)?))
        );
    }
    let bank = s.bank.lock().unwrap();
    assert_eq!(bank.previews, d["previews"].as_array().unwrap().clone());
    assert_eq!(bank.charges[0], bank.charges[3]);
    Ok(())
}

#[tokio::test]
async fn receipt_vectors() -> Result<()> {
    let mut d = fixtures();
    let sig = text(&d["statusSignature"]).to_owned();
    let nullifier = &[2; 48];
    let s = Server::start(&d, json!({})).await?;
    assert_eq!(
        prepared::withdrawal_status(s.rpc(), "1", nullifier, None).await?,
        d["status"]["unspent"]
    );
    assert_eq!(
        prepared::withdrawal_status(s.rpc(), "1", nullifier, Some(&sig)).await?,
        d["status"]["tracked"]
    );
    assert!(
        prepared::withdrawal_status(s.rpc(), "1", nullifier, Some("bad"))
            .await
            .is_err()
    );
    let address = text(&d["spent"]).to_owned();
    for (kind, field) in [
        ("legacy", "oldSpend"),
        ("finalized", "paid"),
        ("pruned", "paid"),
    ] {
        d["accounts"][&address] = d[field].clone();
        if kind == "pruned" {
            d["tx"] = Value::Null
        }
        let s = Server::start(&d, json!({})).await?;
        assert_eq!(
            prepared::payout_receipt(s.rpc(), "1", nullifier).await?,
            Some(d["status"][kind]["receipt"].clone())
        );
        for candidate in [None, Some(sig.as_str())] {
            assert_eq!(
                prepared::withdrawal_status(s.rpc(), "1", nullifier, candidate).await?,
                d["status"][kind]
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_receipts_and_unrelated_history() -> Result<()> {
    let base = fixtures();
    let spent = text(&base["spent"]);
    let mut d = base.clone();
    for offset in [0usize, 8, 40, 88, 201, 226] {
        let mut row = d["paid"].clone();
        edit(&mut row, |b| b[offset] ^= 0x80);
        d["accounts"][spent] = row;
        let s = Server::start(&d, json!({})).await?;
        assert!(
            prepared::payout_receipt(s.rpc(), "1", &[2; 48])
                .await
                .is_err(),
            "offset {offset}"
        );
    }
    d["accounts"][spent] = d["paid"].clone();
    d["accounts"][spent]["owner"] = json!(SYSTEM);
    let s = Server::start(&d, json!({})).await?;
    assert!(
        prepared::payout_receipt(s.rpc(), "1", &[2; 48])
            .await
            .is_err()
    );
    d["accounts"][spent] = base["accounts"][text(&d["payer"])].clone();
    let s = Server::start(&d, json!({})).await?;
    assert_eq!(
        prepared::payout_receipt(s.rpc(), "1", &[2; 48]).await?,
        None
    );
    d["accounts"][spent] = d["paid"].clone();
    for (field, value) in [
        ("/meta/err", json!("failed")),
        ("/slot", json!(221)),
        (
            "/transaction/signatures/0",
            base["attempts"]["statement"]["signature"].clone(),
        ),
        ("/transaction/message/instructions/0/accounts/4", json!(1)),
        ("/transaction/message/instructions/0/accounts/9", json!(3)),
        ("/transaction/message/instructions/0/data", json!("1")),
    ] {
        d["tx"] = base["tx"].clone();
        *d["tx"].pointer_mut(field).unwrap() = value;
        let s = Server::start(&d, json!({})).await?;
        assert_eq!(
            prepared::withdrawal_status(s.rpc(), "1", &[2; 48], None).await?,
            base["status"]["pruned"],
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn checkpoint_search_stays_in_last_sixty_four_entries() -> Result<()> {
    let mut d = fixtures();
    let pool = key(text(&d["pool"]))?;
    let name = text(&d["pool"]).to_owned();
    let page = d["accounts"][text(&d["page"])].clone();
    let entry = d["accounts"][text(&d["entry"])].clone();
    let total = 67u32;
    edit(&mut d["accounts"][&name], |b| {
        b[144..148].copy_from_slice(&total.to_le_bytes());
        b[96..144].fill((total - 1) as u8)
    });
    for index in 0..total {
        let number = index / 32;
        let nth = pda(POOL, &[b"page", &pool, &number.to_le_bytes()])?;
        if index % 32 == 0 {
            d["accounts"][&nth] = page.clone();
            edit(&mut d["accounts"][&nth], |b| {
                b[40..44].copy_from_slice(&number.to_le_bytes());
                b[44..48].copy_from_slice(&(total - index).min(32).to_le_bytes());
            });
        }
        let commitment = [index as u8 + 1; 48];
        edit(&mut d["accounts"][&nth], |b| {
            let offset = 48 + 48 * (index % 32) as usize;
            b[offset..offset + 48].copy_from_slice(&commitment);
        });
        let address = pda(
            POOL,
            &[b"entry", &pool, &commitment[..32], &commitment[32..]],
        )?;
        d["accounts"][&address] = entry.clone();
        edit(&mut d["accounts"][&address], |b| {
            b[72..76].copy_from_slice(&index.to_le_bytes());
            b[76..124].copy_from_slice(&commitment);
            b[124..172].fill(index as u8)
        });
    }
    let s = Server::start(&d, json!({})).await?;
    for (root, expected, limit) in [(66, 67, 1), (3, 4, 64), (32, 33, 64)] {
        let found = prepared::checkpoint(s.rpc(), "1", &[root; 48]).await?;
        assert_eq!(found.commitment, [expected; 48]);
        let bank = s.bank.lock().unwrap();
        assert_eq!(
            bank.snapshots.last().unwrap()[0].as_array().unwrap().len(),
            limit
        );
    }
    let err = prepared::checkpoint(s.rpc(), "1", &[2; 48])
        .await
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "Checkpoint expired.");
    let nth = pda(POOL, &[b"page", &pool, &1u32.to_le_bytes()])?;
    edit(&mut d["accounts"][&nth], |b| b[44..48].fill(0));
    let s = Server::start(&d, json!({})).await?;
    assert!(prepared::checkpoint(s.rpc(), "1", &[32; 48]).await.is_err());
    Ok(())
}

#[tokio::test]
async fn budget_and_signature_guards_before_preflight() -> Result<()> {
    if isolated("budget_and_signature_guards_before_preflight", None)? {
        return Ok(());
    }
    let d = fixtures();
    let s = Server::start(&d, json!({})).await?;
    let point = prepared::checkpoint(s.rpc(), "1", &[1; 48]).await?;
    let terms = s.core.directory().await?.quote("1")?;
    let statement = packet(&d, "statement");
    let base = request(&d, &s.core, &terms, &point, &statement);
    let ticket = text(&d["template"]["ticket"]);
    let rent = Rent {
        payer: text(&d["payer"]),
        key: &seed("ticket"),
        ticket: Some(ticket),
        signature: Some(text(&d["attempts"]["co-signed"]["rentSignature"])),
    };
    let malformed = ticket.replacen(".300.", ".0300.", 1);
    let altered = ticket.replacen(".300.", ".301.", 1);
    for bad in [
        Rent {
            ticket: Some(&malformed),
            ..rent
        },
        Rent {
            ticket: Some(&altered),
            ..rent
        },
        Rent {
            signature: Some(text(&d["statusSignature"])),
            ..rent
        },
        Rent {
            signature: None,
            ..rent
        },
        Rent {
            ticket: None,
            ..rent
        },
        Rent {
            payer: s.core.signer.address(),
            ..rent
        },
        Rent {
            key: &[0; 32],
            ..rent
        },
    ] {
        assert!(prepared::build(base, Some(bad)).await.is_err());
    }
    let mut changed = statement.clone();
    changed[48] ^= 1;
    let mut altered_terms = terms.clone();
    altered_terms.fee_bps += 1;
    for bad in [
        Request {
            session: None,
            ..base
        },
        Request {
            packet: &changed,
            ..base
        },
        Request {
            recipient: SYSTEM,
            ..base
        },
        Request {
            expiry: base.expiry + 1,
            ..base
        },
        Request {
            terms: &altered_terms,
            ..base
        },
        Request { cap: 0, ..base },
        Request {
            cap: s.core.cap + 1,
            ..base
        },
        Request {
            cap: 934_574,
            ..base
        },
    ] {
        assert!(prepared::build(bad, None).await.is_err());
    }
    assert!(s.bank.lock().unwrap().previews.is_empty());
    for (cfg, co_signed) in [
        (json!({"fee":null}), false),
        (json!({"fee":0}), false),
        (json!({"fee":9_007_199_254_740_992u64}), false),
        (json!({"rent":929_576}), true),
        (json!({"fee":10_001}), true),
        (json!({"height":301}), true),
        (json!({"preview":{}}), false),
        (json!({"preview":{"err":"InstructionError"}}), true),
    ] {
        let server = Server::start(&d, cfg.clone()).await?;
        let outcome = prepared::build(
            Request {
                core: &server.core,
                ..base
            },
            co_signed.then_some(rent),
        )
        .await;
        assert!(outcome.is_err(), "{cfg}");
        assert_eq!(
            server.bank.lock().unwrap().previews.len(),
            usize::from(cfg.get("preview").is_some())
        );
    }
    let success = prepared::build(
        Request {
            cap: 934_575,
            ..base
        },
        None,
    )
    .await?;
    assert!(matches!(success, Prepared::Signed { fee: 5000, .. }));
    let success = prepared::build(
        Request {
            cap: 10_000,
            ..base
        },
        Some(rent),
    )
    .await?;
    assert!(matches!(success, Prepared::Signed { fee: 10_000, .. }));
    Ok(())
}

#[tokio::test]
async fn session_and_liveness_must_still_match() -> Result<()> {
    if isolated("session_and_liveness_must_still_match", None)? {
        return Ok(());
    }
    let original = fixtures();
    let terms: Quote = serde_json::from_value(original["terms"].clone())?;
    let point = Point {
        commitment: [3; 48],
        slot: 250,
    };
    let statement = packet(&original, "statement");
    let rent = Rent {
        payer: text(&original["payer"]),
        key: &seed("ticket"),
        ticket: None,
        signature: None,
    };
    for condition in [
        "spent", "worker", "payer", "early", "session", "upload", "buffer", "expired",
    ] {
        let mut d = original.clone();
        let accounts = &mut d["accounts"];
        match condition {
            "spent" => accounts[text(&original["spent"])] = original["paid"].clone(),
            "worker" => accounts[text(&original["worker"])]["lamports"] = json!(50_934_574),
            "payer" => accounts[text(&original["payer"])]["lamports"] = json!(929_574),
            "early" => d["slot"] = json!(501),
            "session" => edit(&mut accounts[text(&original["session"])], |b| b[421] = 0),
            "upload" => edit(&mut accounts[text(&original["upload"])], |b| b[80] = 0),
            "buffer" => edit(&mut accounts[text(&original["buffer"])], |b| b[8] ^= 1),
            "expired" => edit(&mut accounts[text(&original["record"])], |b| {
                b[114..122].copy_from_slice(&879i64.to_le_bytes())
            }),
            _ => unreachable!(),
        }
        let s = Server::start(&d, json!({})).await?;
        let base = request(&d, &s.core, &terms, &point, &statement);
        assert!(
            prepared::build(base, (condition == "payer").then_some(rent))
                .await
                .is_err(),
            "{condition}"
        );
        assert!(s.bank.lock().unwrap().previews.is_empty());
    }
    let s = Server::start(&original, json!({})).await?;
    let mut core = s.core.clone();
    core.on_demand = true;
    assert!(!prepared::enabled(&core));
    let blocked = request(&original, &core, &terms, &point, &statement);
    assert!(prepared::build(blocked, None).await.is_err());
    assert!(s.bank.lock().unwrap().snapshots.is_empty());
    core.on_demand = false;
    core.cap = 0;
    assert!(!prepared::enabled(&core));
    core.cap = 10000;
    for genesis in [
        MAINNET,
        FIXTURE_GENESIS,
        "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
    ] {
        core.rpc = Rpc::new(genesis, vec!["http://127.0.0.1:8000".to_owned()], false)?;
        assert!(!prepared::enabled(&core));
    }
    core.rpc = Rpc::new(
        FIXTURE_GENESIS,
        vec!["https://unregistered.example.invalid".to_owned()],
        false,
    )?;
    assert!(!prepared::enabled(&core));

    // Host-only registry URLs acquire a slash when the worker parses its configuration.
    let mut d = original.clone();
    let endpoint = "https://relay.example.test";
    edit(&mut d["accounts"][text(&original["record"])], |b| {
        b[130..134].copy_from_slice(&(endpoint.len() as u32).to_le_bytes());
        b[134..].fill(0);
        b[134..134 + endpoint.len()].copy_from_slice(endpoint.as_bytes());
    });
    let mut host_only = Server::start(&d, json!({})).await?;
    host_only.core.endpoint = format!("{endpoint}/");
    let terms = host_only.core.directory().await?.quote("1")?;
    let req = request(&d, &host_only.core, &terms, &point, &statement);
    assert!(matches!(
        prepared::build(req, None).await?,
        Prepared::Signed { .. }
    ));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn proof_verifier_stdin_and_exit_code() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempfile::tempdir()?;
    let verifier = dir.path().join("verify");
    fs::write(
        &verifier,
        r#"#!/bin/sh
test "$1" = verify-stdin &&
test -z "$HC_QUALIFY_WITHDRAWALS" &&
test "$(/usr/bin/wc -c)" -eq 496
"#,
    )?;
    fs::set_permissions(&verifier, fs::Permissions::from_mode(0o700))?;
    if isolated("proof_verifier_stdin_and_exit_code", Some(&verifier))? {
        return Ok(());
    }
    let d = fixtures();
    let proof = packet(&d, "packet");
    assert!(prepared::verify_public_proof(&proof).await?);
    assert!(!prepared::verify_public_proof(&proof[1..]).await?);
    assert!(!prepared::verify_public_proof(&proof[..240]).await?);
    Ok(())
}
