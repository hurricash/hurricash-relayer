//! Compare the worker transport with the TypeScript SDK's recorded loopback traffic.
//! The test never connects to a non-loopback provider.
mod common;
use anyhow::{Context, Result, ensure};
use axum::body::{Body, to_bytes};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::FIXTURE_GENESIS;
use hurricash_server::{
    MAINNET, SYSTEM,
    transport::{Rpc, retry_after, unknown_signature, unsupported},
};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::Notify,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

type Handler = dyn Fn(usize, Value) -> Result<Value> + Send + Sync;
struct Peer {
    url: String,
    task: JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Peer {
    async fn start(
        handler: impl Fn(usize, Value) -> Result<Value> + Send + Sync + 'static,
    ) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let handler: Arc<Handler> = Arc::new(handler);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let handler = handler.clone();
                connections.spawn(async move {
                    let service = service_fn(move |request| serve(request, handler.clone()));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
                while connections.try_join_next().is_some() {}
            }
        });
        Ok(Self { url, task })
    }

    fn rpc(&self, count: usize, primary: bool) -> Result<Rpc> {
        let endpoints = (0..count).map(|i| format!("{}{i}", self.url)).collect();
        Rpc::new(FIXTURE_GENESIS, endpoints, primary)
    }
}

async fn serve(req: Request<Incoming>, handler: Arc<Handler>) -> Result<Response<Body>> {
    ensure!(req.method() == hyper::Method::POST);
    ensure!(req.headers()["content-type"] == "application/json");
    ensure!(!req.headers().contains_key("authorization"));
    let index = req.uri().path()[1..].parse()?;
    let bytes = to_bytes(Body::new(req.into_body()), 16384).await?;
    let call: Value = serde_json::from_slice(&bytes)?;
    ensure!(call["jsonrpc"] == "2.0" && call["id"].is_string());
    let id = call["id"].clone();
    let mut reply = handler(index, call)?;
    if reply.get("drop").is_some() {
        anyhow::bail!("Close the socket before the response")
    }
    if let Some(ms) = reply.get("delay").and_then(Value::as_u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    if let Some(code) = reply.get("http").and_then(Value::as_u64) {
        let mut response = Response::builder().status(u16::try_from(code)?);
        if let Some(retry) = reply["retry"].as_str() {
            response = response.header("retry-after", retry);
        }
        if let Some(location) = reply["location"].as_str() {
            response = response.header("location", location);
        }
        return Ok(response.body(Body::empty())?);
    }
    if reply.get("malformed").is_some() {
        return Ok(Response::new(Body::from("{")));
    }
    if let Some(size) = reply["size"].as_u64() {
        // The JSON envelope remains valid at both sides of the byte limit.
        let mut bytes = serde_json::to_vec(&json!({"id":id,"jsonrpc":"2.0","result":42}))?;
        bytes.resize(size.try_into()?, b' ');
        let mut response = Response::builder();
        if reply["chunked"] == true {
            response = response.header("transfer-encoding", "chunked");
        }
        return Ok(response.body(Body::from(bytes))?);
    }
    if reply.get("wrongId").is_some() {
        reply = json!({"id":"mismatched","result":1});
    } else {
        reply["id"] = id;
    }
    reply["jsonrpc"] = json!("2.0");
    Ok(Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(reply.to_string()))?)
}

fn recording() -> Result<Vec<Value>> {
    let fixtures: Value = serde_json::from_str(include_str!("../compat/wire.json"))?;
    let packet = |name: &str| -> Result<&str> {
        fixtures["cases"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["name"] == name))
            .and_then(|row| row["wire"].as_str())
            .context("wire fixture")
    };
    let legacy = packet("classic")?;
    let v1 = packet("v1-3739")?;
    let message = STANDARD.decode(legacy)?;
    let message_v1 = STANDARD.decode(v1)?;
    assert_eq!(message_v1.len(), 4096);
    let dict = json!({
        "$genesis":FIXTURE_GENESIS,"$other":MAINNET,"$account":fixtures["payer"],
        "$legacy":legacy,"$v1":v1,"$b58":bs58::encode(&message).into_string(),
        "$sig":bs58::encode(&message[1..65]).into_string(),
        "$v1sig":bs58::encode(&message_v1[message_v1.len()-64..]).into_string()
    });
    let mut cases: Vec<Value> = serde_json::from_str(include_str!("../compat/transport.json"))?;
    fn expand(value: &mut Value, dict: &Value) {
        match value {
            Value::String(s) if s.starts_with('$') => {
                assert!(dict.get(&*s).is_some());
                *value = dict[&*s].clone();
            }
            Value::Array(items) => items.iter_mut().for_each(|v| expand(v, dict)),
            Value::Object(map) => map.values_mut().for_each(|v| expand(v, dict)),
            _ => (),
        }
    }
    for case in &mut cases {
        expand(case, &dict);
    }
    Ok(cases)
}

#[derive(Default)]
struct Script {
    incoming: VecDeque<Value>,
    outgoing: Vec<Value>,
}

fn outcome(raw: Result<Value>) -> Result<Value> {
    let error = match raw {
        Ok(value) => return Ok(json!({"result":value})),
        Err(e) => e,
    };
    ensure!(!format!("{error:?}").contains("synthetic diagnostic"));
    let text = error.to_string();
    let kind = if unsupported(&error) {
        "unsupported"
    } else {
        text.strip_prefix("RPC ")
            .context("Unexpected error")?
            .split(' ')
            .next()
            .context("No error name")?
    };
    let mut out = json!({"kind":kind,"retry":retry_after(&error)});
    if let Some(signature) = unknown_signature(&error) {
        out["signature"] = json!(signature);
    }
    Ok(out)
}

#[tokio::test]
async fn replays_sdk_routing_and_exact_signed_submission_bytes() -> Result<()> {
    let script = Arc::new(Mutex::new(Script::default()));
    let server_script = script.clone();
    let peer = Peer::start(move |index, call| {
        let mut script = server_script
            .lock()
            .map_err(|_| anyhow::anyhow!("Trace lock"))?;
        script
            .outgoing
            .push(json!({"index":index,"method":call["method"],"params":call["params"]}));
        script
            .incoming
            .pop_front()
            .context("Unexpected extra request")
    })
    .await?;
    let cases = recording()?;
    let mut counts = (0usize, 0usize, 0usize);
    for case in cases {
        let name = case["name"].as_str().context("scenario name")?;
        let rpc = peer.rpc(
            case["count"].as_u64().context("count")? as usize,
            case["primary"].as_bool().context("mode")?,
        )?;
        counts.0 += 1;
        for step in case["steps"].as_array().context("steps")? {
            let calls = step["calls"].as_array().context("calls")?;
            let mut expected = Vec::new();
            {
                let mut script = script.lock().map_err(|_| anyhow::anyhow!("Trace lock"))?;
                for call in calls {
                    let mut request = call.clone();
                    let reply = request
                        .as_object_mut()
                        .context("request")?
                        .remove("reply")
                        .context("reply")?;
                    expected.push(request);
                    script.incoming.push_back(reply);
                }
            }
            let method = step["method"].as_str().context("method")?;
            let raw = timeout(
                Duration::from_secs(3),
                rpc.call(method, step["params"].clone()),
            )
            .await
            .with_context(|| format!("{name} {method} took too long"))?;
            let actual = outcome(raw)?;
            let mut script = script.lock().map_err(|_| anyhow::anyhow!("Trace lock"))?;
            assert_eq!(
                script.outgoing, expected,
                "{name} {method} peer and exact payload"
            );
            assert_eq!(actual, step["answer"], "{name} {method} result");
            assert!(script.incoming.is_empty(), "{name} unconsumed responses");
            counts.1 += 1;
            counts.2 += script.outgoing.len();
            script.outgoing.clear();
        }
    }
    assert_eq!(counts, (38, 68, 160));
    Ok(())
}

#[tokio::test]
async fn read_sharing_preserves_independent_cancellation_and_releases_abandoned_keys() -> Result<()>
{
    let started = Arc::new(Notify::new());
    let count = Arc::new(AtomicUsize::new(0));
    let first = started.clone();
    let calls = count.clone();
    let peer = Peer::start(move |_, call| {
        if call["method"] == "getGenesisHash" {
            return Ok(json!({"result":FIXTURE_GENESIS}));
        }
        let n = calls.fetch_add(1, SeqCst) + 1;
        first.notify_one();
        Ok(json!({"result":n, "delay":40}))
    })
    .await?;
    let rpc = peer.rpc(1, false)?;
    let replica = rpc.clone();
    let cancel = || async {
        tokio::select! {
            _ = started.notified() => Ok(()),
            outcome = rpc.call("getSlot", json!([])) => anyhow::bail!("Unexpected early reply {outcome:?}"),
        }
    };
    let (a, b, c) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            cancel(),
            rpc.call("getSlot", json!([])),
            replica.call("getSlot", json!([]))
        )
    })
    .await?;
    a?;
    assert_eq!((b?, c?), (json!(1), json!(1)));
    assert_eq!(count.load(SeqCst), 1);
    // A new caller must not join a canceled read whose task is still winding down.
    timeout(Duration::from_secs(3), cancel()).await??;
    assert_eq!(rpc.call("getSlot", json!([])).await?, 3);
    let (a, b) = tokio::join!(
        rpc.call("getBalance", json!(["a"])),
        rpc.call("getBalance", json!(["b"]))
    );
    assert_ne!(a?, b?);
    let (a, b) = tokio::join!(
        rpc.call("simulateTransaction", json!(["a"])),
        rpc.call("simulateTransaction", json!(["a"]))
    );
    assert_ne!(a?, b?);
    assert_eq!(count.load(SeqCst), 7);
    Ok(())
}

#[tokio::test]
async fn single_loopback_peer_works_with_public_or_custom_genesis_and_exact_u64() -> Result<()> {
    for genesis in [MAINNET, SYSTEM] {
        let peer = Peer::start(move |_, call| {
            Ok(match call["method"].as_str() {
                Some("getGenesisHash") => json!({"result":genesis}),
                Some("getBalance") => json!({"result":{"context":{"slot":1},"value":u64::MAX}}),
                Some("getFeeForMessage") => {
                    ensure!(call["params"][1]["minContextSlot"] == 1);
                    json!({"result":{"context":{"slot":2},"value":5_000}})
                }
                _ => anyhow::bail!("Unexpected method"),
            })
        })
        .await?;
        let rpc = Rpc::new(genesis, vec![format!("{}0", peer.url)], false)?;
        assert_eq!(rpc.call("getGenesisHash", json!([])).await?, genesis);
        assert_eq!(
            rpc.call("getBalance", json!([SYSTEM])).await?["value"],
            u64::MAX
        );
        assert_eq!(
            rpc.call("getFeeForMessage", json!(["AA=="])).await?["value"],
            5_000
        );
    }
    Ok(())
}

#[tokio::test]
async fn rate_limits_cross_client_boundaries_but_do_not_block_backups() -> Result<()> {
    let visits = Arc::new(AtomicUsize::new(0));
    let calls = visits.clone();
    let peer = Peer::start(move |index, call| {
        if call["method"] == "getGenesisHash" {
            return Ok(json!({"result":FIXTURE_GENESIS}));
        }
        if index == 0 && calls.fetch_add(1, SeqCst) == 0 {
            return Ok(json!({"http":429,"retry":"1"}));
        }
        Ok(json!({"result":{"context":{"slot":10},"value":index}}))
    })
    .await?;
    let primary = peer.rpc(2, true)?;
    let secondary = peer.rpc(2, true)?;
    for client in [&primary, &secondary] {
        let result = client.call("getBalance", json!([SYSTEM])).await?;
        assert_eq!(result["value"], 1);
    }
    assert_eq!(visits.load(SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(1010)).await;
    let result = secondary.call("getBalance", json!([SYSTEM])).await?;
    assert_eq!(result["value"], 0);
    assert_eq!(visits.load(SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn validates_reply_size_for_content_length_and_chunked_responses() -> Result<()> {
    const LIMIT: usize = 16 * 1024 * 1024;
    for chunked in [false, true] {
        let peer = Peer::start(move |_, call| {
            if call["method"] == "getGenesisHash" {
                return Ok(json!({"result":FIXTURE_GENESIS}));
            }
            Ok(json!({"size":call["params"][0],"chunked":chunked}))
        })
        .await?;
        let rpc = peer.rpc(1, false)?;
        assert_eq!(rpc.call("getBalance", json!([LIMIT])).await?, 42);
        let result = rpc.call("getBalance", json!([LIMIT + 1])).await;
        let err = result.err().context("Oversized reply accepted")?;
        assert_eq!(err.to_string(), "RPC response");
        assert_eq!(retry_after(&err), Some(1));
    }
    Ok(())
}

#[tokio::test]
async fn redirects_do_not_forward_requests_or_reveal_credentials() -> Result<()> {
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed = attempts.clone();
    let peer = Peer::start(move |index, call| {
        observed.fetch_add(1, SeqCst);
        if call["method"] == "getGenesisHash" {
            return Ok(json!({"result":FIXTURE_GENESIS}));
        }
        Ok(match index {
            0 => json!({"http":307,"location":"/1?api-key=synthetic"}),
            _ => json!({"result":50}),
        })
    })
    .await?;
    let rpc = Rpc::new(
        FIXTURE_GENESIS,
        vec![format!("{}0?api-key=synthetic", peer.url)],
        false,
    )?;
    let error = rpc
        .call("getSlot", json!([]))
        .await
        .err()
        .context("Followed redirect")?;
    assert_eq!(attempts.load(SeqCst), 2);
    assert_eq!(error.to_string(), "RPC network");
    assert!(!format!("{error:?}").contains("synthetic"));
    Ok(())
}

fn signed_submission(base58: bool) -> Result<Value> {
    let cases = recording()?;
    let name = if base58 {
        "base58 signed legacy"
    } else {
        "read then verified write"
    };
    let row = cases
        .iter()
        .find(|c| c["name"] == name)
        .context("Submission scenario")?;
    let step = row["steps"]
        .as_array()
        .context("Steps")?
        .last()
        .context("Submission step")?;
    ensure!(step["method"] == "sendTransaction");
    Ok(step.clone())
}

#[tokio::test]
async fn invalid_encoding_or_unknown_method_is_rejected_before_dispatch() -> Result<()> {
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed = attempts.clone();
    let peer = Peer::start(move |_, _| {
        observed.fetch_add(1, SeqCst);
        Ok(json!({"result":FIXTURE_GENESIS}))
    })
    .await?;
    let rpc = peer.rpc(1, false)?;
    let legacy = signed_submission(true)?;
    for encoding in [json!(58), json!(false), json!("unknown"), json!({})] {
        let params = json!([legacy["params"][0], {"encoding":encoding}]);
        let error = rpc
            .call("sendTransaction", params)
            .await
            .err()
            .context("Invalid encoding accepted")?;
        assert_eq!(error.to_string(), "RPC response");
        assert_eq!(retry_after(&error), None);
    }
    assert!(rpc.call("requestAirdrop", json!([])).await.is_err());
    assert!(rpc.call("getBalance", json!({})).await.is_err());
    assert_eq!(attempts.load(SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn malformed_or_stale_receipts_never_trigger_another_broadcast() -> Result<()> {
    let step = signed_submission(false)?;
    let sig = step["answer"]["result"]
        .as_str()
        .context("Expected signature")?;
    for status in [
        json!({"context":{"slot":70},"value":[{"slot":0}]}),
        json!({"context":{"slot":70},"value":[{"slot":71}]}),
        json!({"context":{"slot":70},"value":[{}]}),
        json!({"context":{"slot":70},"value":[]}),
        json!({"context":{"slot":54},"value":[null]}),
        json!({"value":[null]}),
    ] {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let seen = trace.clone();
        let peer = Peer::start(move |index, call| {
            seen.lock()
                .map_err(|_| anyhow::anyhow!("Trace lock"))?
                .push(json!([index, call["method"], call["params"]]));
            Ok(match call["method"].as_str() {
                Some("getGenesisHash") => json!({"result":FIXTURE_GENESIS}),
                Some("getSlot") => json!({"result":55}),
                Some("sendTransaction") => json!({"drop":true}),
                Some("getSignatureStatuses") => json!({"result":status}),
                _ => anyhow::bail!("Unexpected request"),
            })
        })
        .await?;
        let rpc = peer.rpc(2, true)?;
        assert_eq!(rpc.call("getSlot", json!([])).await?, 55);
        let error = rpc
            .call("sendTransaction", step["params"].clone())
            .await
            .err()
            .context("Inconclusive receipt reported success")?;
        assert_eq!(unknown_signature(&error), Some(sig));
        assert_eq!(retry_after(&error), None);
        let mut sent = step["params"].clone();
        sent[1]["minContextSlot"] = json!(55);
        let observed = trace.lock().map_err(|_| anyhow::anyhow!("Trace lock"))?;
        assert_eq!(
            observed.as_slice(),
            &[
                json!([0, "getGenesisHash", []]),
                json!([0, "getSlot", []]),
                json!([0, "getGenesisHash", []]),
                json!([0, "sendTransaction", sent]),
                json!([1, "getGenesisHash", []]),
                json!([1,"getSignatureStatuses",[[sig],{"searchTransactionHistory":true}]])
            ]
        );
    }
    Ok(())
}
