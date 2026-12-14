//! Same-origin Solana RPC for the web client. Only approved methods and fields cross this boundary.
use crate::{
    POOL, guards::signed_pool_transaction, helius_url, http, http_client, key, signature_bytes,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::Response,
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Semaphore};
use url::Url;
use zeroize::Zeroizing;

const REQUEST_LIMIT: usize = 8192;
const RESPONSE_LIMIT: usize = 2 * 1024 * 1024;
const MAX_SAFE: i64 = 9_007_199_254_740_991;

#[derive(Default)]
struct Rate {
    calls: VecDeque<Instant>,
    last_submission: Option<Instant>,
}

impl Rate {
    fn take(&mut self, submit: bool, now: Instant) -> bool {
        let recent = |then: &Instant| now.duration_since(*then) < Duration::from_secs(1);
        while self.calls.front().is_some_and(|v| !recent(v)) {
            self.calls.pop_front();
        }
        if self.calls.len() >= 6 || (submit && self.last_submission.as_ref().is_some_and(recent)) {
            return false;
        }
        self.calls.push_back(now);
        if submit {
            self.last_submission = Some(now);
        }
        true
    }
}

pub struct Proxy {
    client: reqwest::Client,
    endpoint: Url,
    secret: Zeroizing<String>,
    rate: Mutex<Rate>,
    active: Semaphore,
}

impl Proxy {
    pub fn from_file(file: &Path) -> Result<Self> {
        Self::new(helius_url(file)?)
    }

    fn new(endpoint: Url) -> Result<Self> {
        let secret = endpoint
            .query_pairs()
            .find(|(k, _)| k == "api-key")
            .context("Missing credential")?
            .1
            .into_owned();
        Ok(Self {
            client: http_client()?,
            endpoint,
            secret: Zeroizing::new(secret),
            rate: Mutex::default(),
            active: Semaphore::new(8),
        })
    }

    // Only loopback fixtures can use a custom URL. The service entry point always uses from_file.
    pub fn loopback_fixture(port: u16) -> Result<Self> {
        Self::new(Url::parse(&format!(
            "http://127.0.0.1:{port}/?api-key=synthetic-rpc-credential"
        ))?)
    }

    pub fn router(self) -> Router {
        Router::new().fallback(handle).with_state(Arc::new(self))
    }

    async fn forward(&self, data: Value) -> Result<String, StatusCode> {
        let id = &data["id"];
        let method = &data["method"];
        let payload = json!({"jsonrpc":"2.0","id":id,"method":method,"params":data["params"]});
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .json(&payload)
            .timeout(Duration::from_millis(4900))
            .send()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|v| v > RESPONSE_LIMIT as u64)
        {
            return Err(StatusCode::BAD_GATEWAY);
        }
        let mut buf = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?
        {
            if chunk.len() > RESPONSE_LIMIT - buf.len() {
                return Err(StatusCode::BAD_GATEWAY);
            }
            buf.extend_from_slice(&chunk);
        }
        filtered_reply(id, &buf, &self.secret).map_err(|_| StatusCode::BAD_GATEWAY)
    }

    async fn serve(&self, req: Request) -> Result<String, StatusCode> {
        use StatusCode as S;
        if req.method() != Method::POST
            || req.uri().path_and_query().map(|p| p.as_str()) != Some("/rpc/mainnet")
        {
            return Err(S::NOT_FOUND);
        }
        let h = req.headers();
        if !http::json_type(h) {
            return Err(S::UNSUPPORTED_MEDIA_TYPE);
        }
        if http::header(h, "sec-fetch-site") != Some("same-origin")
            || h.get_all("sec-fetch-site").iter().count() != 1
            || h.get_all("origin").iter().count() > 1
            || (h.contains_key("origin")
                && !matches!(
                    http::header(h, "origin"),
                    Some("" | "null" | "https://hurri.cash")
                ))
        {
            return Err(S::FORBIDDEN);
        }
        if http::header(h, "content-length")
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|n| n > REQUEST_LIMIT as u64)
        {
            return Err(S::PAYLOAD_TOO_LARGE);
        }
        let _permit = self
            .active
            .try_acquire()
            .map_err(|_| S::TOO_MANY_REQUESTS)?;
        let buf = http::read(req.into_body(), REQUEST_LIMIT, 8).await?;
        let mut data: Value = serde_json::from_slice(&buf).map_err(|_| S::BAD_REQUEST)?;
        if let Some(number) = safe_number(&data["id"]) {
            data["id"] = json!(number);
        }
        if data["jsonrpc"] != "2.0"
            || !(data["id"].is_i64() && safe_number(&data["id"]).is_some()
                || data["id"]
                    .as_str()
                    .is_some_and(|s| s.encode_utf16().count() <= 96))
        {
            return Err(S::FORBIDDEN);
        }
        let method = data["method"].as_str().ok_or(S::FORBIDDEN)?;
        let params = data["params"].as_array().ok_or(S::FORBIDDEN)?;
        if !allowed(method, params).map_err(|_| S::BAD_REQUEST)? {
            return Err(S::FORBIDDEN);
        }
        if !self
            .rate
            .lock()
            .await
            .take(method == "sendTransaction", Instant::now())
        {
            return Err(S::TOO_MANY_REQUESTS);
        }
        self.forward(data).await
    }
}

fn safe_number(n: &Value) -> Option<i64> {
    n.as_f64()
        .filter(|v| v.fract() == 0.0 && v.abs() <= MAX_SAFE as f64)
        .map(|v| v as i64)
}

fn allowed(method: &str, params: &[Value]) -> Result<bool, ()> {
    let key_valid = |value: &Value| value.as_str().is_some_and(|s| key(s).is_ok());
    let options = |v: &Value| v["encoding"] == "base64";
    Ok(match (method, params) {
        ("getGenesisHash" | "getSlot" | "getLatestBlockhash", []) => true,
        ("getSlot" | "getLatestBlockhash", [cfg]) => cfg.is_object(),
        ("getAccountInfo", [address, cfg]) => key_valid(address) && options(cfg),
        ("getMultipleAccounts", [keys, cfg]) => {
            options(cfg)
                && keys
                    .as_array()
                    .is_some_and(|ks| (1..=100).contains(&ks.len()) && ks.iter().all(key_valid))
        }
        ("getProgramAccounts", [program, cfg]) => {
            program == POOL
                && options(cfg)
                && cfg["filters"]
                    .as_array()
                    .is_some_and(|fs| fs.len() == 2 && fs.iter().all(|f| f["memcmp"].is_object()))
        }
        ("getSignatureStatuses", [sigs] | [sigs, _]) => sigs.as_array().is_some_and(|s| {
            s.len() == 1 && s[0].as_str().is_some_and(|v| signature_bytes(v).is_ok())
        }),
        ("sendTransaction", [Value::String(wire), cfg])
            if options(cfg) && cfg["skipPreflight"] == false =>
        {
            signed_pool_transaction(wire)?
        }
        _ => false,
    })
}

fn filtered_reply(id: &Value, buf: &[u8], secret: &str) -> Result<String> {
    let mut value: Value = serde_json::from_slice(buf)?;
    let text = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| v.to_string())
    };
    ensure!(
        value["jsonrpc"] == "2.0"
            && value.get("id").is_some_and(|v| text(v) == text(id))
            && (value.get("result").is_some() ^ value.get("error").is_some()),
        "Invalid response"
    );
    let result = if let Some(error) = value.get("error") {
        let n = error.get("code").context("Missing error code")?;
        let code = safe_number(n)
            .or_else(|| n.as_str()?.parse::<i64>().ok())
            .filter(|v| v.unsigned_abs() <= MAX_SAFE as u64)
            .context("Invalid error code")?;
        let msg = error["message"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let transient = [
            "blockhash not found",
            "node is behind",
            "too many requests",
            "rate limit",
        ]
        .iter()
        .any(|needle| msg.contains(needle));
        let code = if transient { -32005 } else { code };
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":"RPC request rejected"}})
    } else {
        json!({"jsonrpc":"2.0","id":id,"result":value["result"].take()})
    };
    let encoded = serde_json::to_string(&result)?;
    ensure!(!encoded.contains(secret), "Unsafe response");
    Ok(encoded)
}

async fn handle(State(proxy): State<Arc<Proxy>>, req: Request) -> Response {
    let (status, text) = match proxy.serve(req).await {
        Ok(body) => (StatusCode::OK, body),
        Err(status) => (status, String::new()),
    };
    let mut res = Response::new(Body::from(text));
    *res.status_mut() = status;
    res.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    res.headers_mut().insert(
        "content-type",
        axum::http::HeaderValue::from_static("application/json"),
    );
    if status == StatusCode::TOO_MANY_REQUESTS {
        res.headers_mut()
            .insert("retry-after", axum::http::HeaderValue::from_static("2"));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_quota_accounts_for_reads_and_submissions() {
        let mut rate = Rate::default();
        let now = Instant::now();
        assert!(rate.take(true, now));
        assert!(!rate.take(true, now + Duration::from_millis(1)));
        for _ in 0..5 {
            assert!(rate.take(false, now + Duration::from_millis(2)));
        }
        assert!(!rate.take(false, now + Duration::from_millis(999)));
        assert!(rate.take(true, now + Duration::from_secs(1)));
        assert!(!rate.take(false, now + Duration::from_secs(1)));
        assert!(rate.take(false, now + Duration::from_millis(1002)));
    }

    #[test]
    fn exact_numbers_and_redaction() -> Result<()> {
        let response =
            |v: Value| filtered_reply(&json!(17), v.to_string().as_bytes(), "credential");
        let max =
            response(json!({"jsonrpc":"2.0","id":17,"result":u64::MAX,"provider":"credential"}))?;
        assert_eq!(
            max,
            r#"{"jsonrpc":"2.0","id":17,"result":18446744073709551615}"#
        );
        for error in [
            "too many requests",
            "Node is behind",
            "Blockhash not found",
            "rate limit",
        ] {
            let body = response(
                json!({"id":"17","jsonrpc":"2.0","error":{"message":error,"code":-32001,"data":"credential"}}),
            )?;
            assert_eq!(
                body,
                r#"{"jsonrpc":"2.0","id":17,"error":{"code":-32005,"message":"RPC request rejected"}}"#
            );
        }
        assert!(response(json!({"jsonrpc":"2.0","id":17,"result":null,"error":{}})).is_err());
        assert!(response(json!({"jsonrpc":"2.0","id":17,"result":{"foo":"credential"}})).is_err());
        assert!(response(json!({"jsonrpc":"2.0","id":18,"result":null})).is_err());
        assert!(response(json!({"jsonrpc":"2.0","id":17,"error":{"code":"bad"}})).is_err());
        Ok(())
    }

    #[test]
    fn credential_is_a_single_value() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        for bad in [
            "",
            "x",
            "invalid/token-secret",
            "two-values-123456\nsecond",
            &"a".repeat(129),
        ] {
            std::fs::write(file.path(), bad)?;
            assert!(Proxy::from_file(file.path()).is_err());
        }
        std::fs::write(file.path(), "valid-fixture-credential\n")?;
        let proxy = Proxy::from_file(file.path())?;
        assert_eq!(
            proxy.endpoint.as_str(),
            "https://mainnet.helius-rpc.com/?api-key=valid-fixture-credential"
        );
        Ok(())
    }

    #[tokio::test]
    async fn forward_only_expected_fields_and_never_follow_redirects() -> Result<()> {
        use axum::{Json, http::HeaderMap, routing::post};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let app = Router::new()
            .route(
                "/",
                post(
                    move |headers: HeaderMap, Json(value): Json<Value>| async move {
                        assert_eq!(headers["content-type"], "application/json");
                        for name in ["cookie", "authorization", "x-forwarded-for", "origin"] {
                            assert!(!headers.contains_key(name));
                        }
                        assert!(value.get("provider").is_none());
                        match value["id"].as_str() {
                            Some("redirect") => axum::response::IntoResponse::into_response((
                                StatusCode::TEMPORARY_REDIRECT,
                                [("location", "/redirected")],
                                "",
                            )),
                            Some("large") => Response::new(Body::from(vec![0; RESPONSE_LIMIT + 1])),
                            Some("rate") => axum::response::IntoResponse::into_response(
                                StatusCode::TOO_MANY_REQUESTS,
                            ),
                            _ => Response::new(Body::from(
                                json!({"jsonrpc":"2.0","id":value["id"],"result":1}).to_string(),
                            )),
                        }
                    },
                ),
            )
            .route(
                "/redirected",
                post(|| async { Json(json!({"jsonrpc":"2.0","id":"redirect","result":1})) }),
            );
        let task = tokio::spawn(async move { axum::serve(listener, app).await });
        let proxy = Proxy::loopback_fixture(port)?;
        let request = |id: &str| -> Result<Request> {
            Ok(Request::builder().uri("/rpc/mainnet").method("POST")
               .header("content-type","application/json; charset=utf-8")
               .header("sec-fetch-site","same-origin").header("origin","null")
               .header("cookie","hidden").header("authorization","token").header("x-forwarded-for","hidden")
               .body(Body::from(json!({"id":id,"jsonrpc":"2.0","method":"getSlot","params":[],"provider":"discard"}).to_string()))?)
        };
        let ok = proxy.serve(request("read")?).await;
        assert_eq!(
            ok,
            Ok(r#"{"jsonrpc":"2.0","id":"read","result":1}"#.to_owned())
        );
        for (id, status) in [("redirect", 502), ("large", 502), ("rate", 429)] {
            assert_eq!(
                proxy.serve(request(id)?).await,
                Err(StatusCode::from_u16(status)?)
            );
        }
        let _permits = proxy.active.acquire_many(8).await?;
        assert_eq!(
            proxy.serve(request("read")?).await,
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        task.abort();
        Ok(())
    }
}
