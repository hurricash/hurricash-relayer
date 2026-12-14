//! Classic relayer. A proof is priced and simulated as the exact message that
//! will be signed. The durable record only stores a digest and transaction ID.
mod accounts;

use crate::{
    CLASSIC, MAINNET, SYSTEM,
    chain::{self, Core, MAX_SAFE},
    journal, key, signature_bytes,
    wire::{self, Ix, Meta},
};
use accounts::{Pool, Release};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{Mutex, OwnedMutexGuard};

type Reply = (u16, Value);
type Pending = OwnedMutexGuard<Option<Attempt>>;

fn endpoint(value: &str) -> &str {
    value.strip_suffix('/').unwrap_or(value)
}

fn denied(code: u16, error: &str) -> Reply {
    (code, json!({"error":error}))
}

fn safe_integer(value: &Value) -> Option<u64> {
    let n = value.as_f64()?;
    (n.fract() == 0.0 && (0.0..=MAX_SAFE as f64).contains(&n)).then_some(n as u64)
}

fn lower_hex<const N: usize>(raw: &str) -> Result<[u8; N]> {
    ensure!(
        raw.len() == 2 * N
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "Invalid lowercase hexadecimal field."
    );
    let mut out = [0; N];
    hex::decode_to_slice(raw, &mut out)?;
    Ok(out)
}

struct Terms {
    id: String,
    recipient: String,
    fee_recipient: String,
    fee: u64,
    expiry: u64,
    root: [u8; 32],
    nullifier: [u8; 32],
    proof: [u8; 256],
}

impl Terms {
    fn parse(body: &Value) -> Result<Self> {
        ensure!(
            body.as_object().is_some_and(|map| map.len() == 8),
            "Unexpected withdrawal fields."
        );
        let field = |name: &str| body[name].as_str().context("Missing withdrawal field.");
        let id = field("pool")?;
        chain::amount(id)?;
        let recipient = field("recipient")?;
        let fee_recipient = field("feeRecipient")?;
        key(recipient)?;
        key(fee_recipient)?;
        let fee = field("feeLamports")?;
        ensure!(
            (1..=17).contains(&fee.len())
                && !fee.starts_with('0')
                && fee.bytes().all(|b| b.is_ascii_digit()),
            "Invalid fee."
        );
        let expiry = safe_integer(&body["expirySlot"])
            .filter(|v| *v > 0)
            .context("Invalid expiry.")?;
        Ok(Self {
            id: id.to_owned(),
            recipient: recipient.to_owned(),
            fee_recipient: fee_recipient.to_owned(),
            fee: fee.parse()?,
            expiry,
            root: lower_hex(field("root")?)?,
            nullifier: lower_hex(field("nullifier")?)?,
            proof: lower_hex(field("proof")?)?,
        })
    }

    // Preserve the compact JSON array and element order used by existing journals.
    fn intent(&self, genesis: &str) -> Result<String> {
        let input = json!([
            genesis,
            self.id,
            hex::encode(self.nullifier),
            hex::encode(self.root),
            self.recipient,
            self.fee_recipient,
            self.fee.to_string(),
            self.expiry.to_string()
        ]);
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(&input)?)))
    }

    fn withdrawal(&self, pool: &Pool, record: &str, registry: &str) -> Ix {
        let mut data = Vec::with_capacity(337);
        data.push(2);
        data.extend_from_slice(&self.root);
        data.extend_from_slice(&self.nullifier);
        data.extend_from_slice(&self.fee.to_le_bytes());
        data.extend_from_slice(&self.expiry.to_le_bytes());
        data.extend_from_slice(&self.proof);
        Ix::new(
            CLASSIC,
            vec![
                Meta::s(&self.fee_recipient),
                Meta::w(&pool.address),
                Meta::w(&pool.spent),
                Meta::w(&self.recipient),
                Meta::w(&self.fee_recipient),
                Meta::r(SYSTEM),
                Meta::r(registry),
                Meta::r(record),
            ],
            data,
        )
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    id: String,
    signature: String,
    last_valid_block_height: u64,
    genesis: String,
    worker: String,
}

impl Attempt {
    async fn load(path: &Path, core: &Core) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(data) => data,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let row: Self = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("Invalid v2 payout journal."))?;
        ensure!(
            row.genesis == core.rpc.genesis()
                && row.worker == core.signer.address()
                && (1..=MAX_SAFE).contains(&row.last_valid_block_height),
            "Invalid v2 payout journal."
        );
        lower_hex::<32>(&row.id)?;
        signature_bytes(&row.signature)?;
        Ok(Some(row))
    }

    fn reply(&self, state: &str) -> Reply {
        (
            202,
            json!({"state":state, "signature":self.signature,
            "lastValidBlockHeight":self.last_valid_block_height}),
        )
    }
}

pub struct Classic {
    release: Release,
    file: Option<PathBuf>,
    pending: Arc<Mutex<Option<Attempt>>>,
}

impl Classic {
    pub async fn open(core: &Core, config: &str, directory: Option<&Path>) -> Result<Self> {
        ensure!(core.cap > 0, "Missing worker fee cap.");
        ensure!(
            core.rpc.genesis() != MAINNET || (core.rpc.is_https() && directory.is_some()),
            "Invalid Mainnet configuration."
        );
        let release = Release::parse(config, &core.rpc)?;
        release.verify(&core.rpc).await?;
        let file = directory.map(|p| p.join("classic-payout.json"));
        let pending = if let (Some(dir), Some(path)) = (directory, file.as_deref()) {
            journal::private_directory(dir)?;
            Attempt::load(path, core).await?
        } else {
            None
        };
        Ok(Self {
            release,
            file,
            pending: Arc::new(Mutex::new(pending)),
        })
    }

    pub fn release(&self) -> Value {
        self.release.public()
    }

    pub async fn submit(&self, core: &Core, request: Value) -> Result<Reply> {
        let Ok(mut pending) = self.pending.clone().try_lock_owned() else {
            return Ok(denied(429, "The relayer is checking another payout."));
        };
        let Ok(terms) = Terms::parse(&request) else {
            return Ok(denied(400, "Invalid v2 withdrawal terms."));
        };
        let worker = core.signer.address();
        let rpc = &core.rpc;
        if terms.fee_recipient != worker {
            return Ok(denied(409, "Select the registered worker for this payout."));
        }
        let pool = Pool::derive(rpc.genesis(), &terms)?;
        self.release.verify(rpc).await?;
        if let Some(paid) = pool.receipt(rpc, &terms, 0).await? {
            return Ok(paid);
        }
        let id = terms.intent(rpc.genesis())?;
        if let Some(attempt) = pending.as_ref() {
            let (height, receipt) = tokio::try_join!(
                rpc.call("getBlockHeight", json!([{"commitment":"finalized"}])),
                chain::receipt(rpc, &attempt.signature)
            )?;
            let height = safe_integer(&height).context("Invalid finalized block height.")?;
            let finalized = receipt["state"] == "finalized";
            if !finalized
                && receipt["state"] != "failed"
                && height <= attempt.last_valid_block_height
            {
                return Ok(if id == attempt.id {
                    attempt.reply("submission_unknown")
                } else {
                    denied(429, "The previous payout is awaiting confirmation.")
                });
            }
            let paid = if finalized {
                let slot = safe_integer(&receipt["slot"]).context("Missing finalized slot.")?;
                let checked = pool.receipt(rpc, &terms, slot).await?;
                // A successful payment must have a spent record in the same slot.
                // Keep its signature if the RPC disagrees with itself.
                if id == attempt.id && checked.is_none() {
                    return Ok(attempt.reply("submission_unknown"));
                }
                checked
            } else {
                None
            };
            // Removing the old journal may continue after an HTTP disconnect.
            // Hold the same lock until removal finishes, so it can never delete
            // the next payout's newly written journal.
            pending = tokio::spawn(clear_attempt(self.file.clone(), pending)).await??;
            if let Some(paid) = paid {
                return Ok(paid);
            }
        }
        let (head, directory, root_slot) = tokio::try_join!(
            chain::head(rpc),
            core.directory(),
            pool.root_slot(rpc, &terms.root)
        )?;
        let quote = directory.classic_quote(&terms.id, core.on_demand)?;
        let unavailable = || {
            denied(
                409,
                "The worker quote, proof root or expiry is no longer available.",
            )
        };
        let Some(slot) = root_slot else {
            return Ok(unavailable());
        };
        if directory.reserve == 0
            || quote.genesis != rpc.genesis()
            || quote.relayer != core.record
            || quote.worker != worker
            || endpoint(&quote.endpoint) != endpoint(&core.endpoint)
            || quote.fee_lamports != terms.fee
            || head.slot > terms.expiry
        {
            return Ok(unavailable());
        }
        ensure!(
            head.last_valid_block_height > 0,
            "Invalid blockhash lifetime."
        );
        let withdrawal = terms.withdrawal(&pool, &core.record, &quote.registry);
        // With on-demand liveness, the registry update and the payment share
        // one fee-payer signature. A failed payout also rolls back the update.
        let mut packet = if core.on_demand {
            wire::legacy(
                worker,
                &head.blockhash,
                &[core.heartbeat(&directory, head.slot), withdrawal],
            )?
        } else {
            wire::legacy(worker, &head.blockhash, &[withdrawal])?
        };
        ensure!(
            packet.first() == Some(&1) && packet.len() <= 1232,
            "Invalid v2 transaction."
        );
        let min_slot = head.slot.max(slot);
        let opts = json!({"commitment":"finalized","minContextSlot":min_slot});
        let msg = STANDARD.encode(wire::message(&packet)?);
        let (fee, balance) = tokio::try_join!(
            rpc.call("getFeeForMessage", json!([msg, opts])),
            rpc.call("getBalance", json!([worker, opts]))
        )?;
        let fee = safe_integer(&fee["value"]);
        let balance = safe_integer(&balance["value"]);
        if !fee.zip(balance).is_some_and(|(fee, balance)| {
            fee > 0
                && fee <= core.cap
                && fee <= terms.fee
                && balance
                    .checked_sub(fee)
                    .is_some_and(|v| v >= directory.reserve)
        }) {
            return Ok(denied(
                409,
                "The transaction fee exceeds the worker budget.",
            ));
        }
        let preview = rpc.call("simulateTransaction", json!([
            STANDARD.encode(&packet),
            {"sigVerify":false, "encoding":"base64", "commitment":"confirmed", "minContextSlot":min_slot}
        ])).await?;
        if preview["value"].get("err") != Some(&Value::Null) {
            return Ok(denied(422, "The pool rejected this payout in preflight."));
        }
        core.signer.sign_wire(&mut packet)?;
        let attempt = Attempt {
            id,
            signature: wire::signature(&packet)?,
            last_valid_block_height: head.last_valid_block_height,
            genesis: rpc.genesis().to_owned(),
            worker: worker.to_owned(),
        };
        // A disconnect must not release the lock while the journal is being
        // replaced or after the signed message may have reached an RPC.
        tokio::spawn(broadcast(
            rpc.clone(),
            packet,
            attempt,
            self.file.clone(),
            pending,
        ))
        .await?
    }
}

async fn clear_attempt(file: Option<PathBuf>, mut pending: Pending) -> Result<Pending> {
    if let Some(file) = file {
        journal::remove(&file).await?;
    }
    *pending = None;
    Ok(pending)
}

async fn broadcast(
    rpc: crate::transport::Rpc,
    wire: Vec<u8>,
    attempt: Attempt,
    file: Option<PathBuf>,
    mut pending: Pending,
) -> Result<Reply> {
    if let Some(file) = file {
        journal::persist(&file, &serde_json::to_vec(&attempt)?).await?;
    }
    let saved = pending.insert(attempt);
    let state = match chain::submit(&rpc, &wire).await {
        Ok(signature) if signature == saved.signature => "submitted",
        _ => "submission_unknown",
    };
    Ok(saved.reply(state))
}
