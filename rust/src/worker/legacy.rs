//! Legacy proof receipts, prepared withdrawals and sponsored Devnet jobs.
use super::{Reply, Worker, archive, denied, is_hex, query};
use crate::{
    POOL,
    chain::{self, Core},
    http, journal, key, prepared, signature_bytes, sponsor, staged, transport,
};
use anyhow::{Context, Result, ensure};
use axum::{extract::Request, http::Method};
use hurricash_withdrawal::wire::{Payout, STATEMENT_BYTES, Statement, context};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{io::ErrorKind, path::Path, sync::Arc};
use tokio::sync::OwnedMutexGuard;
use url::Url;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Pending {
    genesis: String,
    worker: String,
    id: String,
    signature: String,
    last_valid_block_height: u64,
    #[serde(skip)]
    submitted: bool,
}

impl Pending {
    pub(super) async fn load(core: &Core, file: Option<&Path>) -> Result<Option<Self>> {
        let Some(file) = file else { return Ok(None) };
        let bytes = match tokio::fs::read(file).await {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let pending: Self = serde_json::from_slice(&bytes)?;
        ensure!(
            pending.genesis == core.rpc.genesis()
                && pending.worker == core.signer.address()
                && is_hex(&pending.id, 64)
                && pending.last_valid_block_height <= chain::MAX_SAFE,
            "Invalid prepared payout journal."
        );
        signature_bytes(&pending.signature)?;
        Ok(Some(pending))
    }

    fn response(&self) -> Reply {
        (
            202,
            json!({"state":if self.submitted{"submitted"}else{"submission_unknown"},
            "signature":self.signature,"lastValidBlockHeight":self.last_valid_block_height}),
        )
    }

    async fn active(&self, core: &Core) -> Result<bool> {
        let (height, receipt) = tokio::try_join!(
            core.rpc
                .call("getBlockHeight", json!([{"commitment":"finalized"}])),
            chain::receipt(&core.rpc, &self.signature)
        )?;
        Ok(chain::number(&height)? <= self.last_valid_block_height
            && receipt["state"] != "failed"
            && receipt["state"] != "finalized")
    }
}

fn pool(url: &Url) -> Result<String> {
    let id = query(url, "pool").context("Missing pool.")?;
    chain::amount(&id)?;
    Ok(id)
}

fn decimal(url: &Url, name: &str) -> Option<u64> {
    let value = query(url, name)?;
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|n| *n <= chain::MAX_SAFE)
}

fn address(url: &Url, name: &str) -> Result<Option<String>> {
    let value = query(url, name);
    if let Some(v) = &value {
        key(v)?;
    }
    Ok(value)
}

async fn get(worker: &Worker, url: &Url) -> Result<Reply> {
    let core = &worker.core;
    let path = url.path();
    if let Some(id) = path.strip_prefix("/v1/jobs/").filter(|id| is_hex(id, 64)) {
        return Ok(match worker.archive.get(id, core.rpc.genesis())? {
            Some(receipt) => (200, receipt.as_json()),
            None => denied(404, "Unknown job."),
        });
    }
    if let Some(s) = worker.sponsor.as_ref() {
        if path == "/v1/withdrawals/estimate" {
            let id = pool(url)?;
            let length =
                usize::try_from(decimal(url, "packetBytes").context("Invalid packet size.")?)?;
            let expiry = decimal(url, "expiry").context("Invalid expiry.")?;
            return match s.estimate(&id, length, expiry).await {
                Ok(data) => Ok((200, data)),
                Err(e) => match transport::retry_after(&e) {
                    Some(seconds) => Ok((
                        503,
                        json!({"error":"The RPC is temporarily unavailable. Retry the estimate.","retry":seconds}),
                    )),
                    None => Err(e),
                },
            };
        }
        if let Some(id) = path
            .strip_prefix("/v1/withdrawals/")
            .filter(|id| is_hex(id, 64))
        {
            return Ok(match s.status(id).await? {
                Some(data) => (200, data),
                None => denied(404, "Unknown sponsored withdrawal."),
            });
        }
    }
    if path == "/v1/withdrawals" {
        let id = pool(url)?;
        let hash = query(url, "nullifier").unwrap_or_default();
        if !is_hex(&hash, 96) {
            return Ok(denied(
                400,
                "Expected a 48-byte nullifier in lowercase hex.",
            ));
        }
        let signature = query(url, "signature");
        let status =
            prepared::withdrawal_status(&core.rpc, &id, &hex::decode(hash)?, signature.as_deref())
                .await?;
        return Ok((200, status));
    }
    Ok(denied(404, "Unknown route."))
}

pub(super) async fn handle(worker: &Arc<Worker>, url: &Url, req: Request) -> Result<Reply> {
    if req.method() == Method::GET {
        return get(worker, url).await;
    }
    let settlement = url.path() == "/v1/withdrawals";
    if req.method() != Method::POST || (!settlement && url.path() != "/v1/jobs") {
        return Ok(denied(404, "Unknown route."));
    }
    if settlement && !prepared::enabled(&worker.core) {
        return Ok(denied(
            503,
            "Withdrawal submission is disabled on this deployment.",
        ));
    }
    let busy = || denied(503, "Worker unavailable.");
    if !worker.health.ready() {
        return Ok(busy());
    }
    let Ok(permit) = worker.active.clone().try_acquire_owned() else {
        return Ok(busy());
    };
    let pending = if settlement {
        let Ok(lock) = worker.pending.clone().try_lock_owned() else {
            return Ok(busy());
        };
        Some(lock)
    } else {
        None
    };
    if req
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(';').next())
        != Some("application/octet-stream")
    {
        return Ok(denied(415, "Send a binary public proof."));
    }
    let id = pool(url)?;
    let recipient = address(url, "recipient")?.context("Missing recipient.")?;
    let Some(expiry) = decimal(url, "expiry").filter(|v| *v > 0) else {
        return Ok(denied(400, "Invalid expiry."));
    };
    let buffer = if settlement {
        address(url, "buffer")?
    } else {
        None
    };
    let session = if settlement {
        address(url, "session")?
    } else {
        None
    };
    let payer = address(url, "rentPayer")?;
    let ticket = query(url, "ticket");
    let signature = query(url, "rentSignature");
    if session.is_some() && buffer.is_none() {
        return Ok(denied(
            400,
            "A verification session requires its sealed proof buffer.",
        ));
    }
    if payer
        .as_ref()
        .is_some_and(|p| buffer.is_none() || session.is_none() || p == worker.core.signer.address())
        || ((ticket.is_some() || signature.is_some())
            && (payer.is_none()
                || ticket.as_deref().is_none_or(str::is_empty)
                || signature.as_deref().is_none_or(str::is_empty)))
    {
        return Ok(denied(
            400,
            "Rent sponsorship requires an independent payer, buffer and accepted session. Submit the ticket and signature together.",
        ));
    }
    let packet = match http::read(req.into_body(), staged::MAX_PACKET, 15).await {
        Ok(bytes) => bytes,
        Err(code) => return Ok(denied(code.as_u16(), "Proof packet too large.")),
    };
    let statement_only = packet.len() == STATEMENT_BYTES && session.is_some() && buffer.is_some();
    if payer.is_some() && !statement_only {
        return Ok(denied(
            400,
            "Rent sponsorship requires the 240-byte public statement.",
        ));
    }
    if packet.len() <= STATEMENT_BYTES && !statement_only {
        return Ok(denied(
            400,
            "Send a full proof, or a public statement with its sealed buffer and accepted session.",
        ));
    }
    let worker = worker.clone();
    // The payout and its lock outlive a disconnected HTTP client. A restart
    // restores the signed attempt from disk before accepting any new work.
    tokio::spawn(async move {
        let _permit = permit;
        let rent = payer.as_deref().map(|payer| prepared::Rent {
            payer,
            ticket: ticket.as_deref(),
            signature: signature.as_deref(),
            key: &worker.ticket_key,
        });
        let request = Submission {
            id: &id,
            recipient: &recipient,
            expiry,
            buffer: buffer.as_deref(),
            session: session.as_deref(),
            rent,
            packet: &packet,
        };
        request.process(&worker, pending).await
    })
    .await?
}

struct Submission<'a> {
    id: &'a str,
    recipient: &'a str,
    expiry: u64,
    buffer: Option<&'a str>,
    session: Option<&'a str>,
    rent: Option<prepared::Rent<'a>>,
    packet: &'a [u8],
}

impl Submission<'_> {
    fn job_id(&self, core: &Core) -> String {
        let prefix = match (self.buffer, self.session, self.packet.len()) {
            (Some(b), Some(s), STATEMENT_BYTES) => format!("HURRI/prepared/1/{b}/{s}/"),
            _ => "HURRI/job/1/".into(),
        };
        let mut hash = Sha256::new().chain_update(format!(
            "{prefix}{}/{}/{}/{}/{}/",
            core.rpc.genesis(),
            core.record,
            self.id,
            self.recipient,
            self.expiry
        ));
        if let Some(rent) = self.rent {
            hash.update(format!(
                "HURRI/rent/1/{}/{}/{}/",
                rent.payer,
                rent.ticket.unwrap_or_default(),
                rent.signature.unwrap_or_default()
            ));
        }
        hex::encode(hash.chain_update(self.packet).finalize())
    }

    async fn process(
        self,
        worker: &Worker,
        pending: Option<OwnedMutexGuard<Option<Pending>>>,
    ) -> Result<Reply> {
        let core = &worker.core;
        let genesis = core.rpc.genesis();
        let id = self.id;
        let recipient = self.recipient;
        let expiry = self.expiry;
        let (directory, head) = tokio::try_join!(core.directory(), chain::head(&core.rpc))?;
        let terms = directory.quote(id)?;
        if terms.worker != core.signer.address()
            || Url::parse(&terms.endpoint)? != Url::parse(&core.endpoint)?
        {
            return Ok(denied(409, "Operator registration changed."));
        }
        let st = Statement::from_bytes(&self.packet[..STATEMENT_BYTES])
            .context("Invalid proof statement.")?;
        let ctx = context(
            &key(genesis)?,
            &key(POOL)?,
            &key(&chain::pool(genesis, id)?)?,
            chain::amount(id)?,
        );
        let payout = Payout {
            recipient: key(recipient)?,
            fee_recipient: key(&terms.worker)?,
            fee: terms.fee_lamports,
            expiry,
        };
        if expiry < head.slot
            || st.context != ctx
            || st.intent != payout.intent(&ctx, &st.root, &st.nullifier)
        {
            return Ok(denied(
                422,
                "The proof does not authorize these terms or has expired.",
            ));
        }
        if prepared::payout_receipt(&core.rpc, id, &st.nullifier)
            .await?
            .is_some()
        {
            return Ok(denied(409, "The note has already been spent."));
        }
        let point = prepared::checkpoint(&core.rpc, id, &st.root).await?;
        if self.packet.len() > STATEMENT_BYTES
            && !prepared::verify_public_proof(self.packet).await?
        {
            return Ok(denied(422, "Proof rejected."));
        }
        let job = self.job_id(core);
        let Some(mut lock) = pending else {
            let receipt = archive::Receipt {
                id: job,
                genesis: genesis.into(),
                pool: id.into(),
                recipient: recipient.into(),
                fee: terms.fee_lamports.to_string(),
                expiry,
            };
            return Ok((worker.archive.store(&receipt), receipt.as_json()));
        };
        if let Some(prior) = lock.as_ref() {
            if prior.active(core).await? {
                return Ok(if prior.id == job {
                    prior.response()
                } else {
                    denied(503, "A withdrawal is awaiting finality.")
                });
            }
            if let Some(file) = &worker.pending_file {
                journal::remove(file).await?;
            }
            *lock = None;
        }
        let Some(buffer) = self.buffer else {
            let Some(sponsor) = &worker.sponsor else {
                return Ok(denied(
                    503,
                    "This operator accepts preverified withdrawals only.",
                ));
            };
            let request = sponsor::Request {
                job,
                id: id.into(),
                recipient: recipient.into(),
                expiry,
                terms,
            };
            return match sponsor.admit(request, self.packet).await {
                Ok(status) => Ok((202, status)),
                Err(e) => {
                    let message = e.to_string();
                    if matches!(
                        message.as_str(),
                        "The worker is processing another sponsored withdrawal."
                            | "This withdrawal already settled."
                            | "This authorization has already incurred verification expenses. Generate a fresh proof with a new expiry."
                            | "The pool fee and worker subsidy cannot cover the quoted transaction costs."
                            | "The worker balance cannot cover refundable rent, fees and its operating reserve."
                            | "Relayer terms changed."
                    ) || message.starts_with(
                        "The proof expires too soon for sponsored verification; allow at least ",
                    ) {
                        Ok(denied(422, &message))
                    } else {
                        Err(e)
                    }
                }
            };
        };
        let request = prepared::Request {
            core,
            id,
            terms: &terms,
            buffer,
            session: self.session,
            packet: self.packet,
            recipient,
            expiry,
            point: &point,
            cap: core.cap,
        };
        match prepared::build(request, self.rent).await? {
            prepared::Prepared::Ticket(ticket) => Ok((200, ticket)),
            prepared::Prepared::Signed {
                wire,
                signature,
                last_valid_block_height,
                ..
            } => {
                let attempt = Pending {
                    genesis: genesis.into(),
                    worker: core.signer.address().into(),
                    id: job,
                    signature,
                    last_valid_block_height,
                    submitted: false,
                };
                if let Some(file) = &worker.pending_file {
                    journal::persist(file, &serde_json::to_vec(&attempt)?).await?;
                }
                let active = lock.insert(attempt);
                active.submitted = chain::submit(&core.rpc, &wire).await.is_ok();
                Ok(active.response())
            }
        }
    }
}
