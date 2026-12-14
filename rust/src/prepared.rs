//! Prepare a v1 payout for the worker's durable journal. Broadcasting is a separate step.
mod accounts;
mod receipts;
mod rent;

pub use accounts::{Point, checkpoint};
pub use receipts::{payout_receipt, withdrawal_status};
pub use rent::Rent;

use crate::{
    DEVNET, MAINNET, POOL, SYSTEM,
    chain::{self, Core, Quote},
    disc, key, pda, staged,
    transport::Rpc,
    wire::{self, Ix, Meta},
};
use accounts::hash_address;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hurricash_withdrawal::wire::{
    Hash, Payout, STATEMENT_BYTES, Statement, UPLOAD_PREFIX, context,
};
use rent::Ticket;
use serde_json::{Value, json};
use std::{env, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};
use url::Url;

const TESTNET: &str = "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY";
const SESSION_BYTES: usize = 422;

pub fn enabled(core: &Core) -> bool {
    core.cap > 0
        && !core.on_demand
        && match core.rpc.genesis() {
            MAINNET | TESTNET => false,
            DEVNET => {
                core.rpc.is_https() && env::var("HC_PUBLIC_DEVNET_SETTLEMENT").as_deref() == Ok("1")
            }
            _ => core.rpc.is_local() && env::var("HC_QUALIFY_WITHDRAWALS").as_deref() == Ok("1"),
        }
}

pub async fn verify_public_proof(packet: &[u8]) -> Result<bool> {
    if packet.len() <= STATEMENT_BYTES || packet.len() > staged::MAX_PACKET {
        return Ok(false);
    }
    let executable = env::var_os("HC_PROOF_VERIFIER")
        .unwrap_or_else(|| "target/release/hurricash-gateway".into());
    let mut child = Command::new(executable)
        .arg("verify-stdin")
        .env_clear()
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("Proof verifier unavailable.")?;
    let mut input = child
        .stdin
        .take()
        .context("Missing proof verifier input.")?;
    let outcome = timeout(Duration::from_secs(10), async {
        let sent = input.write_all(packet).await;
        drop(input);
        sent?;
        child.wait().await
    })
    .await;
    Ok(matches!(outcome, Ok(Ok(status)) if status.success()))
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub core: &'a Core,
    pub id: &'a str,
    pub terms: &'a Quote,
    pub buffer: &'a str,
    pub session: Option<&'a str>,
    pub packet: &'a [u8],
    pub recipient: &'a str,
    pub expiry: u64,
    pub point: &'a Point,
    pub cap: u64,
}

pub enum Prepared {
    Ticket(Value),
    Signed {
        wire: Vec<u8>,
        signature: String,
        last_valid_block_height: u64,
        fee: u64,
    },
}

fn withdraw_data(nullifier: &Hash, fee: u64, expiry: u64) -> Vec<u8> {
    let mut data = disc("global", "withdraw").to_vec();
    data.extend_from_slice(nullifier);
    data.extend_from_slice(&fee.to_le_bytes());
    data.extend_from_slice(&expiry.to_le_bytes());
    data
}

impl Request<'_> {
    fn statement(&self, pool: &str) -> Result<Statement> {
        ensure!(
            (STATEMENT_BYTES..=staged::MAX_PACKET).contains(&self.packet.len())
                && (self.packet.len() != STATEMENT_BYTES || self.session.is_some()),
            "A public statement requires an accepted verification session."
        );
        let statement = Statement::from_bytes(&self.packet[..STATEMENT_BYTES])
            .context("Invalid proof statement.")?;
        let ctx = context(
            &key(self.core.rpc.genesis())?,
            &key(POOL)?,
            &key(pool)?,
            chain::amount(self.id)?,
        );
        let payout = Payout {
            recipient: key(self.recipient)?,
            fee_recipient: key(self.core.signer.address())?,
            fee: self.terms.fee_lamports,
            expiry: self.expiry,
        };
        ensure!(
            self.expiry <= chain::MAX_SAFE
                && statement.context == ctx
                && statement.intent == payout.intent(&ctx, &statement.root, &statement.nullifier),
            "The proof does not authorize these terms or has expired."
        );
        Ok(statement)
    }

    async fn inspect(&self, upload: &str) -> Result<()> {
        let mut keys = vec![upload, self.buffer];
        let mut slice = self.packet.len() + UPLOAD_PREFIX.len();
        if let Some(session) = self.session {
            key(session)?;
            keys.push(session);
            slice = slice.max(SESSION_BYTES);
        }
        let (_, rows) =
            chain::multiple(&self.core.rpc, &keys, self.point.slot, Some(slice)).await?;
        staged::inspect_prepared(self.buffer, self.session, &rows, self.packet)
    }

    fn instruction(&self, payer: &str, pool: &str, upload: &str, nullifier: &Hash) -> Result<Ix> {
        let pool_key = key(pool)?;
        let vault = pda(POOL, &[b"vault", &pool_key])?;
        let entry = hash_address(b"entry", &pool_key, &self.point.commitment)?;
        let spent = hash_address(b"spent", &pool_key, nullifier)?;
        Ok(Ix::new(
            POOL,
            vec![
                Meta::s(payer),
                Meta::w(pool),
                Meta::w(&vault),
                Meta::r(&entry),
                Meta::w(&spent),
                Meta::r(upload),
                Meta::r(self.buffer),
                Meta::r(self.session.unwrap_or(self.buffer)),
                Meta::w(self.recipient),
                Meta::w(self.core.signer.address()),
                Meta::r(staged::VERIFIER),
                Meta::r(SYSTEM),
                Meta::r(&self.terms.registry),
                Meta::r(&self.terms.relayer),
            ],
            withdraw_data(nullifier, self.terms.fee_lamports, self.expiry),
        ))
    }

    async fn costs(
        &self,
        message: &[u8],
        slot: u64,
        reserve: u64,
        payer: Option<&str>,
    ) -> Result<(u64, u64)> {
        let rpc = &self.core.rpc;
        let cfg = json!({"commitment":"finalized","minContextSlot":slot});
        let (cost, rent, balance, payer_balance) = tokio::try_join!(
            rpc.call("getFeeForMessage", json!([STANDARD.encode(message), cfg])),
            rpc.call(
                "getMinimumBalanceForRentExemption",
                json!([receipts::RECEIPT_BYTES,{"commitment":"finalized"}])
            ),
            rpc.call("getBalance", json!([self.core.signer.address(), cfg])),
            async {
                if let Some(address) = payer {
                    let result = rpc.call("getBalance", json!([address, cfg])).await?;
                    Ok(Some(chain::number(&result["value"])?))
                } else {
                    Ok(None)
                }
            },
        )?;
        let fee = chain::number(&cost["value"])?;
        let rent = chain::number(&rent)?;
        ensure!(
            fee > 0 && payer_balance.is_none_or(|n| n >= rent),
            "The rent payer or transaction fee quote is unavailable."
        );
        let outlay = if payer.is_some() { fee } else { fee + rent };
        ensure!(
            outlay <= self.cap
                && outlay <= self.terms.fee_lamports.saturating_add(self.core.subsidy)
                && chain::number(&balance["value"])? >= reserve.saturating_add(outlay),
            "Withdrawal exceeds the worker budget."
        );
        Ok((fee, rent))
    }
}

fn check_signers(wire: &[u8], message: &[u8], worker: &str, payer: Option<&str>) -> Result<()> {
    ensure!(
        wire[0] == 1 + u8::from(payer.is_some())
            && message[0] == wire[0]
            && message[4..36] == key(worker)?,
        "Unexpected transaction signers."
    );
    if let Some(payer) = payer {
        ensure!(
            message[36..68] == key(payer)?,
            "Unexpected transaction signers."
        );
    }
    Ok(())
}

async fn preflight(rpc: &Rpc, wire: &[u8], slot: u64) -> Result<()> {
    let config = json!({
        "commitment": "confirmed",
        "encoding": "base64",
        "minContextSlot": slot,
        "sigVerify": false,
    });
    let preview = rpc
        .call(
            "simulateTransaction",
            json!([STANDARD.encode(wire), config]),
        )
        .await?;
    ensure!(
        preview["value"].get("err") == Some(&Value::Null),
        "On-chain withdrawal preflight failed."
    );
    Ok(())
}

/// The caller must persist the signed attempt before submitting its wire bytes.
pub async fn build(request: Request<'_>, rent: Option<Rent<'_>>) -> Result<Prepared> {
    let core = request.core;
    let rpc = &core.rpc;
    let worker = core.signer.address();
    ensure!(
        enabled(core) && (1..=core.cap).contains(&request.cap),
        "Settlement disabled."
    );
    let ticket = if let Some(rent) = rent {
        key(rent.payer)?;
        ensure!(
            rent.payer != worker
                && request.session.is_some()
                && request.packet.len() == STATEMENT_BYTES,
            "An independent rent payer requires a prepared verification session."
        );
        ensure!(
            rent.ticket.is_some() == rent.signature.is_some(),
            "Incomplete rent-payer approval."
        );
        rent.ticket.map(Ticket::parse).transpose()?
    } else {
        None
    };
    let pool = chain::pool(rpc.genesis(), request.id)?;
    let statement = request.statement(&pool)?;
    let upload = pda(POOL, &[b"upload", &key(request.buffer)?])?;
    request.inspect(&upload).await?;
    let mut head = chain::head(rpc).await?;
    let directory = core.directory().await?;
    ensure!(
        head.slot <= request.expiry
            && directory.quote(request.id)? == *request.terms
            && directory.worker == worker
            && Url::parse(&directory.endpoint)? == Url::parse(&core.endpoint)?
            && payout_receipt(rpc, request.id, &statement.nullifier)
                .await?
                .is_none(),
        "Withdrawal terms changed."
    );
    if let Some(ticket) = &ticket {
        let height = rpc
            .call("getBlockHeight", json!([{"commitment":"confirmed"}]))
            .await?;
        ensure!(
            chain::number(&height)? <= ticket.height,
            "Rent-payer ticket expired."
        );
        head.blockhash = ticket.blockhash.to_owned();
        head.last_valid_block_height = ticket.height;
    }
    let payer = rent.map(|r| r.payer);
    let ix = request.instruction(
        payer.unwrap_or(worker),
        &pool,
        &upload,
        &statement.nullifier,
    )?;
    let mut wire = wire::legacy(worker, &head.blockhash, &[ix])?;
    let message = wire::message(&wire)?;
    check_signers(&wire, message, worker, payer)?;
    let slot = head.slot.max(request.point.slot);
    let (fee, receipt_rent) = request
        .costs(message, slot, directory.reserve, payer)
        .await?;
    if let Some(rent) = rent {
        let Some(ticket) = ticket else {
            return Ok(Prepared::Ticket(rent.issue(
                rpc.genesis(),
                &head,
                request.point,
                receipt_rent,
                fee,
                message,
            )));
        };
        ensure!(
            receipt_rent <= ticket.rent && fee <= ticket.fee,
            "The network cost exceeds the rent-payer ticket."
        );
        let signature = rent.approve(rpc.genesis(), &ticket, message)?;
        wire[65..129].copy_from_slice(&signature);
    }
    preflight(rpc, &wire, slot).await?;
    core.signer.sign_wire(&mut wire)?;
    Ok(Prepared::Signed {
        signature: wire::signature(&wire)?,
        wire,
        last_valid_block_height: head.last_valid_block_height,
        fee,
    })
}
