//! A finalized spend account survives pruning of the corresponding transaction.
use super::{
    accounts::{account, hash_address, unallocated, word},
    withdraw_data,
};
use crate::{POOL, chain, key, signature_bytes, transport::Rpc};
use anyhow::{Context, Result, ensure};
use hurricash_withdrawal::wire::Hash;
use serde_json::{Value, json};

pub(super) const RECEIPT_BYTES: usize = 233;

struct Record {
    pool: String,
    spent: String,
    nullifier: Hash,
    payout: Option<Payout>,
}

struct Payout {
    root: Hash,
    recipient: String,
    worker: String,
    amount: u64,
    fee: u64,
    expiry: u64,
    settled: u64,
}

impl Record {
    fn receipt(&self) -> Value {
        let nullifier = hex::encode(self.nullifier);
        match &self.payout {
            None => json!({"kind":"legacy-spend","pool":self.pool,"nullifier":nullifier}),
            Some(p) => json!({
                "kind":"payout","pool":self.pool,"nullifier":nullifier,
                "root":hex::encode(p.root),"recipient":p.recipient,"feeRecipient":p.worker,
                "denominationLamports":p.amount.to_string(),"feeLamports":p.fee.to_string(),
                "expirySlot":p.expiry.to_string(),"settlementSlot":p.settled.to_string(),
            }),
        }
    }
}

async fn read(rpc: &Rpc, id: &str, nullifier: &[u8]) -> Result<Option<Record>> {
    let pool = chain::pool(rpc.genesis(), id)?;
    let pool_key = key(&pool)?;
    let spent = hash_address(b"spent", &pool_key, nullifier)?;
    let nullifier: Hash = nullifier.try_into()?;
    chain::network(rpc).await?;
    let reply = rpc
        .call(
            "getAccountInfo",
            json!([spent,{"commitment":"finalized","encoding":"base64"}]),
        )
        .await?;
    let observed = chain::number(&reply["context"]["slot"])?;
    let row = reply
        .get("value")
        .context("Missing spent account snapshot.")?;
    if unallocated(row) {
        return Ok(None);
    }
    let data = account(row, "Spent", &[88, RECEIPT_BYTES])?;
    ensure!(
        data[8..40] == pool_key && data[40..88] == nullifier,
        "Spent account does not match this withdrawal."
    );
    let payout = if data.len() == 88 {
        None
    } else {
        ensure!(data[88] == 1, "Unsupported payout receipt version.");
        let amount = u64::from_le_bytes(word(&data, 201)?);
        let fee = u64::from_le_bytes(word(&data, 209)?);
        let expiry = u64::from_le_bytes(word(&data, 217)?);
        let settled = u64::from_le_bytes(word(&data, 225)?);
        ensure!(
            amount == chain::amount(id)?
                && fee < amount
                && settled <= expiry
                && settled <= observed,
            "Invalid finalized payout terms."
        );
        Some(Payout {
            root: word(&data, 89)?,
            recipient: bs58::encode(&data[137..169]).into_string(),
            worker: bs58::encode(&data[169..201]).into_string(),
            amount,
            fee,
            expiry,
            settled,
        })
    };
    Ok(Some(Record {
        pool,
        spent,
        nullifier,
        payout,
    }))
}

pub async fn payout_receipt(rpc: &Rpc, id: &str, nullifier: &[u8]) -> Result<Option<Value>> {
    Ok(read(rpc, id, nullifier)
        .await?
        .map(|record| record.receipt()))
}

fn matches(tx: &Value, sig: &str, record: &Record, p: &Payout) -> bool {
    if tx["meta"].get("err") != Some(&Value::Null)
        || tx["slot"] != p.settled
        || tx["transaction"]["signatures"][0] != sig
    {
        return false;
    }
    let message = &tx["transaction"]["message"];
    let (Some(keys), Some(instructions)) = (
        message["accountKeys"].as_array(),
        message["instructions"].as_array(),
    ) else {
        return false;
    };
    let key_at = |index: &Value| keys.get(usize::try_from(index.as_u64()?).ok()?)?.as_str();
    let expected = bs58::encode(withdraw_data(&record.nullifier, p.fee, p.expiry)).into_string();
    instructions.iter().any(|ix| {
        let a = &ix["accounts"];
        key_at(&ix["programIdIndex"]) == Some(POOL)
            && key_at(&a[1]) == Some(&record.pool)
            && key_at(&a[4]) == Some(&record.spent)
            && key_at(&a[8]) == Some(&p.recipient)
            && key_at(&a[9]) == Some(&p.worker)
            && ix["data"] == expected
    })
}

async fn find_signature(
    rpc: &Rpc,
    record: &Record,
    p: &Payout,
    supplied: Option<&str>,
) -> Result<Option<String>> {
    let history;
    let candidates = if let Some(sig) = supplied {
        vec![sig]
    } else {
        history = rpc
            .call(
                "getSignaturesForAddress",
                json!([record.spent,{"commitment":"finalized","limit":16}]),
            )
            .await?;
        history
            .as_array()
            .context("Missing transaction history.")?
            .iter()
            .filter(|e| e.get("err") == Some(&Value::Null) && e["slot"] == p.settled)
            .take(4)
            .filter_map(|e| e["signature"].as_str())
            .collect()
    };
    for sig in candidates {
        if signature_bytes(sig).is_err() {
            continue;
        }
        let config = json!({
            "commitment": "finalized",
            "encoding": "json",
            "maxSupportedTransactionVersion": 1,
        });
        let tx = rpc.call("getTransaction", json!([sig, config])).await?;
        if matches(&tx, sig, record, p) {
            return Ok(Some(sig.to_owned()));
        }
    }
    Ok(None)
}

pub async fn withdrawal_status(
    rpc: &Rpc,
    id: &str,
    nullifier: &[u8],
    signature: Option<&str>,
) -> Result<Value> {
    let supplied = signature.filter(|sig| !sig.is_empty());
    if let Some(sig) = supplied {
        signature_bytes(sig)?;
    }
    let Some(record) = read(rpc, id, nullifier).await? else {
        let mut status = json!({"state":"unspent","settlementSignature":null});
        if let Some(sig) = supplied {
            status["transaction"] = chain::receipt(rpc, sig).await?;
        }
        return Ok(status);
    };
    let receipt = record.receipt();
    let Some(payout) = &record.payout else {
        return Ok(json!({"state":"legacy_spend","receipt":receipt,"settlementSignature":null}));
    };
    // A missing archive must never turn a permanent receipt into an unspent note.
    let found = find_signature(rpc, &record, payout, supplied)
        .await
        .unwrap_or(None);
    let state = if found.is_some() {
        "finalized"
    } else {
        "payout_recorded"
    };
    Ok(json!({"state":state,"settlementSignature":found,"receipt":receipt}))
}
