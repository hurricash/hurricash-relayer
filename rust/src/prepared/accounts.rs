//! Read the pool and a bounded window of its most recent finalized commitments.
use crate::{POOL, SYSTEM, chain, disc, key, pda, transport::Rpc};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hurricash_withdrawal::wire::{DEPTH, Hash, context};
use serde_json::Value;

const LEAVES_PER_PAGE: usize = 32;
const HISTORY: usize = 64;

pub struct Point {
    pub commitment: Hash,
    pub slot: u64,
}

pub(super) fn unallocated(row: &Value) -> bool {
    row.is_null()
        || (row["owner"] == SYSTEM
            && row["executable"] == false
            && row["space"] == 0
            && row["data"][0] == ""
            && row["data"][1] == "base64")
}

pub(super) fn account(row: &Value, kind: &str, sizes: &[usize]) -> Result<Vec<u8>> {
    ensure!(
        row["owner"] == POOL && row["executable"] == false && row["data"][1] == "base64",
        "Invalid finalized program account."
    );
    let size = row["space"]
        .as_u64()
        .context("Missing program account size.")? as usize;
    ensure!(sizes.contains(&size), "Wrong program account size.");
    let encoded = row["data"][0]
        .as_str()
        .context("Missing program account data.")?;
    ensure!(
        encoded.len() == size.div_ceil(3) * 4,
        "Wrong program account encoding."
    );
    let data = STANDARD.decode(encoded)?;
    ensure!(
        data.len() == size && data.starts_with(&disc("account", kind)),
        "Unexpected program account format."
    );
    Ok(data)
}

pub(super) fn word<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    Ok(data
        .get(offset..offset + N)
        .context("Missing account field.")?
        .try_into()?)
}

pub(super) fn hash_address(label: &[u8], pool: &[u8; 32], hash: &[u8]) -> Result<String> {
    ensure!(hash.len() == 48, "Expected a 48-byte value.");
    pda(POOL, &[label, pool, &hash[..32], &hash[32..]])
}

fn count(data: &[u8], offset: usize) -> Result<usize> {
    Ok(u32::from_le_bytes(word(data, offset)?) as usize)
}

async fn commitments(
    rpc: &Rpc,
    pool: &[u8; 32],
    from: usize,
    end: usize,
    min_slot: u64,
) -> Result<(u64, Vec<Hash>)> {
    let first = from / LEAVES_PER_PAGE;
    let stop = end.div_ceil(LEAVES_PER_PAGE);
    let pages = (first..stop)
        .map(|i| pda(POOL, &[b"page", pool, &(i as u32).to_le_bytes()]))
        .collect::<Result<Vec<_>>>()?;
    let keys = pages.iter().map(String::as_str).collect::<Vec<_>>();
    let (slot, rows) = chain::multiple(rpc, &keys, min_slot, None).await?;
    let mut leaves = Vec::with_capacity(end - from);
    for (i, row) in rows.iter().enumerate() {
        let n = first + i;
        let start = from.saturating_sub(n * LEAVES_PER_PAGE);
        let limit = (end - n * LEAVES_PER_PAGE).min(LEAVES_PER_PAGE);
        let data = account(row, "Page", &[1584])?;
        let used = count(&data, 44)?;
        ensure!(
            data[8..40] == *pool
                && count(&data, 40)? == n
                && (limit..=LEAVES_PER_PAGE).contains(&used),
            "Invalid finalized commitment page."
        );
        for index in start..limit {
            leaves.push(word(&data, 48 + index * 48)?);
        }
    }
    ensure!(
        leaves.len() == end - from,
        "Incomplete commitment snapshot."
    );
    Ok((slot, leaves))
}

pub async fn checkpoint(rpc: &Rpc, id: &str, root: &[u8]) -> Result<Point> {
    ensure!(root.len() == 48, "Expected a 48-byte root.");
    chain::network(rpc).await?;
    let genesis = rpc.genesis();
    let pool = chain::pool(genesis, id)?;
    let pool_key = key(&pool)?;
    let amount = chain::amount(id)?;
    let (slot, rows) = chain::multiple(rpc, &[&pool], 0, None).await?;
    let state = account(&rows[0], "Pool", &[1112])?;
    let end = count(&state, 144)?;
    ensure!(
        state[8..40] == key(genesis)?
            && u64::from_le_bytes(word(&state, 40)?) == amount
            && state[48..96] == context(&key(genesis)?, &key(POOL)?, &pool_key, amount)
            && (1..=1 << DEPTH).contains(&end)
            && count(&state, 148)? <= end,
        "Pool account does not match this deployment."
    );

    let from = end.saturating_sub(if &state[96..144] == root { 1 } else { HISTORY });
    let (page_slot, leaves) = commitments(rpc, &pool_key, from, end, slot).await?;
    let addresses = leaves
        .iter()
        .map(|leaf| hash_address(b"entry", &pool_key, leaf))
        .collect::<Result<Vec<_>>>()?;
    let keys = addresses.iter().map(String::as_str).collect::<Vec<_>>();
    let (slot, entries) = chain::multiple(rpc, &keys, page_slot, None).await?;
    for (i, (row, commitment)) in entries.iter().zip(leaves).enumerate() {
        let data = account(row, "Entry", &[172])?;
        ensure!(
            data[8..40] == pool_key && count(&data, 72)? == from + i && data[76..124] == commitment,
            "Invalid checkpoint entry."
        );
        if &data[124..172] == root {
            return Ok(Point { commitment, slot });
        }
    }
    bail!("Checkpoint expired.")
}
