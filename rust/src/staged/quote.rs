use super::{
    BATCH, CHUNK, Limits, Quote, Source, Workload,
    accounts::{RECEIPT_BYTES, Stage, UPLOAD_BYTES},
    child, instruction, number,
};
use crate::{
    POOL,
    transport::{self, Rpc},
    wire,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Mutex as Queue, OnceCell},
    task::JoinSet,
    time::Instant,
};

pub(super) async fn cost(rpc: &Rpc, tx: &[u8]) -> Result<u64> {
    let msg = STANDARD.encode(wire::message(tx)?);
    let cost = rpc
        .call("getFeeForMessage", json!([msg,{"commitment":"confirmed"}]))
        .await?;
    let fee = number(
        &cost["value"],
        "The RPC could not price the signed transaction.",
    )?;
    ensure!(fee > 0, "The RPC could not price the signed transaction.");
    Ok(fee)
}

pub(super) async fn rent(rpc: &Rpc, size: usize) -> Result<u64> {
    let reply = rpc
        .call(
            "getMinimumBalanceForRentExemption",
            json!([size,{"commitment":"confirmed"}]),
        )
        .await?;
    number(&reply, "Invalid rent quote.")
}

pub(super) async fn balance(s: &Source<'_>) -> Result<u64> {
    let reply = s
        .rpc
        .call(
            "getBalance",
            json!([s.worker.address(),{"commitment":"confirmed"}]),
        )
        .await?;
    reply["value"].as_u64().context("Invalid RPC balance.")
}

type Rent = Arc<OnceCell<(Instant, u64)>>;
struct Estimate {
    genesis: String,
    size: usize,
    rent: Rent,
}

// Share in-flight estimates, then cache only successful reads. New jobs always reprice.
static ESTIMATES: Mutex<VecDeque<Estimate>> = Mutex::new(VecDeque::new());
static RENT_QUEUE: Queue<()> = Queue::const_new(());

fn estimates() -> std::sync::MutexGuard<'static, VecDeque<Estimate>> {
    ESTIMATES.lock().unwrap_or_else(|e| e.into_inner())
}

fn lookup(genesis: &str, size: usize) -> Result<Rent> {
    let mut cache = estimates();
    let hit = cache
        .iter()
        .position(|entry| entry.size == size && entry.genesis == genesis)
        .and_then(|i| cache.remove(i))
        .filter(|entry| match entry.rent.get() {
            Some((finished, _)) => finished.elapsed() < Duration::from_secs(60),
            None => Arc::strong_count(&entry.rent) > 1,
        });
    if cache.len() >= 64 {
        let complete = cache
            .iter()
            .position(|e| e.rent.initialized() || Arc::strong_count(&e.rent) == 1)
            .ok_or_else(|| transport::cooldown(1))?;
        cache.remove(complete);
    }
    let entry = hit.unwrap_or_else(|| Estimate {
        genesis: genesis.into(),
        size,
        rent: Arc::new(OnceCell::new()),
    });
    let value = entry.rent.clone();
    cache.push_back(entry);
    Ok(value)
}

async fn estimate_rent(rpc: &Rpc, size: usize) -> Result<u64> {
    let cell = lookup(rpc.genesis(), size)?;
    let amount = cell
        .get_or_try_init(|| async {
            let _guard = RENT_QUEUE.lock().await;
            let value = rent(rpc, size).await?;
            Result::<_>::Ok((Instant::now(), value))
        })
        .await;
    match amount {
        Ok((_, value)) => Ok(*value),
        Err(e) => {
            estimates().retain(|item| !Arc::ptr_eq(&item.rent, &cell));
            Err(e)
        }
    }
}

async fn quotes(rpc: &Rpc, bytes: usize, estimate: bool) -> Result<[u64; 11]> {
    let mut sizes = [0; 11];
    sizes[..3].copy_from_slice(&[bytes + 8, UPLOAD_BYTES, RECEIPT_BYTES]);
    sizes[3..].copy_from_slice(&Stage::ALL.map(Stage::bytes));
    let mut amounts = [0; 11];
    if estimate {
        for (i, size) in sizes.into_iter().enumerate() {
            amounts[i] = estimate_rent(rpc, size).await?;
        }
    } else {
        let mut reads = JoinSet::new();
        for (i, size) in sizes.into_iter().enumerate() {
            let rpc = rpc.clone();
            reads.spawn(async move { (i, rent(&rpc, size).await) });
        }
        while let Some(row) = reads.join_next().await {
            let (i, value) = row?;
            amounts[i] = value?;
        }
    }
    Ok(amounts)
}

fn price(
    bytes: usize,
    batch_fee: Option<u64>,
    cost: u64,
    rents: [u64; 11],
    balance: u64,
    limits: Limits,
) -> Result<Quote> {
    let (transport, batch) = if batch_fee.is_some() {
        ("v1", BATCH)
    } else {
        ("legacy", CHUNK)
    };
    let workload = Workload::new(bytes, transport)?;
    let uploads = bytes.div_ceil(batch) as u64;
    let fees = (workload.signatures - uploads) as u128 * u128::from(cost)
        + uploads as u128 * u128::from(batch_fee.unwrap_or(cost));
    let fees = u64::try_from(fees).context("Worker fee allowance exceeds the supported range.")?;
    let [
        buffer_rent,
        upload_rent,
        receipt_rent,
        sequence_rent,
        ..,
        fri_rent,
    ] = rents;
    // The sequence is reusable and permanent. Session and checkpoint rent is recovered on cleanup.
    let total_rent = rents[4..]
        .iter()
        .try_fold(
            u128::from(buffer_rent) + u128::from(upload_rent),
            |total, v| total.checked_add(u128::from(*v)),
        )
        .context("Invalid rent quote.")?;
    let total_rent = u64::try_from(total_rent)?;
    let irreversible = fees
        .checked_add(receipt_rent)
        .and_then(|v| v.checked_add(sequence_rent))
        .context("Invalid irreversible allowance.")?;
    Ok(Quote {
        transport: transport.into(),
        reserve: limits.reserve,
        workload,
        buffer_rent,
        fri_rent,
        fees,
        total_rent,
        receipt_rent,
        irreversible,
        affordable: irreversible <= limits.cap
            && irreversible <= limits.fee.saturating_add(limits.subsidy),
        sufficient_balance: u128::from(balance)
            >= u128::from(irreversible) + u128::from(total_rent) + u128::from(limits.reserve),
        sufficient_time: limits.expiry.saturating_sub(limits.slot) >= workload.minimum_slots,
    })
}

impl Source<'_> {
    // A failed instruction can still prove v1 support when the pool actually ran.
    async fn batch_fee(&self) -> Result<Option<u64>> {
        if !self.try_v1 {
            return Ok(None);
        }
        let buffer = child(self.worker, "v1-capability-probe", "buffer")?;
        let payer = self.worker.address();
        let tx = instruction::write(payer, buffer.address(), &[0; BATCH], 0, true)?
            .wire(payer, self.blockhash)?;
        let probe = self
            .rpc
            .call(
                "simulateTransaction",
                json!([STANDARD.encode(&tx),
            {"encoding":"base64","commitment":"confirmed","sigVerify":false}]),
            )
            .await;
        let result = match probe {
            Ok(result) => result,
            Err(e) if transport::unsupported(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let data = &result["value"];
        let marker = format!("Program {POOL} invoke [1]");
        if data["logs"]
            .as_array()
            .is_some_and(|logs| logs.iter().any(|line| line == &marker))
        {
            return match cost(self.rpc, &tx).await {
                Ok(cost) => Ok(Some(cost)),
                Err(e) if transport::unsupported(&e) => Ok(None),
                Err(e) => Err(e),
            };
        }
        ensure!(
            transport::unsupported_message(&data["err"].to_string()),
            "Could not confirm v1 support from the live validator."
        );
        Ok(None)
    }

    pub async fn quote(&self, packet_bytes: usize, estimate: bool) -> Result<Quote> {
        Workload::new(packet_bytes, "legacy")?;
        let batch_fee = self.batch_fee().await?;
        let (available, rents) =
            tokio::try_join!(balance(self), quotes(self.rpc, packet_bytes, estimate))?;
        let buffer = child(self.worker, self.job, "buffer")?;
        let payer = self.worker.address();
        let seal = instruction::seal(payer, buffer.address())?.wire(payer, self.blockhash)?;
        let fee = cost(self.rpc, &seal).await?;
        price(packet_bytes, batch_fee, fee, rents, available, self.limits)
    }
}
