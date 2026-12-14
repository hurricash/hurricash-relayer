//! Finalized Solana snapshots shared by health checks and payouts.
use crate::{
    POOL, SYSTEM, disc, key, pda, signature_bytes,
    transport::Rpc,
    wire::{self, Ix, Meta, Signer},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

const CLOCK: &str = "SysvarC1ock11111111111111111111111111111111";
const SYSVAR: &str = "Sysvar1111111111111111111111111111111111111";
const SPL: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SPL_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
pub const MAX_SAFE: u64 = (1 << 53) - 1;

#[derive(Clone)]
pub struct Core {
    pub rpc: Rpc,
    pub signer: Signer,
    pub record: String,
    pub endpoint: String,
    pub cap: u64,
    pub subsidy: u64,
    pub on_demand: bool,
}

#[derive(Debug, Clone)]
pub struct Head {
    pub slot: u64,
    pub blockhash: String,
    pub last_valid_block_height: u64,
}

#[derive(Debug, Clone)]
pub struct Directory {
    pub genesis: String,
    pub registry: String,
    pub record: String,
    pub worker: String,
    pub endpoint: String,
    pub reserve: u64,
    pub balance: u64,
    pub fee_bps: u16,
    pub staked: bool,
    pub fresh: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quote {
    pub genesis: String,
    pub registry: String,
    pub relayer: String,
    pub worker: String,
    pub endpoint: String,
    pub fee_bps: u16,
    #[serde(with = "crate::staged::decimal")]
    pub denomination_lamports: u64,
    #[serde(with = "crate::staged::decimal")]
    pub fee_lamports: u64,
    #[serde(with = "crate::staged::decimal")]
    pub recipient_lamports: u64,
}

pub fn amount(id: &str) -> Result<u64> {
    let i = ["0.01", "0.1", "1", "10", "25", "50", "100"]
        .iter()
        .position(|n| *n == id)
        .context("Unknown pool.")?;
    Ok(hurricash_withdrawal::wire::DENOMINATIONS[i])
}

pub fn pool(genesis: &str, id: &str) -> Result<String> {
    pda(POOL, &[b"pool", &key(genesis)?, &amount(id)?.to_le_bytes()])
}

pub fn number(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .filter(|n| *n <= MAX_SAFE)
        .context("Invalid RPC integer.")
}

pub async fn network(rpc: &Rpc) -> Result<()> {
    ensure!(
        rpc.call("getGenesisHash", json!([])).await? == rpc.genesis(),
        "Incorrect RPC genesis."
    );
    Ok(())
}

pub async fn head(rpc: &Rpc) -> Result<Head> {
    network(rpc).await?;
    let slot = number(
        &rpc.call("getSlot", json!([{"commitment":"finalized"}]))
            .await?,
    )?;
    let response = rpc
        .call(
            "getLatestBlockhash",
            json!([{"commitment":"finalized","minContextSlot":slot}]),
        )
        .await?;
    let observed = number(&response["context"]["slot"])?;
    ensure!(observed >= slot, "Stale blockhash.");
    let blockhash = response["value"]["blockhash"]
        .as_str()
        .context("Missing blockhash.")?;
    key(blockhash)?;
    Ok(Head {
        slot: observed,
        blockhash: blockhash.to_owned(),
        last_valid_block_height: number(&response["value"]["lastValidBlockHeight"])?,
    })
}

pub async fn multiple(
    rpc: &Rpc,
    keys: &[&str],
    min_slot: u64,
    slice: Option<usize>,
) -> Result<(u64, Vec<Value>)> {
    ensure!((1..=100).contains(&keys.len()), "Invalid snapshot size.");
    let mut cfg = json!({"encoding":"base64","commitment":"finalized","minContextSlot":min_slot});
    if let Some(length) = slice {
        cfg["dataSlice"] = json!({"offset":0,"length":length});
    }
    let mut reply = rpc.call("getMultipleAccounts", json!([keys, cfg])).await?;
    let slot = number(&reply["context"]["slot"])?;
    let Value::Array(rows) = reply["value"].take() else {
        anyhow::bail!("Missing account snapshot.")
    };
    ensure!(
        slot >= min_slot && rows.len() == keys.len(),
        "Incomplete account snapshot."
    );
    Ok((slot, rows))
}

pub async fn submit(rpc: &Rpc, wire: &[u8]) -> Result<String> {
    let signature = wire::signature(wire)?;
    network(rpc).await?;
    let sent = rpc
        .call(
            "sendTransaction",
            json!([STANDARD.encode(wire),{
                "encoding":"base64","skipPreflight":false,"preflightCommitment":"confirmed"
            }]),
        )
        .await?;
    ensure!(sent == signature, "RPC returned a different signature.");
    Ok(signature)
}

pub async fn receipt(rpc: &Rpc, id: &str) -> Result<Value> {
    signature_bytes(id)?;
    network(rpc).await?;
    let reply = rpc
        .call(
            "getSignatureStatuses",
            json!([[id],{"searchTransactionHistory":true}]),
        )
        .await?;
    let row = reply["value"].get(0).context("Missing signature status.")?;
    let state = row["confirmationStatus"].as_str().unwrap_or("unknown");
    ensure!(
        state != "finalized" || row.get("err").is_some(),
        "Incomplete final status."
    );
    Ok(match state {
        "finalized" if !row["err"].is_null() => {
            json!({"signature":id,"state":"failed","error":"Solana rejected the transaction."})
        }
        "finalized" => json!({"signature":id,"state":state,"slot":number(&row["slot"])?}),
        _ => json!({"signature":id,"state":state}),
    })
}

fn data(row: &Value, owner: &str) -> Result<Vec<u8>> {
    ensure!(
        row["owner"] == owner && row["executable"] == false && row["data"][1] == "base64",
        "Incorrect account owner or encoding."
    );
    Ok(STANDARD.decode(row["data"][0].as_str().context("Missing account bytes.")?)?)
}

fn at<const N: usize>(v: &[u8], offset: usize) -> Result<[u8; N]> {
    Ok(v.get(offset..offset + N)
        .context("Truncated account.")?
        .try_into()?)
}

fn address(v: &[u8], offset: usize) -> Result<String> {
    Ok(bs58::encode(at::<32>(v, offset)?).into_string())
}

fn operator(row: &Value) -> Result<Vec<u8>> {
    let bytes = data(row, POOL)?;
    ensure!(
        (134..=294).contains(&bytes.len()) && bytes.starts_with(&disc("account", "Relayer")),
        "Invalid relayer account."
    );
    Ok(bytes)
}

impl Directory {
    fn decode(
        genesis: &str,
        registry: &str,
        record: &str,
        registered_worker: &str,
        rows: &[Value],
    ) -> Result<Self> {
        let [reg, clock, op, balance] = rows else {
            anyhow::bail!("Incomplete worker snapshot.")
        };
        let reg = data(reg, POOL)?;
        ensure!(
            matches!(reg.len(), 113 | 121)
                && reg.starts_with(&disc("account", "Registry"))
                && reg[8..40] == key(genesis)?,
            "Invalid registry."
        );
        let mint = address(&reg, 40)?;
        let token = address(&reg, 72)?;
        let decimals = u32::from(reg[104]);
        let reserve = u64::from_le_bytes(at(&reg, 105)?);
        ensure!(
            reserve > 0 && mint != SYSTEM && decimals <= 15,
            "Invalid registry policy."
        );
        let op = operator(op)?;
        let owner = address(&op, 40)?;
        let worker = address(&op, 72)?;
        ensure!(
            worker == registered_worker
                && address(&op, 8)? == registry
                && pda(POOL, &[b"relayer", &key(registry)?, &key(&owner)?])? == record,
            "Operator snapshot changed."
        );
        let units = u64::from_le_bytes(at(&op, 104)?);
        let staked = match token.as_str() {
            SYSTEM => {
                ensure!(reg.len() == 113 && decimals == 0, "Invalid bootstrap registry.");
                owner == mint && units == 0
            }
            SPL | SPL_2022 => {
                let supply = u64::from_le_bytes(at(&reg, 113)?);
                ensure!(supply > 0, "Missing HURRI supply snapshot.");
                units >= supply.div_ceil(200)
            }
            _ => anyhow::bail!("Invalid registry token program."),
        };
        let fee_bps = u16::from_le_bytes(at(&op, 112)?);
        ensure!((25..=35).contains(&fee_bps), "Invalid relayer rate.");
        let last = i64::from_le_bytes(at(&op, 114)?);
        let timestamp = i64::from_le_bytes(at(&data(clock, SYSVAR)?, 32)?);
        let len = u32::from_le_bytes(at(&op, 130)?) as usize;
        ensure!((9..=160).contains(&len), "Invalid endpoint length.");
        let endpoint =
            std::str::from_utf8(op.get(134..134 + len).context("Truncated endpoint.")?)?.to_owned();
        let parsed = Url::parse(&endpoint)?;
        ensure!(
            parsed.scheme() == "https"
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.fragment().is_none()
                && parsed.query().is_none(),
            "Invalid public endpoint."
        );
        let balance = if balance.is_null() {
            0
        } else {
            balance["lamports"]
                .as_u64()
                .context("Missing operating balance.")?
        };
        Ok(Self {
            genesis: genesis.to_owned(),
            registry: registry.to_owned(),
            record: record.to_owned(),
            worker,
            endpoint,
            reserve,
            balance,
            fee_bps,
            staked,
            fresh: last > 0 && last <= timestamp && timestamp.saturating_sub(last) <= 120,
        })
    }

    pub fn quote(&self, id: &str) -> Result<Quote> {
        self.classic_quote(id, false)
    }

    // An expired liveness timestamp can only be refreshed inside a v2 payout.
    // Stake, registration, balance and fee policy must already hold.
    pub fn classic_quote(&self, id: &str, on_demand: bool) -> Result<Quote> {
        ensure!(
            self.staked && self.balance >= self.reserve && (self.fresh || on_demand),
            "The selected relayer is unavailable."
        );
        let amount = amount(id)?;
        let fee = amount * u64::from(self.fee_bps) / 10_000;
        Ok(Quote {
            genesis: self.genesis.clone(),
            registry: self.registry.clone(),
            relayer: self.record.clone(),
            worker: self.worker.clone(),
            endpoint: self.endpoint.clone(),
            fee_bps: self.fee_bps,
            denomination_lamports: amount,
            fee_lamports: fee,
            recipient_lamports: amount - fee,
        })
    }
}

impl Core {
    pub async fn directory(&self) -> Result<Directory> {
        let rpc = &self.rpc;
        network(rpc).await?;
        let genesis = rpc.genesis();
        let registry = pda(POOL, &[b"registry", &key(genesis)?])?;
        let (slot, header) = multiple(rpc, &[&registry, CLOCK], 0, None).await?;
        ensure!(header[1]["owner"] == SYSVAR, "Invalid clock.");
        let first=rpc.call("getAccountInfo",json!([&self.record,{"encoding":"base64","commitment":"finalized","minContextSlot":slot}])).await?;
        let at = number(&first["context"]["slot"])?;
        ensure!(at >= slot, "Stale operator record.");
        let worker = address(&operator(&first["value"])?, 72)?;
        let (_, rows) = multiple(
            rpc,
            &[&registry, CLOCK, &self.record, &worker],
            at,
            Some(294),
        )
        .await?;
        ensure!(
            rows[0]["data"] == header[0]["data"],
            "Registry changed during read."
        );
        Directory::decode(genesis, &registry, &self.record, &worker, &rows)
    }

    pub fn heartbeat(&self, directory: &Directory, slot: u64) -> Ix {
        let mut bytes = disc("global", "heartbeat").to_vec();
        bytes.extend_from_slice(&slot.to_le_bytes());
        Ix::new(
            POOL,
            vec![
                Meta::rs(self.signer.address()),
                Meta::r(&directory.registry),
                Meta::w(&self.record),
            ],
            bytes,
        )
    }
}
