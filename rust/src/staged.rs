//! Sponsored proof verification on the original Solana pool.
//! The caller persists each signed stage before the first broadcast.
mod accounts;
mod instruction;
mod quote;
mod run;

use crate::{transport::Rpc, wire::Signer};
pub use accounts::inspect_prepared;
use anyhow::{Context, Result, ensure};
use hurricash_withdrawal::wire::{MAX_PROOF, STATEMENT_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const VERIFIER: &str = "2UgS88rn7VfvVbnLz3HcF5Bkg8VVr7fJcMhENUZrRSws";
pub const MAX_PACKET: usize = MAX_PROOF + STATEMENT_BYTES;
const CHUNK: usize = 900;
const BATCH: usize = 3739;
const STAGES: u64 = 3600;
const MAX_SAFE: u64 = (1u64 << 53) - 1;

#[derive(Clone, Copy)]
pub struct Limits {
    pub cap: u64,
    pub subsidy: u64,
    pub fee: u64,
    pub reserve: u64,
    pub expiry: u64,
    pub slot: u64,
}

pub struct Source<'a> {
    pub rpc: &'a Rpc,
    pub worker: &'a Signer,
    pub blockhash: &'a str,
    pub job: &'a str,
    pub packet: &'a [u8],
    pub limits: Limits,
    pub try_v1: bool,
}

pub trait Hooks: Send {
    fn save(&mut self, journal: &Journal) -> impl Future<Output = Result<()>> + Send;
    fn check(&mut self) -> impl Future<Output = Result<()>> + Send;
    fn notify(&mut self, phase: &str);
}

#[derive(Debug, Clone)]
pub struct Target {
    pub session: String,
    pub buffer: String,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workload {
    pub transactions: u64,
    pub signatures: u64,
    pub minimum_slots: u64,
}

impl Workload {
    fn new(length: usize, transport: &str) -> Result<Self> {
        ensure!(
            (STATEMENT_BYTES + 1..=MAX_PACKET).contains(&length),
            "Invalid proof length."
        );
        let size = match transport {
            "v1" => BATCH,
            "legacy" => CHUNK,
            _ => anyhow::bail!("Invalid upload transport."),
        };
        let transactions = length.div_ceil(size) as u64 + STAGES + 12;
        Ok(Self {
            transactions,
            signatures: transactions + 3,
            minimum_slots: transactions * 3 + 128,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quote {
    pub transport: String,
    #[serde(with = "decimal")]
    pub reserve: u64,
    pub workload: Workload,
    #[serde(with = "decimal")]
    pub buffer_rent: u64,
    #[serde(with = "decimal")]
    pub fri_rent: u64,
    #[serde(with = "decimal")]
    pub fees: u64,
    #[serde(with = "decimal")]
    pub total_rent: u64,
    #[serde(with = "decimal")]
    pub receipt_rent: u64,
    #[serde(with = "decimal")]
    pub irreversible: u64,
    pub affordable: bool,
    pub sufficient_balance: bool,
    pub sufficient_time: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub signature: String,
    pub last_valid_block_height: u64,
    pub wire: String,
    #[serde(with = "decimal")]
    pub fee: u64,
    pub step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Expense {
    #[serde(with = "decimal")]
    pub spent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Journal {
    pub expense: Expense,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "decimal::optional"
    )]
    pub serial: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cleanup: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub v1_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u64>,
}

// The original journal encodes only bigint fields as decimal strings.
pub(crate) mod decimal {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(n)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let text = String::deserialize(d)?;
        let amount = text.parse::<u64>().map_err(D::Error::custom)?;
        if amount.to_string() != text {
            return Err(D::Error::custom(
                "Noncanonical amount in sponsorship journal.",
            ));
        }
        Ok(amount)
    }

    pub mod optional {
        use serde::{Deserializer, Serializer};

        pub fn serialize<S: Serializer>(n: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
            match n {
                Some(value) => super::serialize(value, s),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
            super::deserialize(d).map(Some)
        }
    }
}

fn child(worker: &Signer, job: &str, role: &str) -> Result<Signer> {
    // This domain is private to key derivation. Never return the signature to a client.
    let message = format!("Hurricash/worker/account/v1/{job}/{role}");
    let signature = Zeroizing::new(worker.sign(message.as_bytes()));
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(&signature[..]).into());
    Signer::from_seed(&seed)
}

fn number(value: &serde_json::Value, label: &'static str) -> Result<u64> {
    value.as_u64().filter(|&n| n <= MAX_SAFE).context(label)
}

#[cfg(test)]
mod tests;
