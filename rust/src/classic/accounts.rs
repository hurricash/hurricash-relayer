use super::{Terms, lower_hex, safe_integer};
use crate::{CLASSIC, MAINNET, POOL, SYSTEM, chain, key, pda, transport::Rpc};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

#[derive(Serialize)]
struct Pin {
    slot: u64,
    sha256: String,
    authority: Option<String>,
}

impl Pin {
    fn parse(pin: &Value, genesis: &str) -> Result<Self> {
        let slot = safe_integer(&pin["slot"]).context("Missing deployment slot.")?;
        ensure!(slot > 0 || genesis != MAINNET, "Invalid deployment slot.");
        let sha256 = pin["sha256"]
            .as_str()
            .context("Missing program digest.")?
            .to_owned();
        lower_hex::<32>(&sha256)?;
        let authority = match pin.get("authority") {
            Some(Value::Null) => None,
            Some(Value::String(owner)) => {
                key(owner)?;
                Some(owner.clone())
            }
            _ => anyhow::bail!("Invalid upgrade authority."),
        };
        Ok(Self {
            slot,
            sha256,
            authority,
        })
    }

    fn check(&self, program: &Value, data: &Value, expected_data: &str) -> Result<()> {
        let link = bytes(program, LOADER, true)?;
        ensure!(
            link.len() == 36 && link[..4] == 2u32.to_le_bytes() && link[4..] == key(expected_data)?,
            "Unexpected ProgramData link."
        );
        let header = bytes(data, LOADER, false)?;
        ensure!(
            header.len() > 49
                && header[..4] == 3u32.to_le_bytes()
                && header[4..12] == self.slot.to_le_bytes()
                && header[45..49] == *b"\x7fELF",
            "Invalid ProgramData header."
        );
        match &self.authority {
            Some(owner) => ensure!(
                header[12] == 1 && header[13..45] == key(owner)?,
                "Upgrade authority changed."
            ),
            None => ensure!(header[12] == 0, "Expected an immutable program."),
        }
        // The deployed digest includes all loader padding after the ELF.
        ensure!(
            hex::encode(Sha256::digest(&header[45..])) == self.sha256,
            "Program digest changed."
        );
        Ok(())
    }
}

pub(super) struct Release {
    genesis: String,
    pool: Pin,
    registry: Pin,
    pool_data: String,
    registry_data: String,
}

impl Release {
    pub(super) fn parse(raw: &str, rpc: &Rpc) -> Result<Self> {
        let pin: Value = serde_json::from_str(raw)?;
        let genesis = rpc.genesis();
        key(genesis)?;
        ensure!(pin["genesis"] == genesis, "Wrong Classic network.");
        if genesis == MAINNET {
            let expected: Value =
                serde_json::from_str(include_str!("../../../releases/mainnet.json"))?;
            ensure!(
                pin == expected,
                "Deployment does not match the bundled Mainnet release."
            );
        }
        Ok(Self {
            genesis: genesis.to_owned(),
            pool: Pin::parse(&pin, genesis)?,
            registry: Pin::parse(&pin["registry"], genesis)?,
            pool_data: pda(LOADER, &[&key(CLASSIC)?])?,
            registry_data: pda(LOADER, &[&key(POOL)?])?,
        })
    }

    pub(super) fn public(&self) -> Value {
        json!({
            "program": CLASSIC, "genesis": self.genesis, "slot": self.pool.slot,
            "sha256": self.pool.sha256, "authority": self.pool.authority, "registry": self.registry
        })
    }

    pub(super) async fn verify(&self, rpc: &Rpc) -> Result<()> {
        ensure!(rpc.genesis() == self.genesis, "Wrong Classic network.");
        chain::network(rpc).await?;
        let keys = [CLASSIC, &self.pool_data, POOL, &self.registry_data];
        let minimum = self.pool.slot.max(self.registry.slot);
        let (observed, rows) = chain::multiple(rpc, &keys, minimum, None).await?;
        ensure!(
            rows.len() == keys.len() && observed >= minimum,
            "Incomplete release snapshot."
        );
        self.pool.check(&rows[0], &rows[1], &self.pool_data)?;
        self.registry.check(&rows[2], &rows[3], &self.registry_data)
    }
}

fn bytes(row: &Value, owner: &str, executable: bool) -> Result<Vec<u8>> {
    ensure!(
        row["owner"] == owner && row["executable"] == executable && row["data"][1] == "base64",
        "Invalid program account."
    );
    let data = STANDARD.decode(row["data"][0].as_str().context("Missing account data.")?)?;
    ensure!(
        row["space"].as_u64() == Some(data.len() as u64),
        "Incorrect account length."
    );
    Ok(data)
}

async fn account(
    rpc: &Rpc,
    address: &str,
    minimum: u64,
    tag: &[u8; 8],
    size: usize,
) -> Result<Option<(u64, Vec<u8>)>> {
    chain::network(rpc).await?;
    let (slot, rows) = chain::multiple(rpc, &[address], minimum, None).await?;
    ensure!(
        slot >= minimum && rows.len() == 1,
        "Incomplete account snapshot."
    );
    let row = &rows[0];
    if row.is_null()
        || (row["owner"] == SYSTEM
            && row["executable"] == false
            && row["space"] == 0
            && row["data"] == json!(["", "base64"]))
    {
        return Ok(None);
    }
    let data = bytes(row, CLASSIC, false)?;
    ensure!(
        data.len() == size && data.starts_with(tag),
        "Invalid Classic account layout."
    );
    Ok(Some((slot, data)))
}

pub(super) struct Pool {
    pub address: String,
    pub spent: String,
    amount: u64,
}

impl Pool {
    pub(super) fn derive(genesis: &str, terms: &Terms) -> Result<Self> {
        ensure!(
            genesis != MAINNET || terms.id != "0.01",
            "Test pool unavailable on Mainnet."
        );
        let amount = chain::amount(&terms.id)?;
        let address = pda(CLASSIC, &[b"pool", &key(genesis)?, &amount.to_le_bytes()])?;
        let spent = pda(CLASSIC, &[b"spent", &key(&address)?, &terms.nullifier])?;
        Ok(Self {
            address,
            spent,
            amount,
        })
    }

    pub(super) async fn root_slot(&self, rpc: &Rpc, root: &[u8; 32]) -> Result<Option<u64>> {
        let Some((slot, data)) = account(rpc, &self.address, 0, b"HCPOOLV2", 2648).await? else {
            return Ok(None);
        };
        let count = u32::from_le_bytes(data[48..52].try_into()?) as usize;
        let spent = u32::from_le_bytes(data[52..56].try_into()?) as usize;
        let entry = |index: usize| {
            let offset = 600 + 32 * (index % 64);
            &data[offset..offset + 32]
        };
        ensure!(
            data[8..40] == key(rpc.genesis())?
                && data[40..48] == self.amount.to_le_bytes()
                && count <= 65536
                && spent <= count
                && entry(count) == &data[56..88],
            "Wrong Classic pool or root history."
        );
        let known = (0..(count + 1).min(64)).any(|i| entry(count - i) == root);
        Ok(known.then_some(slot))
    }

    pub(super) async fn receipt(
        &self,
        rpc: &Rpc,
        terms: &Terms,
        minimum: u64,
    ) -> Result<Option<(u16, Value)>> {
        let Some((observed, data)) = account(rpc, &self.spent, minimum, b"HCSPNTV2", 152).await?
        else {
            return Ok(None);
        };
        let fee = u64::from_le_bytes(data[136..144].try_into()?);
        let slot = u64::from_le_bytes(data[144..152].try_into()?);
        ensure!(
            data[8..40] == key(&self.address)?
                && data[40..72] == terms.nullifier
                && fee < self.amount
                && slot <= observed,
            "Invalid Classic spent record."
        );
        if data[72..104] != key(&terms.recipient)?
            || data[104..136] != key(&terms.fee_recipient)?
            || fee != terms.fee
        {
            return Ok(Some(super::denied(
                409,
                "This nullifier already has a different payout.",
            )));
        }
        Ok(Some((
            200,
            json!({"state":"finalized","settlementSlot":slot}),
        )))
    }
}

#[cfg(test)]
mod deployment_tests {
    use super::*;

    #[test]
    fn mainnet_requires_both_pins() -> Result<()> {
        let rpc = Rpc::new(MAINNET, vec!["https://example.invalid".to_owned()], false)?;
        let raw = include_str!("../../../releases/mainnet.json");
        Release::parse(raw, &rpc)?;
        for target in ["", "/registry"] {
            for field in ["slot", "authority", "sha256"] {
                let mut changed: Value = serde_json::from_str(raw)?;
                let entry = changed.pointer_mut(target).unwrap();
                entry[field] = match field {
                    "slot" => json!(1),
                    "authority" => Value::Null,
                    _ => json!("a".repeat(64)),
                };
                assert!(Release::parse(&changed.to_string(), &rpc).is_err());
            }
        }
        Ok(())
    }
}
