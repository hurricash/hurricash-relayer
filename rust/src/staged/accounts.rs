use super::{MAX_PACKET, STATEMENT_BYTES, VERIFIER, number};
use crate::{POOL, disc, key, pda, transport::Rpc};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hurricash_withdrawal::wire::UPLOAD_PREFIX;
use serde_json::{Value, json};

pub(super) const UPLOAD_BYTES: usize = 81;
pub(super) const RECEIPT_BYTES: usize = 233;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(super) enum Stage {
    Sequence,
    Session,
    Ood,
    Pcs,
    Air,
    Mmcs,
    Reduction,
    Fri,
}

use Stage::*;

impl Stage {
    // Order matches the persisted cost calculation and the account snapshot.
    pub const ALL: [Self; 8] = [Sequence, Session, Ood, Pcs, Air, Mmcs, Reduction, Fri];

    pub const fn bytes(self) -> usize {
        match self {
            Sequence => 16,
            Session => 422,
            Ood => 2145,
            Pcs => 1234,
            Air => 762,
            Mmcs => 5239,
            Reduction => 4953,
            Fri => 17033,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Sequence => "VerificationSequence",
            Session => "VerificationSession",
            Ood => "OodCheckpoint",
            Pcs => "PcsCheckpoint",
            Air => "AirCheckpoint",
            Mmcs => "MmcsCheckpoint",
            Reduction => "ReductionCheckpoint",
            Fri => "FriCheckpoint",
        }
    }
}

pub(super) fn upload_address(buffer: &str) -> Result<String> {
    pda(POOL, &[b"upload", &key(buffer)?])
}

pub(super) fn sequence_address(authority: &str) -> Result<String> {
    pda(VERIFIER, &[b"verify-sequence", &key(authority)?])
}

#[derive(Debug)]
pub(super) struct Addresses<'a> {
    pub authority: &'a str,
    pub buffer: &'a str,
    pub upload: String,
    pub serial: u64,
    pub keys: [String; 8],
}

impl<'a> Addresses<'a> {
    pub fn new(
        authority: &'a str,
        buffer: &'a str,
        air: &str,
        fri: &str,
        serial: u64,
    ) -> Result<Self> {
        let session = pda(
            VERIFIER,
            &[b"verification", &key(authority)?, &serial.to_le_bytes()],
        )?;
        let session_key = key(&session)?;
        let checkpoint = |name: &[u8]| pda(VERIFIER, &[name, &session_key]);
        Ok(Self {
            authority,
            buffer,
            upload: upload_address(buffer)?,
            serial,
            keys: [
                sequence_address(authority)?,
                session,
                checkpoint(b"ood")?,
                checkpoint(b"pcs")?,
                air.into(),
                checkpoint(b"mmcs")?,
                checkpoint(b"reduction")?,
                fri.into(),
            ],
        })
    }
    pub fn at(&self, stage: Stage) -> &str {
        &self.keys[stage as usize]
    }

    pub fn borrowed(&self) -> [&str; 8] {
        self.keys.each_ref().map(String::as_str)
    }
}

pub(super) struct Account {
    pub owner: String,
    pub data: Vec<u8>,
}

impl Account {
    fn decode(row: &Value) -> Result<Self> {
        ensure!(
            row["executable"] == false && row["data"][1] == "base64",
            "Unexpected on-chain account format."
        );
        Ok(Self {
            owner: row["owner"]
                .as_str()
                .context("Missing account owner.")?
                .into(),
            data: STANDARD.decode(row["data"][0].as_str().context("Missing account data.")?)?,
        })
    }

    pub fn checked(&self, stage: Stage) -> Result<&[u8]> {
        ensure!(
            self.owner == VERIFIER
                && self.data.len() == stage.bytes()
                && self.data.starts_with(&disc("account", stage.name())),
            "Invalid verifier account: {}",
            stage.name()
        );
        Ok(&self.data)
    }
}

fn pubkey(data: &[u8]) -> String {
    bs58::encode(data).into_string()
}

pub(super) fn at_u32(data: &[u8], offset: usize) -> Result<u32> {
    let raw = data
        .get(offset..offset + 4)
        .context("Missing checkpoint cursor.")?;
    Ok(u32::from_le_bytes(raw.try_into()?))
}

pub(super) struct Upload {
    pub authority: String,
    pub buffer: String,
    pub length: usize,
    pub written: usize,
    pub sealed: bool,
}

impl Upload {
    pub fn decode(account: &Account) -> Result<Self> {
        let data = &account.data;
        ensure!(
            account.owner == POOL
                && data.len() == UPLOAD_BYTES
                && data.starts_with(&disc("account", "Upload"))
                && data[80] <= 1,
            "Invalid pool upload."
        );
        let length = at_u32(data, 72)? as usize;
        let written = at_u32(data, 76)? as usize;
        ensure!(
            length <= MAX_PACKET && written <= length && (data[80] == 0 || written == length),
            "Invalid upload cursor."
        );
        Ok(Self {
            authority: pubkey(&data[8..40]),
            buffer: pubkey(&data[40..72]),
            length,
            written,
            sealed: data[80] == 1,
        })
    }
}

pub(super) fn sequence(account: Option<&Account>) -> Result<u64> {
    let Some(account) = account else {
        return Ok(0);
    };
    Ok(u64::from_le_bytes(
        account.checked(Sequence)?[8..16].try_into()?,
    ))
}

pub(super) struct SessionView<'a> {
    pub buffer: String,
    pub upload: String,
    pub authority: String,
    pub statement: &'a [u8],
    pub serial: u64,
    pub accepted: bool,
}

impl<'a> SessionView<'a> {
    pub fn decode(account: &'a Account) -> Result<Self> {
        let data = account.checked(Session)?;
        Ok(Self {
            authority: pubkey(&data[8..40]),
            buffer: pubkey(&data[40..72]),
            upload: pubkey(&data[72..104]),
            statement: &data[168..408],
            serial: u64::from_le_bytes(data[408..416].try_into()?),
            accepted: data[421] == 1,
        })
    }
    pub fn belongs_to(&self, a: &Addresses<'_>) -> bool {
        self.authority == a.authority
            && self.buffer == a.buffer
            && self.upload == a.upload
            && self.serial == a.serial
    }
}

/// The caller obtains these accounts together, finalized, in upload/buffer/session order.
/// The 240-byte fast path validates the sealed proof against the accepted session.
pub fn inspect_prepared(
    buffer: &str,
    session: Option<&str>,
    rows: &[Value],
    packet: &[u8],
) -> Result<()> {
    ensure!(
        (STATEMENT_BYTES..=MAX_PACKET).contains(&packet.len())
            && (packet.len() != STATEMENT_BYTES || session.is_some()),
        "A public statement requires an accepted verification session."
    );
    ensure!(
        rows.len() == 2 + usize::from(session.is_some()),
        "Proof snapshot unavailable."
    );
    let upload = Account::decode(&rows[0])?;
    ensure!(
        rows[0]["space"] == UPLOAD_BYTES,
        "Invalid proof upload account."
    );
    let meta = Upload::decode(&upload)?;
    let payload = Account::decode(&rows[1])?;
    let payload_space = meta.length + UPLOAD_PREFIX.len();
    ensure!(
        payload.owner == POOL
            && meta.buffer == buffer
            && meta.sealed
            && meta.length > STATEMENT_BYTES
            && rows[1]["space"] == payload_space
            && payload.data.starts_with(UPLOAD_PREFIX),
        "The proof upload is incomplete or unsealed."
    );
    let slice = (packet.len() + UPLOAD_PREFIX.len()).max(if session.is_some() {
        Session.bytes()
    } else {
        0
    });
    ensure!(
        payload.data.len() == payload_space.min(slice),
        "Incomplete proof buffer snapshot."
    );
    let stored = &payload.data[UPLOAD_PREFIX.len()..];
    ensure!(
        stored[..STATEMENT_BYTES] == packet[..STATEMENT_BYTES]
            && (packet.len() == STATEMENT_BYTES
                || (meta.length == packet.len() && stored == packet)),
        "The finalized upload does not contain the submitted proof."
    );
    if let Some(session) = session {
        ensure!(
            meta.authority == session && rows[2]["space"] == Session.bytes(),
            "The proof upload is not pinned to the selected verification session."
        );
        let account = Account::decode(&rows[2])?;
        let bound = SessionView::decode(&account)?;
        ensure!(
            bound.accepted
                && bound.buffer == buffer
                && bound.upload == upload_address(buffer)?
                && bound.statement == &packet[..STATEMENT_BYTES],
            "Withdrawal verification is incomplete."
        );
    }
    Ok(())
}

pub(super) async fn read(
    rpc: &Rpc,
    keys: &[&str],
    slot: u64,
    commitment: &str,
) -> Result<Vec<Option<Account>>> {
    let result = rpc
        .call(
            "getMultipleAccounts",
            json!([keys, {
                "encoding":"base64","commitment":commitment,"minContextSlot":slot
            }]),
        )
        .await?;
    let rows = result["value"]
        .as_array()
        .context("Incomplete account snapshot.")?;
    ensure!(
        number(&result["context"]["slot"], "Incomplete account snapshot.")? >= slot
            && rows.len() == keys.len(),
        "Incomplete account snapshot."
    );
    rows.iter()
        .map(|row| {
            if row.is_null() {
                Ok(None)
            } else {
                Account::decode(row).map(Some)
            }
        })
        .collect()
}

pub(super) async fn closed_at_finality(rpc: &Rpc, keys: &[&str], slot: u64) -> Result<bool> {
    let head = rpc
        .call("getSlot", json!([{"commitment":"finalized"}]))
        .await?;
    if number(&head, "Invalid finalized slot.")? < slot {
        return Ok(false);
    }
    let result = rpc.call("getMultipleAccounts", json!([keys,{
        "encoding":"base64","commitment":"finalized","minContextSlot":slot,"dataSlice":{"offset":0,"length":0}
    }])).await?;
    let rows = result["value"]
        .as_array()
        .context("Incomplete finalized cleanup snapshot.")?;
    ensure!(
        number(&result["context"]["slot"], "Invalid finalized slot.")? >= slot
            && rows.len() == keys.len(),
        "Incomplete finalized cleanup snapshot."
    );
    Ok(rows.iter().all(Value::is_null))
}
