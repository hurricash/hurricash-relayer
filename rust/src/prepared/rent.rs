//! A second signer approves the exact message after receiving a priced, expiring ticket.
use super::Point;
use crate::{
    chain::{Head, MAX_SAFE},
    key, signature_bytes,
};
use anyhow::{Context, Result, ensure};
use ring::{
    hmac,
    signature::{ED25519, UnparsedPublicKey},
};
use serde_json::{Value, json};

#[derive(Clone, Copy)]
pub struct Rent<'a> {
    pub payer: &'a str,
    pub ticket: Option<&'a str>,
    pub signature: Option<&'a str>,
    pub key: &'a [u8; 32],
}

pub(super) struct Ticket<'a> {
    pub blockhash: &'a str,
    pub height: u64,
    pub rent: u64,
    pub fee: u64,
    payload: &'a str,
    mac: [u8; 32],
}

impl<'a> Ticket<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        const INVALID: &str = "Invalid rent-payer ticket.";
        fn number(value: &str) -> Result<u64> {
            ensure!(
                (1..=16).contains(&value.len())
                    && (value == "0" || !value.starts_with('0'))
                    && value.bytes().all(|b| b.is_ascii_digit()),
                INVALID
            );
            Ok(value.parse()?)
        }
        let (payload, tag) = text.rsplit_once('.').context(INVALID)?;
        ensure!(
            tag.len() == 64
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            INVALID
        );
        let mut mac = [0u8; 32];
        hex::decode_to_slice(tag, &mut mac)?;
        let mut fields = payload.split('.');
        let blockhash = fields.next().context(INVALID)?;
        key(blockhash)?;
        let height = number(fields.next().context(INVALID)?)?;
        let rent = number(fields.next().context(INVALID)?)?;
        let fee = number(fields.next().context(INVALID)?)?;
        ensure!(height <= MAX_SAFE && fields.next().is_none(), INVALID);
        Ok(Self {
            blockhash,
            height,
            rent,
            fee,
            payload,
            mac,
        })
    }
}

fn authenticated(genesis: &str, payload: &str, message: &[u8]) -> Vec<u8> {
    let mut body = format!("HURRI/rent-payer/1/{genesis}/{payload}/").into_bytes();
    body.extend_from_slice(message);
    body
}

impl Rent<'_> {
    pub(super) fn issue(
        &self,
        genesis: &str,
        head: &Head,
        point: &Point,
        rent: u64,
        fee: u64,
        message: &[u8],
    ) -> Value {
        let payload = format!(
            "{}.{}.{rent}.{fee}",
            head.blockhash, head.last_valid_block_height
        );
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, self.key),
            &authenticated(genesis, &payload, message),
        );
        json!({
            "state":"awaiting_rent_signature","blockhash":head.blockhash,
            "lastValidBlockHeight":head.last_valid_block_height,
            "checkpointCommitment":hex::encode(point.commitment),
            "receiptRentLamports":rent.to_string(),"networkFeeLamports":fee.to_string(),
            "ticket":format!("{}.{}",payload,hex::encode(tag)),
        })
    }

    pub(super) fn approve(
        &self,
        genesis: &str,
        ticket: &Ticket<'_>,
        message: &[u8],
    ) -> Result<[u8; 64]> {
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, self.key),
            &authenticated(genesis, ticket.payload, message),
            &ticket.mac,
        )
        .map_err(|_| anyhow::anyhow!("Rent-payer ticket does not authorize this transaction."))?;
        let signature = signature_bytes(self.signature.context("Missing rent-payer signature.")?)?;
        UnparsedPublicKey::new(&ED25519, key(self.payer)?)
            .verify(message, &signature)
            .map_err(|_| anyhow::anyhow!("Invalid rent-payer signature."))?;
        Ok(signature)
    }
}
