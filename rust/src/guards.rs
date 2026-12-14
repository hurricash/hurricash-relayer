//! Keep the proxy's signed-transaction policy aligned with the browser's wallet guards.
use crate::{CLASSIC, COMPUTE, POOL, SYSTEM};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use solana_message::VersionedMessage;
use solana_transaction::versioned::VersionedTransaction;
use std::collections::HashSet;

const LIGHTHOUSE: &str = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95";

fn native_assertions(data: &[u8]) -> bool {
    let (count, mut fields) = match data {
        [5, 0 | 1 | 2 | 4 | 5, bytes @ ..] => (1, bytes),
        [6, 0 | 1 | 2 | 4 | 5, n @ 1..=8, bytes @ ..] => (*n, bytes),
        _ => return false,
    };
    for _ in 0..count {
        let Some((&kind, payload)) = fields.split_first() else {
            return false;
        };
        // The last byte of each assertion encodes the comparison to make.
        let (size, max_comparison) = match kind {
            0 | 1 => (8, 5),
            2 => (32, 1),
            3 if payload.first() == Some(&0) => (1, 1),
            _ => return false,
        };
        if !matches!(payload.get(size), Some(&op) if op <= max_comparison) {
            return false;
        }
        fields = &payload[size + 1..];
    }
    fields.is_empty()
}

fn wallet_guards(message: &VersionedMessage, keys: &[String]) -> bool {
    let VersionedMessage::Legacy(msg) = message else {
        return false;
    };
    if msg.header.num_required_signatures != 1
        || msg.header.num_readonly_signed_accounts != 0
        || msg.header.num_readonly_unsigned_accounts != 4
        || keys.len() < 5
        || keys.iter().collect::<HashSet<_>>().len() != keys.len()
    {
        return false;
    }
    let first_read_only = keys.len() - 4;
    let readonly = &keys[first_read_only..];
    if ![LIGHTHOUSE, CLASSIC, COMPUTE, SYSTEM]
        .iter()
        .all(|id| readonly.iter().any(|key| key == id))
    {
        return false;
    }
    let program = |i: u8| keys.get(usize::from(i)).map(String::as_str);
    let mut payments = msg
        .instructions
        .iter()
        .filter(|ix| program(ix.program_id_index) == Some(CLASSIC));
    let Some(payment) = payments.next() else {
        return false;
    };
    let accounts = &payment.accounts;
    if payments.next().is_some()
        || accounts.first() != Some(&0)
        || accounts.last().and_then(|i| program(*i)) != Some(SYSTEM)
    {
        return false;
    }
    let deposit =
        payment.data.first() == Some(&1) && payment.data.len() == 33 && accounts.len() == 5;
    let withdrawal = payment.data.first() == Some(&2)
        && payment.data.len() == 337
        && accounts.len() == 6
        && accounts[3] == accounts[4]
        && payment.data[65..73] == [0; 8];
    if !(deposit || withdrawal) {
        return false;
    }
    let writable: HashSet<u8> = accounts[..accounts.len() - 1].iter().copied().collect();
    if writable.len() != first_read_only
        || writable.iter().any(|x| usize::from(*x) >= first_read_only)
    {
        return false;
    }
    let mut guarded = false;
    for ix in &msg.instructions {
        match program(ix.program_id_index) {
            Some(CLASSIC) => (),
            Some(COMPUTE) if ix.accounts.is_empty() => (),
            Some(LIGHTHOUSE)
                if ix.accounts.len() == 1
                    && writable.contains(&ix.accounts[0])
                    && native_assertions(&ix.data) =>
            {
                guarded = true
            }
            _ => return false,
        }
    }
    guarded
}

pub(crate) fn signed_pool_transaction(s: &str) -> Result<bool, ()> {
    if s.len() > 1644 {
        return Ok(false);
    }
    let Ok(wire) = STANDARD.decode(s) else {
        return Ok(false);
    };
    if wire.len() > 1232 || wire.first() != Some(&1) || STANDARD.encode(&wire) != s {
        return Ok(false);
    }
    let tx = wincode::deserialize_exact::<VersionedTransaction>(&wire).map_err(|_| ())?;
    if matches!(tx.message, VersionedMessage::V1(_)) || tx.sanitize().is_err() {
        return Ok(false);
    }
    let keys = tx
        .message
        .static_account_keys()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if keys.iter().any(|k| k == LIGHTHOUSE) {
        if !wallet_guards(&tx.message, &keys) {
            return Ok(false);
        }
    } else {
        let mut pool = false;
        for ix in tx.message.instructions() {
            match keys
                .get(usize::from(ix.program_id_index))
                .map(String::as_str)
            {
                Some(CLASSIC | POOL) => pool = true,
                Some(COMPUTE) => (),
                _ => return Ok(false),
            }
        }
        if !pool {
            return Ok(false);
        }
    }
    let payer = tx.message.static_account_keys().first().ok_or(())?;
    let signature = tx.signatures.first().ok_or(())?;
    Ok(UnparsedPublicKey::new(&ED25519, payer.as_ref())
        .verify(wire.get(65..).ok_or(())?, signature.as_ref())
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_assertions() {
        let data = [
            6, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 3, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(native_assertions(&data));
        for cut in 0..data.len() {
            assert!(!native_assertions(&data[..cut]));
        }
        assert!(!native_assertions(&[data.as_slice(), &[0]].concat()));
        for pair in [
            [5, 3, 3, 0, 0],
            [5, 1, 3, 1, 0],
            [5, 1, 3, 0, 2],
            [5, 1, 4, 0, 0],
        ] {
            assert!(!native_assertions(&pair));
        }
        assert!(native_assertions(&[5, 1, 3, 0, 1]));
        let mut owner = [0; 36];
        owner[0] = 5;
        owner[2] = 2;
        assert!(native_assertions(&owner));
        assert!(!native_assertions(&owner[..35]));
        owner[35] = 2;
        assert!(!native_assertions(&owner));
    }
}
