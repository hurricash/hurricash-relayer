use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use hurricash_server::{
    POOL, SYSTEM,
    wire::{Ix, Meta, Signer, legacy, message, signature, v1},
};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use solana_message::VersionedMessage;
use solana_transaction::versioned::VersionedTransaction;
use std::{fs, os::unix::fs::PermissionsExt};

#[derive(Deserialize)]
struct Fixtures {
    payer: String,
    blockhash: String,
    challenge: String,
    response: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    format: String,
    ixs: Vec<Instruction>,
    signers: Vec<String>,
    wire: String,
}

#[derive(Deserialize)]
struct Instruction {
    program: String,
    accounts: Vec<(String, u8)>,
    data: String,
}

fn fixtures() -> Result<Fixtures> {
    Ok(serde_json::from_str(include_str!("../compat/wire.json"))?)
}

fn signer(label: &str) -> Result<Signer> {
    let seed = Sha256::digest(format!("Hurricash/wire fixture/{label}"));
    Signer::from_seed(&seed.into())
}

fn instructions(case: &Case) -> Result<Vec<Ix>> {
    case.ixs
        .iter()
        .map(|ix| {
            let mut accounts = vec![];
            for (address, role) in &ix.accounts {
                accounts.push(match role {
                    0 => Meta::r(address),
                    1 => Meta::w(address),
                    2 => Meta::rs(address),
                    3 => Meta::s(address),
                    _ => bail!("Unexpected account role."),
                });
            }
            Ok(Ix::new(&ix.program, accounts, STANDARD.decode(&ix.data)?))
        })
        .collect()
}

#[test]
fn kit_wire_and_signatures_match_including_rent_payer_and_full_v1_packets() -> Result<()> {
    let suite = fixtures()?;
    assert_eq!(suite.cases.len(), 15);
    for case in &suite.cases {
        let ixs = instructions(case)?;
        let compile = match case.format.as_str() {
            "legacy" => legacy,
            "v1" => v1,
            _ => bail!("Unknown test format."),
        };
        let expected = STANDARD.decode(&case.wire)?;
        let mut actual = compile(&suite.payer, &suite.blockhash, &ixs)?;
        assert_eq!(message(&actual)?, message(&expected)?, "{}", case.name);
        assert!(signature(&actual).is_err());
        let mut reversed = actual.clone();
        for label in &case.signers {
            signer(label)?.sign_wire(&mut actual)?;
        }
        for label in case.signers.iter().rev() {
            signer(label)?.sign_wire(&mut reversed)?;
        }
        assert_eq!(actual, expected, "{}", case.name);
        assert_eq!(reversed, expected, "reversed {}", case.name);
        let tx = wincode::deserialize_exact::<VersionedTransaction>(&actual)?;
        assert_eq!(signature(&actual)?, tx.signatures[0].to_string());
        assert_eq!(message(&actual)?, tx.message.serialize());
        assert_eq!(tx.signatures.len(), case.signers.len());
        for (key, sig) in tx.message.static_account_keys().iter().zip(&tx.signatures) {
            assert!(
                UnparsedPublicKey::new(&ED25519, key.as_ref())
                    .verify(message(&actual)?, sig.as_ref())
                    .is_ok(),
                "{}",
                case.name
            );
        }
        if case.name == "v1-3739" {
            assert_eq!(actual.len(), 4096);
            let mut oversized = ixs;
            oversized[0].data.push(0);
            assert!(v1(&suite.payer, &suite.blockhash, &oversized).is_err());
        }
    }
    Ok(())
}

#[test]
fn health_challenge_uses_ed25519_over_the_original_utf8_bytes() -> Result<()> {
    let suite = fixtures()?;
    let worker = signer("fee")?;
    assert_eq!(worker.address(), suite.payer);
    assert_eq!(
        STANDARD.encode(worker.sign(suite.challenge.as_bytes())),
        suite.response
    );
    Ok(())
}

#[test]
fn base58_order_matches_kit_over_3840_addresses() -> Result<()> {
    let suite = fixtures()?;
    let worker = signer("fee")?;
    let mut results = Sha256::new();
    for n in 0..256 {
        let mut accounts = (0..15)
            .map(|i| {
                let key = Sha256::digest(format!("Hurricash/wire fixture/order/{n}/{i}"));
                let address = bs58::encode(key).into_string();
                if (n + i) % 3 == 0 {
                    Meta::r(&address)
                } else {
                    Meta::w(&address)
                }
            })
            .collect::<Vec<_>>();
        accounts.extend_from_within(..4);
        let size = [0, 1, 64, 127, 128, 255][n % 6];
        let data = (0..size).map(|i| (251 * i + 31) as u8).collect();
        let mut wire = legacy(
            &suite.payer,
            &suite.blockhash,
            &[Ix::new(POOL, accounts, data)],
        )?;
        worker.sign_wire(&mut wire)?;
        results.update(Sha256::digest(wire));
    }
    assert_eq!(
        hex::encode(results.finalize()),
        include_str!("../compat/wire-order.sha256").trim()
    );
    Ok(())
}

#[test]
fn worker_key_creation_is_exclusive_and_loading_checks_permissions_and_public_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("worker.json");
    assert!(Signer::load(&path).is_err());
    assert!(!path.exists());
    assert!(Signer::load(dir.path()).is_err());
    let worker = Signer::generate_new(&path)?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert!(Signer::generate_new(&path).is_err());
    assert_eq!(worker.address(), Signer::load(&path)?.address());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
    assert!(Signer::load(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let mut bytes: Vec<u8> = serde_json::from_slice(&fs::read(&path)?)?;
    assert_eq!(Signer::from_bytes(&bytes)?.address(), worker.address());
    assert!(Signer::from_bytes(&bytes[..32]).is_err());
    fs::write(&path, format!("{}true", serde_json::to_string(&bytes)?))?;
    assert!(Signer::load(&path).is_err());
    bytes.push(0);
    fs::write(&path, serde_json::to_vec(&bytes)?)?;
    assert!(Signer::load(&path).is_err());
    bytes.pop();
    bytes[32] ^= 1;
    assert!(Signer::from_bytes(&bytes).is_err());
    fs::write(&path, serde_json::to_vec(&bytes)?)?;
    assert!(Signer::load(&path).is_err());
    for malformed in ["[1,256]", "[]", "{}", "[true,1]", "[5,6"] {
        fs::write(&path, malformed)?;
        assert!(Signer::load(&path).is_err());
    }
    fs::write(&path, [b' '; 4097])?;
    assert!(Signer::load(&path).is_err());
    Ok(())
}

#[test]
fn signing_rejects_bad_layouts_and_unrelated_keys_without_mutating_the_wire() -> Result<()> {
    let suite = fixtures()?;
    let worker = signer("fee")?;
    let stranger = signer("unknown")?;
    for case in &suite.cases {
        let wire = STANDARD.decode(&case.wire)?;
        let mut unchanged = wire.clone();
        assert!(stranger.sign_wire(&mut unchanged).is_err());
        assert_eq!(unchanged, wire);
        for end in [0, 1, 2, 63, 64, 65, wire.len() - 1] {
            let mut truncated = wire[..end].to_vec();
            assert!(message(&truncated).is_err());
            assert!(signature(&truncated).is_err());
            assert!(worker.sign_wire(&mut truncated).is_err());
            assert_eq!(truncated, wire[..end]);
        }
        let mut extra = wire;
        extra.push(0);
        assert!(message(&extra).is_err());
        assert!(worker.sign_wire(&mut extra).is_err());
    }
    Ok(())
}

#[test]
fn v0_wallet_signature_is_readable_but_the_worker_only_signs_its_own_formats() -> Result<()> {
    let suite = fixtures()?;
    let original = STANDARD.decode(&suite.cases[0].wire)?;
    let worker = signer("fee")?;
    let mut wallet = original[..65].to_vec();
    wallet.push(0x80);
    wallet.extend_from_slice(&original[65..]);
    wallet.push(0);
    let signed = worker.sign(message(&wallet)?);
    wallet[1..65].copy_from_slice(&signed);
    let tx = wincode::deserialize_exact::<VersionedTransaction>(&wallet)?;
    assert!(matches!(tx.message, VersionedMessage::V0(_)));
    assert_eq!(message(&wallet)?, &wallet[65..]);
    assert_eq!(signature(&wallet)?, bs58::encode(signed).into_string());
    assert!(worker.sign_wire(&mut wallet).is_err());
    Ok(())
}

#[test]
fn malformed_inputs_and_invoked_writable_programs_are_rejected() -> Result<()> {
    let suite = fixtures()?;
    let normal = Ix::new(POOL, vec![Meta::s(&suite.payer)], vec![1]);
    for compile in [legacy, v1] {
        for invalid in [
            Ix::new(&suite.payer, vec![], vec![]),
            Ix::new(POOL, vec![Meta::w(POOL)], vec![]),
            Ix::new("invalid", vec![], vec![]),
            Ix::new(POOL, vec![Meta::r("invalid")], vec![]),
            Ix::new(POOL, vec![Meta::w(SYSTEM)], vec![0; 4097]),
        ] {
            assert!(compile(&suite.payer, &suite.blockhash, &[invalid]).is_err());
        }
        assert!(compile(&suite.payer, "invalid", std::slice::from_ref(&normal)).is_err());
        assert!(compile("invalid", &suite.blockhash, std::slice::from_ref(&normal)).is_err());
    }
    Ok(())
}

#[test]
fn malformed_account_layout_is_rejected_before_signing() -> Result<()> {
    let suite = fixtures()?;
    let worker = signer("fee")?;
    let wire = STANDARD.decode(&suite.cases[0].wire)?;
    let mut tx = wincode::deserialize_exact::<VersionedTransaction>(&wire)?;
    let VersionedMessage::Legacy(message) = &mut tx.message else {
        bail!("Expected a legacy heartbeat.");
    };
    message.account_keys[1] = message.account_keys[0];
    let mut duplicate = wincode::serialize(&tx)?;
    assert!(worker.sign_wire(&mut duplicate).is_err());
    let mut malformed = wire.clone();
    malformed[65] = 2;
    assert!(worker.sign_wire(&mut malformed).is_err());
    malformed = wire.clone();
    malformed[66] = 1;
    assert!(worker.sign_wire(&mut malformed).is_err());
    let mut wrong_role = wire;
    wrong_role[67] = u8::MAX;
    assert!(worker.sign_wire(&mut wrong_role).is_err());
    Ok(())
}
