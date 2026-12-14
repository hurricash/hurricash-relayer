//! Solana messages for worker-built transactions. Wallet submissions keep their original bytes.
use crate::{COMPUTE, POOL};
use anyhow::{Context, Result, anyhow, ensure};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::de::{Deserializer, Error, SeqAccess, Visitor};
use solana_message::{
    Address, Hash, Message, MessageHeader, VersionedMessage,
    compiled_instruction::CompiledInstruction, v1,
};
use solana_transaction::versioned::VersionedTransaction;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const LEGACY_LIMIT: usize = 1232;
const HEARTBEAT: [u8; 8] = [202, 104, 56, 6, 240, 170, 63, 134];
const DEPOSIT: [u8; 8] = [242, 35, 198, 137, 82, 225, 242, 182];

#[derive(Clone)]
pub struct Signer {
    key: Arc<Ed25519KeyPair>,
    address: String,
}

// Read into a fixed, zeroized buffer even when a malformed key fails halfway through.
struct KeyBytes;
impl<'de> Visitor<'de> for KeyBytes {
    type Value = Zeroizing<[u8; 64]>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a 64-byte Solana keypair")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
        let mut secret = Zeroizing::new([0; 64]);
        for (index, byte) in secret.iter_mut().enumerate() {
            *byte = input
                .next_element()?
                .ok_or_else(|| A::Error::invalid_length(index, &self))?;
        }
        if input.next_element::<u8>()?.is_some() {
            return Err(A::Error::invalid_length(65, &self));
        }
        Ok(secret)
    }
}

impl Signer {
    pub fn load(path: &Path) -> Result<Self> {
        const LIMIT: u64 = 4096;
        let metadata = path.metadata()?;
        ensure!(metadata.is_file(), "Expected a worker keypair file.");
        let file = File::open(path)?;
        let opened = file.metadata()?;
        ensure!(
            opened.is_file()
                && (opened.dev(), opened.ino()) == (metadata.dev(), metadata.ino())
                && opened.mode() & 0o077 == 0,
            "The signer file must be readable by its owner only (chmod 600)."
        );
        let mut body = Zeroizing::new(Vec::with_capacity(LIMIT as usize + 1));
        file.take(LIMIT + 1).read_to_end(&mut body)?;
        ensure!(body.len() <= LIMIT as usize, "Oversized worker keypair.");
        let mut json = serde_json::Deserializer::from_slice(&body);
        let secret = json
            .deserialize_seq(KeyBytes)
            .and_then(|secret| json.end().map(|()| secret))
            .map_err(|_| anyhow!("Invalid worker keypair."))?;
        Self::from_bytes(&secret[..])
    }

    /// Worker files contain both the private seed and the corresponding public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == 64, "Expected a 64-byte Solana keypair.");
        let key = Ed25519KeyPair::from_seed_and_public_key(&bytes[..32], &bytes[32..])
            .map_err(|_| anyhow!("Signer public key mismatch."))?;
        Ok(Self::new(key))
    }

    /// Derived signing seeds are used for temporary proof buffer accounts.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| anyhow!("Invalid Ed25519 seed."))?;
        Ok(Self::new(key))
    }

    fn new(key: Ed25519KeyPair) -> Self {
        let address = bs58::encode(key.public_key().as_ref()).into_string();
        Self {
            key: Arc::new(key),
            address,
        }
    }

    /// Explicit provisioning only. Service startup must load its registered identity.
    pub fn generate_new(path: &Path) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *seed)
            .map_err(|_| anyhow!("Randomness unavailable."))?;
        let signer = Self::from_seed(&seed)?;
        let mut bytes = Zeroizing::new([0u8; 64]);
        bytes[..32].copy_from_slice(&*seed);
        bytes[32..].copy_from_slice(signer.key.public_key().as_ref());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        serde_json::to_writer(&mut file, &bytes[..])?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(signer)
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let mut out = [0; 64];
        out.copy_from_slice(self.key.sign(message).as_ref());
        out
    }

    /// Sign only this signer's slot, leaving the rent payer or buffer signature intact.
    pub fn sign_wire(&self, wire: &mut [u8]) -> Result<()> {
        let tx = decode(wire)?;
        ensure!(
            !matches!(tx.message, VersionedMessage::V0(_)),
            "Unsupported worker transaction."
        );
        let index = tx
            .message
            .static_account_keys()
            .iter()
            .take(tx.signatures.len())
            .position(|key| key.as_ref() == self.key.public_key().as_ref())
            .context("Worker is not a signer of this transaction.")?;
        let (payload, signatures) = parts(wire, &tx);
        let signed = self.sign(payload);
        let start = signatures + 64 * index;
        wire[start..start + 64].copy_from_slice(&signed);
        Ok(())
    }
}

fn decode(wire: &[u8]) -> Result<VersionedTransaction> {
    ensure!(
        wire.len() <= v1::MAX_TRANSACTION_SIZE,
        "Oversized transaction."
    );
    let tx = wincode::deserialize_exact::<VersionedTransaction>(wire)
        .map_err(|_| anyhow!("Unsupported transaction encoding."))?;
    tx.sanitize()
        .map_err(|_| anyhow!("Invalid transaction layout."))?;
    ensure!(
        matches!(tx.message, VersionedMessage::V1(_)) || wire.len() <= LEGACY_LIMIT,
        "Oversized legacy transaction."
    );
    let keys = tx.message.static_account_keys();
    ensure!(
        keys.iter().collect::<BTreeSet<_>>().len() == keys.len(),
        "Duplicate transaction account."
    );
    Ok(tx)
}

// A decoded legacy/v0 packet has a one-byte signature count. V1 appends its
// fixed-size signature array to the message, including the version prefix in the signed bytes.
fn parts<'a>(wire: &'a [u8], tx: &VersionedTransaction) -> (&'a [u8], usize) {
    let n = tx.signatures.len() * 64;
    if matches!(tx.message, VersionedMessage::V1(_)) {
        let end = wire.len() - n;
        (&wire[..end], end)
    } else {
        (&wire[1 + n..], 1)
    }
}

pub fn message(wire: &[u8]) -> Result<&[u8]> {
    Ok(parts(wire, &decode(wire)?).0)
}

pub fn signature(wire: &[u8]) -> Result<String> {
    let tx = decode(wire)?;
    let signature = tx.signatures.first().context("Missing payer signature.")?;
    ensure!(signature.as_ref() != [0; 64], "Missing payer signature.");
    Ok(signature.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub address: String,
    pub writable: bool,
    pub signer: bool,
}

impl Meta {
    pub fn r(address: &str) -> Self {
        Self {
            address: address.to_owned(),
            writable: false,
            signer: false,
        }
    }
    pub fn w(address: &str) -> Self {
        Self {
            writable: true,
            ..Self::r(address)
        }
    }
    pub fn s(address: &str) -> Self {
        Self {
            signer: true,
            ..Self::w(address)
        }
    }
    pub fn rs(address: &str) -> Self {
        Self {
            signer: true,
            ..Self::r(address)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ix {
    pub program: String,
    pub accounts: Vec<Meta>,
    pub data: Vec<u8>,
}

impl Ix {
    pub fn new(program: &str, accounts: Vec<Meta>, data: Vec<u8>) -> Self {
        Self {
            program: program.to_owned(),
            accounts,
            data,
        }
    }

    fn pool_op(&self, discriminator: &[u8]) -> bool {
        self.program == POOL && self.data.starts_with(discriminator)
    }
}

// Kit uses English lower-first collation on base58 text. Case only breaks
// ties after comparing the entire string, including later digits.
fn compare_address(a: &str, b: &str) -> Ordering {
    a.bytes()
        .map(|x| x.to_ascii_lowercase())
        .cmp(b.bytes().map(|x| x.to_ascii_lowercase()))
        .then_with(|| b.cmp(a))
}

fn compile(
    payer: &str,
    blockhash: &str,
    prefix: &[Ix],
    ixs: &[Ix],
    config: Option<v1::TransactionConfig>,
) -> Result<Vec<u8>> {
    let limit = if config.is_some() {
        v1::MAX_TRANSACTION_SIZE
    } else {
        LEGACY_LIMIT
    };
    ensure!(ixs.len() + prefix.len() <= 64, "Too many instructions.");
    let all = prefix.iter().chain(ixs);
    // Merge permissions per key, but keep every instruction's original sequence of account indices.
    let mut roles = BTreeMap::from([(payer, (true, true))]);
    for ix in all.clone() {
        ensure!(
            ix.data.len() <= limit && ix.accounts.len() <= limit,
            "Oversized instruction."
        );
        roles.entry(&ix.program).or_default();
        for meta in &ix.accounts {
            let entry = roles.entry(&meta.address).or_default();
            entry.0 |= meta.signer;
            entry.1 |= meta.writable;
        }
    }
    ensure!(roles.len() <= 64, "Too many accounts.");
    for ix in all.clone() {
        ensure!(
            !roles[ix.program.as_str()].1,
            "Invoked program cannot be writable."
        );
    }
    let mut ordered: Vec<_> = roles.into_iter().collect();
    ordered.sort_by(|(a, role_a), (b, role_b)| {
        (*b == payer)
            .cmp(&(*a == payer))
            .then_with(|| role_b.cmp(role_a))
            .then_with(|| compare_address(a, b))
    });
    let mut header = MessageHeader::default();
    let mut keys = Vec::with_capacity(ordered.len());
    let mut positions = BTreeMap::new();
    for (key, (signer, writable)) in ordered {
        positions.insert(key, keys.len() as u8);
        keys.push(
            key.parse::<Address>()
                .map_err(|_| anyhow!("Invalid Solana address."))?,
        );
        header.num_required_signatures += u8::from(signer);
        header.num_readonly_signed_accounts += u8::from(signer && !writable);
        header.num_readonly_unsigned_accounts += u8::from(!signer && !writable);
    }
    let instructions = all
        .map(|ix| CompiledInstruction {
            program_id_index: positions[ix.program.as_str()],
            accounts: ix
                .accounts
                .iter()
                .map(|meta| positions[meta.address.as_str()])
                .collect(),
            data: ix.data.clone(),
        })
        .collect();
    let hash = blockhash
        .parse::<Hash>()
        .map_err(|_| anyhow!("Invalid blockhash."))?;
    let signatures = vec![Default::default(); header.num_required_signatures as usize];
    let message = match config {
        None => VersionedMessage::Legacy(Message {
            header,
            account_keys: keys,
            recent_blockhash: hash,
            instructions,
        }),
        Some(cfg) => VersionedMessage::V1(v1::Message::new(header, cfg, hash, keys, instructions)),
    };
    let tx = VersionedTransaction {
        signatures,
        message,
    };
    tx.sanitize()
        .map_err(|_| anyhow!("Invalid transaction layout."))?;
    let wire = wincode::serialize(&tx).map_err(|_| anyhow!("Cannot encode transaction."))?;
    ensure!(wire.len() <= limit, "Transaction exceeds packet size.");
    Ok(wire)
}

fn budget(tag: u8, value: u32) -> Ix {
    let mut data = vec![tag];
    data.extend_from_slice(&value.to_le_bytes());
    Ix::new(COMPUTE, vec![], data)
}

pub fn legacy(payer: &str, blockhash: &str, ixs: &[Ix]) -> Result<Vec<u8>> {
    let prefix = if ixs.len() == 1 && ixs[0].pool_op(&HEARTBEAT) {
        vec![budget(2, 30_000)]
    } else if !ixs.is_empty() && ixs.iter().all(|ix| ix.pool_op(&DEPOSIT)) {
        vec![budget(
            2,
            (ixs.len().min(4) as u32 * 400_000).min(1_400_000),
        )]
    } else {
        vec![budget(1, 256 * 1024), budget(2, 1_400_000)]
    };
    compile(payer, blockhash, &prefix, ixs, None)
}

pub fn v1(payer: &str, blockhash: &str, ixs: &[Ix]) -> Result<Vec<u8>> {
    let config = v1::TransactionConfig::empty()
        .with_compute_unit_limit(150_000)
        .with_loaded_accounts_data_size_limit(8 * 1024 * 1024);
    compile(payer, blockhash, &[], ixs, Some(config))
}
