//! Canonical, fixed-width v1 wire format. All domain tags and integers are little endian.
use sha3::{Digest, Sha3_384};

pub const PRIVATE_SETTLEMENT_ENABLED: bool = false;
pub const UPLOAD_PREFIX: &[u8; 8] = b"HCPROOF1";
pub const MAX_PROOF: usize = 4 * 1024 * 1024;
pub const STATEMENT_BYTES: usize = 240;
/// A combined upload contains the same statement and proof returned by the browser.
pub fn uploaded_packet(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (statement, proof) = data
        .strip_prefix(UPLOAD_PREFIX)?
        .split_at_checked(STATEMENT_BYTES)?;
    if proof.is_empty() {
        return None;
    }
    Some((statement, proof))
}
pub const DEPTH: usize = 20;
pub const DENOMINATIONS: [u64; 7] = [
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    25_000_000_000,
    50_000_000_000,
    100_000_000_000,
];
pub type Hash = [u8; 48];
pub type Address = [u8; 32];
pub const KEY: u16 = 1;
pub const NULLIFIER: u16 = 2;
pub const AUTH: u16 = 3;
pub const LEAF: u16 = 4;
pub const NODE: u16 = 5;
pub const EMPTY: u16 = 6;

pub fn hash(tag: u16, parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_384::new();
    for &part in parts {
        h.update(part);
    }
    h.update(tag.to_le_bytes());
    h.finalize().into()
}
pub fn context(genesis: &Address, program: &Address, pool: &Address, denomination: u64) -> Hash {
    hash(
        7,
        &[
            &1u16.to_le_bytes(),
            genesis,
            program,
            pool,
            &denomination.to_le_bytes(),
        ],
    )
}
#[derive(Clone, Copy)]
pub struct Payout {
    pub recipient: Address,
    pub fee_recipient: Address,
    pub fee: u64,
    pub expiry: u64,
}
impl Payout {
    pub fn intent(&self, context: &Hash, root: &Hash, nullifier: &Hash) -> Hash {
        hash(
            8,
            &[
                context,
                root,
                nullifier,
                &self.recipient,
                &self.fee_recipient,
                &self.fee.to_le_bytes(),
                &self.expiry.to_le_bytes(),
            ],
        )
    }
}
#[derive(Clone)]
pub struct Note {
    pub secret: Address,
    pub blind: Address,
}
impl Note {
    pub fn key(&self) -> Hash {
        hash(KEY, &[&self.secret, &self.blind])
    }
    pub fn commitment(&self, ctx: &Hash) -> Hash {
        hash(LEAF, &[&self.key(), ctx])
    }
    pub fn nullifier(&self, ctx: &Hash) -> Hash {
        hash(NULLIFIER, &[&self.key(), ctx])
    }
}
pub fn node(left: &Hash, right: &Hash) -> Hash {
    hash(NODE, &[left, right])
}
pub fn zeroes() -> [Hash; DEPTH + 1] {
    let mut z = [[0; 48]; DEPTH + 1];
    z[0] = hash(EMPTY, &[]);
    for i in 0..DEPTH {
        z[i + 1] = node(&z[i], &z[i]);
    }
    z
}
pub fn root(mut leaf: Hash, index: u32, siblings: &[Hash; DEPTH]) -> Option<Hash> {
    if index >= 1 << DEPTH {
        return None;
    }
    for (i, sibling) in siblings.iter().enumerate() {
        leaf = if index >> i & 1 == 0 {
            node(&leaf, sibling)
        } else {
            node(sibling, &leaf)
        };
    }
    Some(leaf)
}
#[derive(Clone, Copy)]
pub struct Statement {
    pub context: Hash,
    pub intent: Hash,
    pub nullifier: Hash,
    pub auth: Hash,
    pub root: Hash,
}
impl Statement {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (words, tail) = bytes.as_chunks::<48>();
        if !tail.is_empty() {
            return None;
        }
        let &[context, intent, nullifier, auth, root] = words else {
            return None;
        };
        Some(Self {
            context,
            intent,
            nullifier,
            auth,
            root,
        })
    }

    pub fn digests(&self) -> [Hash; 5] {
        [
            self.context,
            self.intent,
            self.nullifier,
            self.auth,
            self.root,
        ]
    }
}
