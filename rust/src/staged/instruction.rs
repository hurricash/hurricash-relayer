use super::{
    BATCH, CHUNK, MAX_PACKET, VERIFIER,
    accounts::{
        Account, Addresses, SessionView,
        Stage::{self, *},
        at_u32, sequence, upload_address,
    },
};
use crate::{
    POOL, SYSTEM, disc, key,
    wire::{self, Ix, Meta},
};
use anyhow::{Result, ensure};

pub(super) struct Step {
    pub name: &'static str,
    pub instructions: Vec<Ix>,
}

impl Step {
    fn single(program: &str, name: &'static str, accounts: Vec<Meta>, args: &[u8]) -> Self {
        Self {
            name,
            instructions: vec![instruction(program, name, accounts, args)],
        }
    }

    fn stage(name: &'static str, accounts: Vec<Meta>, args: &[u8]) -> Self {
        Self::single(VERIFIER, name, accounts, args)
    }

    pub fn version_one(&self) -> bool {
        self.name == "write_chunk_v1"
    }

    pub fn wire(&self, payer: &str, hash: &str) -> Result<Vec<u8>> {
        if self.version_one() {
            wire::v1(payer, hash, &self.instructions)
        } else {
            wire::legacy(payer, hash, &self.instructions)
        }
    }

    pub fn allocation(&self) -> Option<Stage> {
        match self.name {
            "begin_verification" => Some(Session),
            "begin_bound_ood" => Some(Ood),
            "begin_bound_pcs" => Some(Pcs),
            "begin_mmcs" => Some(Mmcs),
            "begin_air" => Some(Air),
            "begin_reduction" => Some(Reduction),
            "begin_fri" => Some(Fri),
            _ => None,
        }
    }
}

fn instruction(program: &str, name: &str, accounts: Vec<Meta>, args: &[u8]) -> Ix {
    let mut bytes = disc("global", name).to_vec();
    bytes.extend_from_slice(args);
    Ix::new(program, accounts, bytes)
}

fn create_account(
    payer: &str,
    account: &str,
    lamports: u64,
    space: usize,
    program: &str,
) -> Result<Ix> {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&(space as u64).to_le_bytes());
    data.extend_from_slice(&key(program)?);
    Ok(Ix::new(
        SYSTEM,
        vec![Meta::s(payer), Meta::s(account)],
        data,
    ))
}

pub(super) fn begin_upload(
    authority: &str,
    buffer: &str,
    length: usize,
    rent: u64,
) -> Result<Step> {
    ensure!(
        (1..=MAX_PACKET).contains(&length) && rent > 0,
        "Invalid proof buffer size or rent."
    );
    let accounts = vec![
        Meta::s(authority),
        Meta::s(buffer),
        Meta::w(&upload_address(buffer)?),
        Meta::r(SYSTEM),
    ];
    Ok(Step {
        name: "begin_upload",
        instructions: vec![
            create_account(authority, buffer, rent, length + 8, POOL)?,
            instruction(
                POOL,
                "begin_upload",
                accounts,
                &(length as u32).to_le_bytes(),
            ),
        ],
    })
}

fn edit(authority: &str, buffer: &str) -> Result<Vec<Meta>> {
    Ok(vec![
        Meta::rs(authority),
        Meta::w(buffer),
        Meta::w(&upload_address(buffer)?),
    ])
}

pub(super) fn write(
    authority: &str,
    buffer: &str,
    packet: &[u8],
    offset: usize,
    batch: bool,
) -> Result<Step> {
    ensure!(
        offset < packet.len() && packet.len() <= MAX_PACKET,
        "Invalid proof batch or deployment."
    );
    let length = if batch { BATCH } else { CHUNK };
    let accounts = edit(authority, buffer)?;
    let mut instructions = Vec::new();
    for (i, chunk) in packet[offset..packet.len().min(offset + length)]
        .chunks(CHUNK)
        .enumerate()
    {
        let mut bytes = ((offset + i * CHUNK) as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        bytes.extend_from_slice(chunk);
        instructions.push(instruction(POOL, "write_chunk", accounts.clone(), &bytes));
    }
    Ok(Step {
        name: if batch {
            "write_chunk_v1"
        } else {
            "write_chunk"
        },
        instructions,
    })
}

pub(super) fn seal(authority: &str, buffer: &str) -> Result<Step> {
    Ok(Step::single(
        POOL,
        "seal_upload",
        edit(authority, buffer)?,
        &[],
    ))
}

pub(super) fn close(authority: &str, buffer: &str) -> Result<Step> {
    let accounts = vec![
        Meta::s(authority),
        Meta::w(buffer),
        Meta::w(&upload_address(buffer)?),
    ];
    Ok(Step::single(POOL, "close_upload", accounts, &[]))
}

fn cursor(position: u32, count: u16) -> [u8; 6] {
    let mut bytes = [0; 6];
    bytes[..4].copy_from_slice(&position.to_le_bytes());
    bytes[4..].copy_from_slice(&count.to_le_bytes());
    bytes
}

pub(super) type Snapshot = [Option<Account>; 8];

pub(super) fn next(a: &Addresses<'_>, snapshot: &Snapshot, fri_rent: u64) -> Result<Option<Step>> {
    let signer = || Meta::s(a.authority);
    let ro = |stage| Meta::r(a.at(stage));
    let rw = |stage| Meta::w(a.at(stage));
    let buffer = || Meta::r(a.buffer);
    let system = || Meta::r(SYSTEM);
    let valid = |stage: Stage| {
        snapshot[stage as usize]
            .as_ref()
            .map(|row| row.checked(stage))
            .transpose()
    };
    let step = |name, keys, args: &[u8]| Ok(Some(Step::stage(name, keys, args)));

    let Some(session) = &snapshot[Session as usize] else {
        ensure!(
            sequence(snapshot[Sequence as usize].as_ref())? == a.serial,
            "Verification serial has already been used."
        );
        return step(
            "begin_verification",
            vec![
                signer(),
                rw(Sequence),
                rw(Session),
                Meta::w(&a.upload),
                buffer(),
                Meta::r(POOL),
                system(),
            ],
            &a.serial.to_le_bytes(),
        );
    };
    let binding = SessionView::decode(session)?;
    ensure!(
        binding.belongs_to(a),
        "Verification session does not match this upload."
    );
    if binding.accepted {
        return Ok(None);
    }

    let Some(ood) = valid(Ood)? else {
        return step(
            "begin_bound_ood",
            vec![signer(), rw(Session), rw(Ood), buffer(), system()],
            &[],
        );
    };
    if ood[Ood.bytes() - 1] < 8 {
        return step("advance_quotient", vec![rw(Ood)], &[]);
    }
    let Some(pcs) = valid(Pcs)? else {
        return step(
            "begin_bound_pcs",
            vec![signer(), rw(Session), ro(Ood), rw(Pcs), buffer(), system()],
            &[],
        );
    };
    let pos = at_u32(pcs, 108)?;
    if pos < at_u32(pcs, 104)? {
        return step(
            "absorb_bound_claims",
            vec![ro(Session), rw(Pcs), buffer()],
            &pos.to_le_bytes(),
        );
    }
    if pcs[1201] == 0 {
        return step("sample_queries", vec![rw(Pcs)], &[]);
    }
    let Some(mmcs) = valid(Mmcs)? else {
        return step(
            "begin_mmcs",
            vec![
                signer(),
                rw(Mmcs),
                ro(Session),
                ro(Pcs),
                ro(Ood),
                buffer(),
                system(),
            ],
            &[],
        );
    };
    if mmcs[164] == 0 || mmcs[165] < 3 {
        let name = if mmcs[164] == 0 {
            "scan_mmcs"
        } else {
            "advance_input_mmcs"
        };
        return step(name, vec![rw(Mmcs), ro(Session), ro(Pcs), buffer()], &[]);
    }
    let Some(air) = valid(Air)? else {
        return step(
            "begin_air",
            vec![signer(), Meta::s(a.at(Air)), ro(Session), ro(Ood), system()],
            &[],
        );
    };
    if air[Air.bytes() - 1] == 0 {
        return step(
            "advance_air",
            vec![rw(Air), ro(Session), ro(Ood), buffer()],
            &cursor(at_u32(air, 72)?, 1024),
        );
    }
    let Some(reduction) = valid(Reduction)? else {
        return step(
            "begin_reduction",
            vec![
                signer(),
                rw(Reduction),
                ro(Session),
                ro(Pcs),
                ro(Mmcs),
                system(),
            ],
            &[],
        );
    };
    if reduction[104] == 0 {
        let n = at_u32(reduction, 105)?;
        ensure!(n <= 87, "Invalid reduction cursor.");
        let tail = 109 + n as usize * 40 + 1320;
        let phase = if reduction[tail] == 0 { 0 } else { 1 + n };
        let row = u16::from_le_bytes([reduction[tail + 2], reduction[tail + 3]]);
        let pos = (phase << 24) | (u32::from(reduction[tail + 1]) << 16) | u32::from(row);
        return step(
            "advance_reduction",
            vec![
                rw(Reduction),
                ro(Session),
                ro(Ood),
                ro(Pcs),
                ro(Mmcs),
                buffer(),
            ],
            &cursor(pos, if phase == 0 { 256 } else { 512 }),
        );
    }
    let Some(fri) = valid(Fri)? else {
        return Ok(Some(Step {
            name: "begin_fri",
            instructions: vec![
                create_account(a.authority, a.at(Fri), fri_rent, Fri.bytes(), VERIFIER)?,
                instruction(
                    VERIFIER,
                    "begin_fri",
                    vec![
                        signer(),
                        Meta::s(a.at(Fri)),
                        ro(Session),
                        ro(Reduction),
                        ro(Mmcs),
                    ],
                    &[],
                ),
            ],
        }));
    };
    let query = fri[136];
    if query < 88 {
        let accounts = vec![
            rw(Fri),
            ro(Session),
            ro(Pcs),
            ro(Reduction),
            ro(Mmcs),
            buffer(),
        ];
        let instructions = (query..(query + 2).min(88))
            .map(|q| instruction(VERIFIER, "advance_fri", accounts.clone(), &[q]))
            .collect();
        return Ok(Some(Step {
            name: "advance_fri",
            instructions,
        }));
    }
    if mmcs[165] < 7 {
        return step(
            "advance_fri_mmcs",
            vec![rw(Mmcs), ro(Session), ro(Pcs), ro(Fri), buffer()],
            &[],
        );
    }
    step(
        "accept_verification",
        vec![
            rw(Session),
            ro(Ood),
            ro(Pcs),
            ro(Air),
            ro(Mmcs),
            ro(Reduction),
            ro(Fri),
        ],
        &[],
    )
}

pub(super) fn release(
    a: &Addresses<'_>,
    snapshot: &Snapshot,
    upload_exists: bool,
) -> Result<Option<Step>> {
    let row = |stage: Stage| snapshot[stage as usize].as_ref();
    if let Some(session) = row(Session) {
        ensure!(
            SessionView::decode(session)?.belongs_to(a),
            "Verification session does not match this cleanup."
        );
    }
    // A session can close before all of its checkpoints. Recheck every link before reclaiming any rent.
    let expected = key(a.at(Session))?;
    for (stage, offset) in [
        (Air, 40),
        (Fri, 40),
        (Mmcs, 8),
        (Reduction, 8),
        (Ood, 8),
        (Pcs, 8),
    ] {
        if let Some(account) = row(stage) {
            ensure!(
                account.checked(stage)?[offset..offset + 32] == expected,
                "Refusing to close an unrelated verification checkpoint."
            );
        }
    }
    let signer = || Meta::s(a.authority);
    for (stage, name) in [
        (Air, "close_air"),
        (Fri, "close_fri"),
        (Reduction, "close_reduction"),
        (Mmcs, "close_mmcs"),
    ] {
        if row(stage).is_some() {
            return Ok(Some(Step::stage(
                name,
                vec![signer(), Meta::w(a.at(stage))],
                &[],
            )));
        }
    }
    if row(Ood).is_some() || row(Pcs).is_some() {
        let optional = |stage| {
            if row(stage).is_some() {
                Meta::w(a.at(stage))
            } else {
                Meta::r(VERIFIER)
            }
        };
        return Ok(Some(Step::stage(
            "close_bound_claims",
            vec![
                signer(),
                Meta::r(a.at(Session)),
                optional(Ood),
                optional(Pcs),
            ],
            &a.serial.to_le_bytes(),
        )));
    }
    if row(Session).is_some() {
        return Ok(Some(Step::stage(
            "close_verification",
            vec![
                signer(),
                Meta::w(a.at(Session)),
                Meta::w(&a.upload),
                Meta::r(a.buffer),
                Meta::r(POOL),
            ],
            &[],
        )));
    }
    if upload_exists {
        Ok(Some(close(a.authority, a.buffer)?))
    } else {
        Ok(None)
    }
}
