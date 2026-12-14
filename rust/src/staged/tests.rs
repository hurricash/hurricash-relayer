use super::{
    accounts::{
        Account, Addresses,
        Stage::{self, *},
    },
    instruction::{self, Snapshot},
    *,
};
use crate::{POOL, disc, key};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

fn fixture() -> Result<Value> {
    Ok(serde_json::from_str(include_str!(
        "../../compat/staged.json"
    ))?)
}

fn stage(snapshot: &mut Snapshot, which: Stage) -> &mut [u8] {
    let row = snapshot[which as usize].get_or_insert_with(|| {
        let mut data = vec![0; which.bytes()];
        data[..8].copy_from_slice(&disc("account", which.name()));
        Account {
            owner: VERIFIER.into(),
            data,
        }
    });
    &mut row.data
}

#[test]
fn signed_stage_bytes_match_the_sdk() -> Result<()> {
    let data = fixture()?;
    let job = data["job"].as_str().context("job")?;
    let blockhash = data["cfg"]["blockhash"].as_str().context("hash")?;
    let worker = Signer::from_seed(&Sha256::digest(b"Hurricash staging fixture").into())?;
    let buffer = child(&worker, job, "buffer")?;
    let air = child(&worker, job, "air")?;
    let fri = child(&worker, job, "fri")?;
    let payer = worker.address();
    let payload: Vec<u8> = (0..4000).map(|i| (i * 33 + 15) as u8).collect();
    let a = Addresses::new(payer, buffer.address(), air.address(), fri.address(), 73)?;
    let names = [
        "sequence",
        "session",
        "ood",
        "pcs",
        "air",
        "mmcs",
        "reduction",
        "fri",
    ];
    for (i, name) in names.into_iter().enumerate() {
        assert_eq!(data["addresses"][name], a.keys[i], "{name}");
    }
    assert_eq!(data["addresses"]["upload"], a.upload);
    let mut steps = vec![
        instruction::begin_upload(payer, a.buffer, payload.len(), 20000)?,
        instruction::write(payer, a.buffer, &payload, 900, false)?,
        instruction::write(payer, a.buffer, &payload, 0, true)?,
        instruction::write(payer, a.buffer, &payload, BATCH, true)?,
        instruction::seal(payer, a.buffer)?,
    ];
    let mut rows = Snapshot::default();
    let next = |s: &Snapshot| instruction::next(&a, s, 30000)?.context("Missing stage");
    stage(&mut rows, Sequence)[8..16].copy_from_slice(&a.serial.to_le_bytes());
    steps.push(next(&rows)?);
    let session = stage(&mut rows, Session);
    session[8..40].copy_from_slice(&key(payer)?);
    session[40..72].copy_from_slice(&key(a.buffer)?);
    session[72..104].copy_from_slice(&key(&a.upload)?);
    session[408..416].copy_from_slice(&a.serial.to_le_bytes());
    steps.push(next(&rows)?);
    let linked = |s: &mut Snapshot, which: Stage| -> Result<()> {
        let start = if matches!(which, Air | Fri) { 40 } else { 8 };
        stage(s, which)[start..start + 32].copy_from_slice(&key(a.at(Session))?);
        Ok(())
    };
    linked(&mut rows, Ood)?;
    steps.push(next(&rows)?);
    stage(&mut rows, Ood)[Ood.bytes() - 1] = 8;
    steps.push(next(&rows)?);
    linked(&mut rows, Pcs)?;
    let pcs = stage(&mut rows, Pcs);
    pcs[104] = 20;
    pcs[108] = 19;
    steps.push(next(&rows)?);
    stage(&mut rows, Pcs)[108] = 20;
    steps.push(next(&rows)?);
    stage(&mut rows, Pcs)[1201] = 1;
    steps.push(next(&rows)?);
    linked(&mut rows, Mmcs)?;
    steps.push(next(&rows)?);
    stage(&mut rows, Mmcs)[164] = 1;
    steps.push(next(&rows)?);
    stage(&mut rows, Mmcs)[165] = 3;
    steps.push(next(&rows)?);
    linked(&mut rows, Air)?;
    stage(&mut rows, Air)[72..76].copy_from_slice(&16384u32.to_le_bytes());
    steps.push(next(&rows)?);
    stage(&mut rows, Air)[Air.bytes() - 1] = 1;
    steps.push(next(&rows)?);
    linked(&mut rows, Reduction)?;
    let r = stage(&mut rows, Reduction);
    r[105] = 5;
    let tail = 109 + 5 * 40 + 1320;
    r[tail + 1] = 3;
    r[tail + 2..tail + 4].copy_from_slice(&1234u16.to_le_bytes());
    steps.push(next(&rows)?);
    stage(&mut rows, Reduction)[tail] = 1;
    steps.push(next(&rows)?);
    stage(&mut rows, Reduction)[105] = 88;
    assert!(next(&rows).is_err());
    stage(&mut rows, Reduction)[104] = 1;
    steps.push(next(&rows)?);
    linked(&mut rows, Fri)?;
    for q in [86, 87, 88] {
        stage(&mut rows, Fri)[136] = q;
        steps.push(next(&rows)?);
    }
    stage(&mut rows, Mmcs)[165] = 7;
    steps.push(next(&rows)?);
    stage(&mut rows, Session)[421] = 1;
    assert!(instruction::next(&a, &rows, 30000)?.is_none());
    stage(&mut rows, Air)[40] ^= 1;
    assert!(instruction::release(&a, &rows, true).is_err());
    stage(&mut rows, Air)[40] ^= 1;
    for group in [
        &[Air][..],
        &[Fri],
        &[Reduction],
        &[Mmcs],
        &[Ood, Pcs],
        &[Session],
        &[],
    ] {
        steps.push(instruction::release(&a, &rows, true)?.context("Missing cleanup step")?);
        for &which in group {
            rows[which as usize] = None;
        }
    }
    assert!(instruction::release(&a, &rows, false)?.is_none());
    let expected = data["steps"].as_array().context("steps")?;
    assert_eq!(steps.len(), expected.len());
    for (step, target) in steps.into_iter().zip(expected) {
        let mut wire = step.wire(payer, blockhash)?;
        worker.sign_wire(&mut wire)?;
        match step.name {
            "begin_upload" => buffer.sign_wire(&mut wire)?,
            "begin_air" => air.sign_wire(&mut wire)?,
            "begin_fri" => fri.sign_wire(&mut wire)?,
            _ => (),
        }
        assert_eq!(step.name, target["name"]);
        assert_eq!(target["size"], wire.len(), "{}", step.name);
        assert_eq!(
            target["sha256"],
            hex::encode(Sha256::digest(wire)),
            "{}",
            step.name
        );
    }
    Ok(())
}

#[test]
fn workloads_and_journals_are_compatible() -> Result<()> {
    let reference = fixture()?;
    for row in reference["workloads"].as_array().context("workloads")? {
        let transport = row["transport"].as_str().context("transport")?;
        let length = row["length"].as_u64().context("length")? as usize;
        assert_eq!(
            Workload::new(length, transport)?,
            serde_json::from_value(row.clone())?
        );
    }
    assert!(Workload::new(240, "legacy").is_err());
    assert!(Workload::new(MAX_PACKET + 1, "v1").is_err());
    assert!(Workload::new(241, "unknown").is_err());
    for row in reference["quotes"].as_array().context("quotes")? {
        let restored: Quote = serde_json::from_value(row.clone())?;
        assert_eq!(serde_json::to_value(restored)?, *row);
    }
    assert_eq!(
        serde_json::to_value(Journal::default())?,
        json!({"expense":{"spent":"0"}})
    );
    let active = json!({
        "expense":{"spent":"15000","pending":{"signature":"sig","lastValidBlockHeight":10,"wire":"tx","fee":"5000","step":"write_chunk_v1","version":1}},
        "serial":"0","cleanup":true,"legacy":true,"v1Confirmed":true,"slot":123
    });
    let recovered: Journal = serde_json::from_value(active.clone())?;
    assert_eq!(recovered.serial, Some(0));
    assert_eq!(serde_json::to_value(recovered)?, active);
    for bad in ["-1", "1.0", "001", "18446744073709551616"] {
        assert!(serde_json::from_value::<Journal>(json!({"expense":{"spent":bad}})).is_err());
    }
    Ok(())
}

#[test]
fn prepared_snapshot_requires_every_link() -> Result<()> {
    let data = fixture()?;
    let address = |name: &str| data["addresses"][name].as_str().context("address");
    let (buffer, session) = (address("buffer")?, address("session")?);
    let packet = vec![71; 1000];
    let mut prefix = b"HCPROOF1".to_vec();
    prefix.extend_from_slice(&packet);
    let mut upload = disc("account", "Upload").to_vec();
    upload.extend_from_slice(&key(session)?);
    upload.extend_from_slice(&key(buffer)?);
    for _ in 0..2 {
        upload.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    }
    upload.push(1);
    let mut accepted = vec![0; 422];
    accepted[..8].copy_from_slice(&disc("account", "VerificationSession"));
    accepted[40..72].copy_from_slice(&key(buffer)?);
    accepted[72..104].copy_from_slice(&key(address("upload")?)?);
    accepted[168..408].copy_from_slice(&packet[..240]);
    accepted[421] = 1;
    let row = |owner: &str, bytes: &[u8], space: usize| {
        json!({
            "owner":owner,"data":[STANDARD.encode(bytes),"base64"],"space":space,"executable":false
        })
    };
    let mut rows = vec![
        row(POOL, &upload, 81),
        row(POOL, &prefix[..422], prefix.len()),
        row(VERIFIER, &accepted, 422),
    ];
    let check = |rows: &[Value]| inspect_prepared(buffer, Some(session), rows, &packet[..240]);
    check(&rows)?;
    assert!(inspect_prepared(buffer, None, &rows[..2], &packet[..240]).is_err());
    for (i, offsets) in [
        (0, vec![0, 8, 40, 72, 76, 80]),
        (1, vec![0, 8, 104, 201]),
        (2, vec![0, 40, 72, 168, 421]),
    ] {
        let mut altered = rows.clone();
        altered[i]["executable"] = json!(true);
        assert!(check(&altered).is_err());
        for pos in offsets {
            let mut altered = rows.clone();
            let mut body = STANDARD.decode(altered[i]["data"][0].as_str().context("body")?)?;
            body[pos] ^= 1;
            altered[i]["data"][0] = json!(STANDARD.encode(body));
            assert!(check(&altered).is_err(), "row {i} offset {pos}");
        }
    }
    rows[1] = row(POOL, &prefix, prefix.len());
    inspect_prepared(buffer, Some(session), &rows, &packet)?;
    inspect_prepared(buffer, None, &rows[..2], &packet)?;
    let mut changed = packet.clone();
    changed[900] ^= 1;
    assert!(inspect_prepared(buffer, Some(session), &rows, &changed).is_err());
    rows[1] = row(POOL, &prefix[..508], prefix.len());
    assert!(inspect_prepared(buffer, None, &rows[..2], &packet[..500]).is_err());
    Ok(())
}
