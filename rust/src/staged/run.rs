use super::{
    CHUNK, Hooks, Journal, Pending, Quote, STAGES, Source, Target, Workload,
    accounts::{self, Account, Addresses, SessionView, Stage::*, Upload},
    child,
    instruction::{self, Snapshot, Step},
    number, quote,
};
use crate::{
    key, signature_bytes, transport,
    wire::{self, Signer},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tokio::time::{Duration, sleep};

async fn wait(ms: u64) {
    sleep(Duration::from_millis(ms)).await
}

struct Runner<'a, 'b, H> {
    source: &'a Source<'b>,
    quote: &'a Quote,
    record: &'a mut Journal,
    hooks: &'a mut H,
    buffer: Signer,
    upload: String,
    last_hash: String,
}

impl Source<'_> {
    pub async fn verify(
        &self,
        quote: &Quote,
        progress: &mut Journal,
        hooks: &mut impl Hooks,
    ) -> Result<Option<Target>> {
        ensure!(
            Workload::new(self.packet.len(), &quote.transport)? == quote.workload,
            "Withdrawal proof and stored workload differ."
        );
        let buffer = child(self.worker, self.job, "buffer")?;
        let upload = accounts::upload_address(buffer.address())?;
        let mut runner = Runner {
            source: self,
            quote,
            record: progress,
            hooks,
            buffer,
            upload,
            last_hash: String::new(),
        };
        runner.run().await
    }
}

impl<H: Hooks> Runner<'_, '_, H> {
    fn floor(&self) -> u64 {
        self.record.slot.unwrap_or(0)
    }

    async fn account(&self, key: &str, commitment: &str) -> Result<Option<Account>> {
        let rows = accounts::read(self.source.rpc, &[key], self.floor(), commitment).await?;
        Ok(rows.into_iter().next().flatten())
    }

    async fn upload(&self) -> Result<Option<Upload>> {
        let account = self.account(&self.upload, "confirmed").await?;
        let Some(row) = account else {
            return Ok(None);
        };
        let meta = Upload::decode(&row)?;
        ensure!(
            meta.buffer == self.buffer.address() && meta.length == self.source.packet.len(),
            "Sponsored upload mismatch."
        );
        Ok(Some(meta))
    }

    async fn pending_status(&self, sig: &str, history: bool) -> Result<Value> {
        let mut response = self
            .source
            .rpc
            .call(
                "getSignatureStatuses",
                json!([[sig],{"searchTransactionHistory":history}]),
            )
            .await?;
        let rows = response["value"]
            .as_array_mut()
            .context("RPC status unavailable.")?;
        ensure!(rows.len() == 1, "RPC status unavailable.");
        rows.pop().context("RPC status unavailable.")
    }

    async fn expired(&self, pending: &Pending) -> Result<bool> {
        let height = self
            .source
            .rpc
            .call("getBlockHeight", json!([{"commitment":"finalized"}]))
            .await?;
        Ok(number(&height, "RPC block height unavailable.")? > pending.last_valid_block_height)
    }

    // Advance the in-memory cursor only when its new state has been synced to disk.
    async fn commit(&mut self, next: Journal) -> Result<()> {
        self.hooks.save(&next).await?;
        *self.record = next;
        Ok(())
    }

    async fn charge(&mut self, pending: &Pending, slot: Option<u64>, failed: bool) -> Result<()> {
        let mut next = self.record.clone();
        next.expense.spent = next
            .expense
            .spent
            .checked_add(pending.fee)
            .context("Invalid worker expense.")?;
        next.expense.pending = None;
        if let Some(slot) = slot {
            next.slot = Some(slot.max(self.floor()));
            next.v1_confirmed |= pending.version == Some(1) && !failed;
        }
        self.commit(next).await?;
        ensure!(!failed, "On-chain step failed: {}", pending.step);
        Ok(())
    }

    async fn fallback(&mut self, pending: &Pending) -> Result<()> {
        let mut next = self.record.clone();
        next.expense.pending = None;
        next.legacy = true;
        self.commit(next).await?;
        let written = self.upload().await?.map_or(0, |meta| meta.written);
        let left = self.source.packet.len() - written;
        let future = left.div_ceil(CHUNK) as u64 + STAGES + 9;
        let allowance = self.quote.fees.saturating_sub(self.record.expense.spent);
        ensure!(
            u128::from(future) * u128::from(pending.fee) <= u128::from(allowance),
            "Legacy fallback exceeds the authorized fee allowance."
        );
        Ok(())
    }

    fn check_signed(&self, pending: &Pending) -> Result<()> {
        let wire = STANDARD.decode(&pending.wire)?;
        let payload = wire::message(&wire)?;
        let v1 = payload.first() == Some(&0x81);
        ensure!(
            wire::signature(&wire)? == pending.signature
                && pending.version == v1.then_some(1)
                && v1 == (pending.step == "write_chunk_v1")
                && pending.fee > 0
                && pending.fee <= self.quote.fees.saturating_sub(self.record.expense.spent),
            "Invalid signed verification attempt."
        );
        UnparsedPublicKey::new(&ED25519, key(self.source.worker.address())?)
            .verify(payload, &signature_bytes(&pending.signature)?)
            .map_err(|_| anyhow::anyhow!("Journal signature does not match this worker."))
    }

    async fn settle_pending(&mut self) -> Result<()> {
        let Some(p) = self.record.expense.pending.clone() else {
            return Ok(());
        };
        self.check_signed(&p)?;
        let rpc = self.source.rpc;
        let mut submitted = false;
        loop {
            let seen = self.pending_status(&p.signature, false).await?;
            if matches!(
                seen["confirmationStatus"].as_str(),
                Some("confirmed" | "finalized")
            ) {
                let failed = !seen
                    .get("err")
                    .context("Missing transaction status.")?
                    .is_null();
                if p.version == Some(1) && !self.record.v1_confirmed && !failed {
                    let receipt = rpc.call("getTransaction", json!([p.signature, {
                        "encoding":"json","commitment":"confirmed","maxSupportedTransactionVersion":1
                    }])).await?;
                    if receipt.is_null() {
                        wait(450).await;
                        continue;
                    }
                    ensure!(
                        receipt["version"] == 1
                            && receipt["transaction"]["signatures"][0] == p.signature,
                        "RPC did not confirm the signed v1 transaction."
                    );
                }
                let slot = number(&seen["slot"], "Missing transaction confirmation slot.")?;
                return self.charge(&p, Some(slot), failed).await;
            }
            if self.expired(&p).await? {
                let historical = self.pending_status(&p.signature, true).await?;
                let failed = !historical.is_null()
                    && !historical
                        .get("err")
                        .context("Missing historical status.")?
                        .is_null();
                if !historical.is_null()
                    && !failed
                    && historical["confirmationStatus"] != "finalized"
                {
                    wait(400).await;
                    continue;
                }
                // Missing archive history cannot be used to authorize an extra fee.
                return self.charge(&p, None, failed).await;
            }
            let sent = rpc
                .call(
                    "sendTransaction",
                    json!([p.wire,
                {"encoding":"base64","skipPreflight":true,"maxRetries":0}]),
                )
                .await;
            if let Err(error) = sent
                && p.version == Some(1)
                && transport::unsupported(&error)
            {
                while !self.expired(&p).await? {
                    wait(500).await;
                }
                if self.pending_status(&p.signature, true).await?.is_null() {
                    return self.fallback(&p).await;
                }
                continue;
            }
            // An ambiguous send keeps this wire pending. The next poll reconciles its signature.
            if submitted {
                wait(100).await;
            }
            submitted = true;
        }
    }

    async fn blockhash(&mut self) -> Result<(String, u64)> {
        loop {
            let head = self
                .source
                .rpc
                .call("getLatestBlockhash", json!([{"commitment":"confirmed"}]))
                .await?;
            let hash = head["value"]["blockhash"]
                .as_str()
                .context("Missing RPC blockhash.")?;
            let slot = number(&head["context"]["slot"], "Missing RPC slot.")?;
            ensure!(
                self.record.cleanup || slot <= self.source.limits.expiry,
                "Withdrawal expired."
            );
            if self.last_hash == hash {
                wait(200).await;
                continue;
            }
            self.last_hash = hash.into();
            return Ok((
                hash.to_owned(),
                number(
                    &head["value"]["lastValidBlockHeight"],
                    "Missing RPC expiry.",
                )?,
            ));
        }
    }

    async fn check_funding(&self, step: &Step, fee: u64) -> Result<()> {
        let rpc = self.source.rpc;
        let amount = if step.name == "begin_upload" {
            u128::from(self.quote.buffer_rent)
                + u128::from(quote::rent(rpc, accounts::UPLOAD_BYTES).await?)
        } else if let Some(stage) = step.allocation() {
            let mut funding = quote::rent(rpc, stage.bytes()).await?;
            if stage == Fri {
                funding = funding.max(self.quote.fri_rent);
            }
            let sequence = if stage == Session {
                quote::rent(rpc, Sequence.bytes()).await?
            } else {
                0
            };
            u128::from(funding) + u128::from(sequence)
        } else {
            return Ok(());
        };
        let balance = quote::balance(self.source).await?;
        ensure!(
            u128::from(balance) >= amount + u128::from(fee) + u128::from(self.quote.reserve),
            "Worker SOL reserve would be exhausted."
        );
        Ok(())
    }

    async fn send(&mut self, step: Step, extra: Option<&Signer>) -> Result<()> {
        ensure!(
            self.record.expense.pending.is_none(),
            "A signed verifier transaction is still pending."
        );
        let (hash, last_valid_block_height) = self.blockhash().await?;
        let mut tx = step.wire(self.source.worker.address(), &hash)?;
        let fee = quote::cost(self.source.rpc, &tx).await?;
        self.check_funding(&step, fee).await?;
        let left = self
            .quote
            .fees
            .checked_sub(self.record.expense.spent)
            .and_then(|remaining| remaining.checked_sub(fee))
            .context("Worker transaction allowance exhausted.")?;
        ensure!(
            self.record.cleanup || u128::from(left) >= 9 * u128::from(fee),
            "Worker transaction allowance exhausted."
        );
        let signers = if step.version_one() { tx[1] } else { tx[0] };
        ensure!(
            signers == 1 + u8::from(extra.is_some()),
            "Unexpected sponsored signer count."
        );
        self.source.worker.sign_wire(&mut tx)?;
        if let Some(signer) = extra {
            signer.sign_wire(&mut tx)?;
        }
        self.record.expense.pending = Some(Pending {
            signature: wire::signature(&tx)?,
            last_valid_block_height,
            wire: STANDARD.encode(&tx),
            fee,
            step: step.name.into(),
            version: step.version_one().then_some(1),
        });
        self.hooks.save(self.record).await?;
        self.hooks.notify(step.name);
        self.settle_pending().await
    }

    async fn upload_proof(&mut self, mut meta: Option<Upload>) -> Result<()> {
        let worker = self.source.worker.address();
        let buffer = self.buffer.clone();
        let packet = self.source.packet;
        if meta.is_none() {
            self.hooks.check().await?;
            self.send(
                instruction::begin_upload(
                    worker,
                    buffer.address(),
                    packet.len(),
                    self.quote.buffer_rent,
                )?,
                Some(&buffer),
            )
            .await?;
            meta = self.upload().await?;
        }
        let state = meta.context("Proof upload unavailable.")?;
        if state.sealed {
            return Ok(());
        }
        ensure!(state.authority == worker, "Unexpected upload authority.");
        let mut offset = state.written;
        let mut writes = 0usize;
        while offset < packet.len() {
            if writes.is_multiple_of(32) {
                self.hooks.check().await?;
            }
            writes += 1;
            let batch = self.quote.transport == "v1" && !self.record.legacy;
            self.send(
                instruction::write(worker, buffer.address(), packet, offset, batch)?,
                None,
            )
            .await?;
            let row = self.upload().await?.context("Proof upload unavailable.")?;
            ensure!(row.written >= offset, "Invalid upload cursor.");
            offset = row.written;
        }
        self.send(instruction::seal(worker, buffer.address())?, None)
            .await
    }

    async fn close_unbound(&mut self) -> Result<()> {
        loop {
            if let Some(meta) = self.upload().await? {
                ensure!(
                    meta.authority == self.source.worker.address(),
                    "The upload is already pinned to another session."
                );
                self.send(
                    instruction::close(self.source.worker.address(), self.buffer.address())?,
                    None,
                )
                .await?;
            }
            if accounts::closed_at_finality(
                self.source.rpc,
                &[&self.upload, self.buffer.address()],
                self.floor(),
            )
            .await?
            {
                return Ok(());
            }
            wait(500).await;
        }
    }

    async fn serial(&self) -> Result<u64> {
        let address = accounts::sequence_address(self.source.worker.address())?;
        accounts::sequence(self.account(&address, "confirmed").await?.as_ref())
    }

    async fn record_serial(&mut self, serial: u64) -> Result<()> {
        let mut next = self.record.clone();
        next.serial = Some(serial);
        self.commit(next).await
    }

    async fn run(&mut self) -> Result<Option<Target>> {
        let rpc = self.source.rpc;
        let worker = self.source.worker;
        let air = child(worker, self.source.job, "air")?;
        let fri = child(worker, self.source.job, "fri")?;
        let buffer = self.buffer.clone();
        let addresses = |serial| {
            Addresses::new(
                worker.address(),
                buffer.address(),
                air.address(),
                fri.address(),
                serial,
            )
        };
        if self.record.expense.pending.is_some() {
            // Also covers an interrupted journal write in an earlier invocation on this process.
            self.hooks.save(self.record).await?;
            self.settle_pending().await?;
        }
        let meta = self.upload().await?;
        if !self.record.cleanup {
            self.upload_proof(meta).await?;
        }
        let serial = if let Some(serial) = self.record.serial {
            serial
        } else if self.record.cleanup {
            self.close_unbound().await?;
            return Ok(None);
        } else {
            let serial = self.serial().await?;
            self.record_serial(serial).await?;
            serial
        };
        let mut a = addresses(serial)?;
        let mut steps = 0usize;
        loop {
            let rows = accounts::read(rpc, &a.borrowed(), self.floor(), "confirmed").await?;
            let snapshot: Snapshot = rows
                .try_into()
                .map_err(|_| anyhow::anyhow!("Incomplete account snapshot."))?;
            if let Some(row) = &snapshot[Session as usize]
                && SessionView::decode(row)?.buffer != a.buffer
            {
                // A concurrent upload may have consumed the observed serial. Its session owns no account here.
                if self.record.cleanup {
                    self.close_unbound().await?;
                    return Ok(None);
                }
                ensure!(
                    self.upload()
                        .await?
                        .is_some_and(|meta| meta.authority == worker.address()),
                    "The upload is already pinned to another session."
                );
                let serial = accounts::sequence(snapshot[Sequence as usize].as_ref())?;
                ensure!(serial > a.serial, "Invalid verification sequence.");
                self.record_serial(serial).await?;
                a = addresses(serial)?;
                continue;
            }
            let plan = if self.record.cleanup {
                instruction::release(&a, &snapshot, self.upload().await?.is_some())?
            } else {
                instruction::next(&a, &snapshot, self.quote.fri_rent)?
            };
            let Some(step) = plan else {
                if self.record.cleanup {
                    let mut keys = a.borrowed()[1..].to_vec();
                    keys.extend([a.upload.as_str(), a.buffer]);
                    if accounts::closed_at_finality(rpc, &keys, self.floor()).await? {
                        return Ok(None);
                    }
                } else if let Some(row) = self.account(a.at(Session), "finalized").await? {
                    let session = SessionView::decode(&row)?;
                    ensure!(
                        session.belongs_to(&a)
                            && session.statement == &self.source.packet[..super::STATEMENT_BYTES],
                        "Verification session does not match this upload."
                    );
                    if session.accepted {
                        return Ok(Some(Target {
                            session: a.at(Session).into(),
                            buffer: a.buffer.into(),
                        }));
                    }
                }
                wait(500).await;
                continue;
            };
            if steps.is_multiple_of(40) && !self.record.cleanup {
                self.hooks.check().await?;
            }
            steps += 1;
            let name = step.name;
            let extra = match name {
                "begin_air" => Some(&air),
                "begin_fri" => Some(&fri),
                _ => None,
            };
            if let Err(err) = self.send(step, extra).await {
                if name == "begin_verification"
                    && self.record.expense.pending.is_none()
                    && let Some(row) = self.account(a.at(Session), "confirmed").await?
                    && SessionView::decode(&row)?.buffer != a.buffer
                {
                    continue;
                }
                return Err(err);
            }
        }
    }
}
