import test from 'node:test';
import assert from 'node:assert/strict';
import { assess, confirmQuote } from '../skills/hurricash-relayer/scripts/registry.mjs';

const operator = 'BGjy5Lk445GECyGm1G6i2LfUEfRHSx4ypZiPD4EDLYRk';
const worker = '4ohTJbHHnBSEYxCjEq87nV9tfhj87fyg5RReTpc68yZy';
const record = 'FHxuzaQLLNeCA2MEEWtKjMmqyXv9eK11hciekHkKjRcJ';
const owner = { operator, host: 'relay.example.org', bps: '30' };
const launch = {
  genesis: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
  registry: 'Gzfad6vmGBXbFAxE1fT94ouUYivzBY9ybwSWXAjVrTFg', mint: null,
  tokenProgram: null, decimals: null, stakingMode: 'bootstrap', bootstrapOperator: operator,
  activationSupplyBaseUnits: null, requiredStakeBaseUnits: '0', minFeeBps: 25,
  maxFeeBps: 35, reserveLamports: '50000000', operators: [],
};
const open = {
  ...launch, mint: 'So11111111111111111111111111111111111111112', decimals: 9,
  bootstrapOperator: null, stakingMode: 'required', activationSupplyBaseUnits: '1000000000000000001',
  tokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', requiredStakeBaseUnits: '5000000000000001',
};
const row = { operator, worker, address: record, stakedUnits: open.requiredStakeBaseUnits,
  endpoint: 'https://relay.example.org', feeBps: 30, operatingLamports: '50005000' };
const active = { ...open, operators: [row] };
const participant = { ...owner, worker };

test('launch gate never turns a zero public stake into an invitation', () => {
  assert.equal(assess(launch).status, 'public_registration_closed');
  assert.equal(assess(launch, { ...owner, operator: worker }).status, 'public_registration_closed');
  assert.equal(assess(launch, participant).action, 'Register relayer');
  assert.throws(() => assess({ ...launch, mint: open.mint }));
});

test('admission requires the expected network and an exact rounded activation snapshot', () => {
  assert.equal(assess(open).status, 'need_public_operator');
  assert.equal(assess(open, owner).status, 'ready_for_host');
  assert.equal(assess(open, participant).action, 'Stake HURRI and register');
  for (const change of [{ genesis: worker }, { registry: worker }, { stakingMode: 'unknown' },
    { tokenProgram: operator }, { reserveLamports: '0' }, { activationSupplyBaseUnits: null },
    { activationSupplyBaseUnits: '0' }, { requiredStakeBaseUnits: '5000000000000000' }])
    assert.throws(() => assess({ ...open, ...change }, owner));
});

test('only public addresses, dedicated hostnames and integer fee choices are accepted', () => {
  for (const bps of ['25', '35']) assert.equal(assess(open, { ...owner, bps }).feeBps, Number(bps));
  for (const bps of ['24', '36', '2.5', '035']) assert.throws(() => assess(open, { ...owner, bps }));
  for (const host of ['localhost', '127.0.0.1', 'example.org/a', 'private.local', 'example.org?x',
    'example.org@other.com', 'a..com', 'bad.name\nmore', 'name.com:80', '-x.example.org'])
    assert.throws(() => assess(open, { ...owner, host }));
  assert.throws(() => assess(open, { ...owner, worker: operator }));
  assert.throws(() => assess(open, { ...owner, worker: 'bad' }));
  assert.throws(() => assess(active, { ...owner, operator: worker }));
});

test('resuming does not replace an operator or silently change terms', () => {
  const prior = assess(active, owner);
  assert.equal(prior.status, 'existing_record');
  assert.equal(prior.registeredEndpoint, row.endpoint);
  assert.equal(prior.registeredFeeBps, 30);
  assert.equal(assess(active, participant).status, 'registered');
  for (const change of [{ worker: record }, { host: 'other.example.org' }, { bps: '31' }])
    assert.throws(() => assess(active, { ...participant, ...change }));
  assert.throws(() => assess({ ...active, operators: [row, row] }, participant));
  assert.throws(() => assess(open, { ...participant, verify: true }));
});

test('a shortage of one base unit or lamport blocks activation', () => {
  const check = patch => assess({ ...active, operators: [{ ...row, ...patch }] }, participant);
  const short = check({ stakedUnits: '5000000000000000' });
  assert.equal(short.status, 'below_stake');
  assert.equal(short.remainingStakeBaseUnits, '1');
  const low = check({ operatingLamports: '50004999' });
  assert.equal(low.status, 'below_reserve_and_fee');
  assert.equal(low.operatingLamports, '50004999');
  assert.equal(low.remainingLamports, '1');
});

test('the CLI quote must match the selected registration and payout', () => {
  const plan = assess(active, participant);
  const quote = { registry: launch.registry, genesis: launch.genesis, worker, relayer: record, endpoint: row.endpoint,
    feeBps: 30, denominationLamports: '1000000000', feeLamports: '3000000', recipientLamports: '997000000' };
  assert.equal(confirmQuote(plan, quote).status, 'online');
  for (const change of [{ worker: operator }, { relayer: worker }, { feeBps: 31 }, { endpoint: 'https://wrong.example.org' },
    { feeLamports: '2999999' }, { recipientLamports: '997000001' }])
    assert.throws(() => confirmQuote(plan, { ...quote, ...change }));
});
