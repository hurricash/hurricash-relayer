// Local, read-only companion to the Mainnet CLI. Never run this as the worker.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const genesis = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const registry = 'Gzfad6vmGBXbFAxE1fT94ouUYivzBY9ybwSWXAjVrTFg';
const digest = '5b11343be40dedc2a2fb2b9ac3bf79c53f519b75b094fdda13cb3dac352e7800';
const tokens = ['TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb'];

function requireTrue(ok, message) {
  if (!ok) throw Error(message);
}

function units(value) {
  requireTrue(typeof value === 'string' && /^(0|[1-9]\d{0,19})$/.test(value) &&
    BigInt(value) < 2n ** 64n, 'Invalid units.');
  return BigInt(value);
}

function wallet(value) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  requireTrue(typeof value === 'string' && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(value), 'Expected a public Solana address.');
  const number = [...value].reduce((n, c) => n * 58n + BigInt(alphabet.indexOf(c)), 0n);
  requireTrue(number > 0n && Math.ceil(number.toString(16).length / 2) + value.match(/^1*/)[0].length === 32,
    'Expected a 32-byte public address.');
  return value;
}

export function assess(d, args = {}) {
  const { operator, worker, host, bps, verify } = args;
  requireTrue(d.genesis === genesis && d.registry === registry && d.minFeeBps === 25 && d.maxFeeBps === 35 &&
    units(d.reserveLamports) === 50000000n && Array.isArray(d.operators), 'Unexpected Mainnet terms. Refresh the release.');
  const terms = { registry, reserveLamports: d.reserveLamports, registrationBalanceLamports: '50005000' };
  if (operator !== undefined) wallet(operator);
  if (d.stakingMode === 'bootstrap') {
    wallet(d.bootstrapOperator);
    requireTrue(d.mint === null && d.tokenProgram === null && d.activationSupplyBaseUnits === null &&
      units(d.requiredStakeBaseUnits) === 0n, 'Inconsistent launch policy.');
    if (operator !== d.bootstrapOperator) return { status: 'public_registration_closed', registry };
  } else {
    requireTrue(d.stakingMode === 'required' && !d.bootstrapOperator && tokens.includes(d.tokenProgram) &&
      Number.isInteger(d.decimals) && d.decimals >= 0 && d.decimals <= 15, 'Unrecognized stake policy.');
    const supply = units(d.activationSupplyBaseUnits);
    requireTrue(supply > 0n && (supply + 199n) / 200n === units(d.requiredStakeBaseUnits), 'Incorrect activation threshold.');
    Object.assign(terms, { mint: wallet(d.mint), decimals: d.decimals, activationSupplyBaseUnits: d.activationSupplyBaseUnits,
      requiredStakeBaseUnits: d.requiredStakeBaseUnits });
    if (!operator) return { status: 'need_public_operator', ...terms };
  }
  const rows = d.operators.filter(row => row.operator === operator);
  requireTrue(rows.length <= 1, 'Multiple operator records. Stop.');
  const own = rows[0];
  if (own) {
    const stake = units(own.stakedUnits);
    const missing = units(d.requiredStakeBaseUnits) - stake;
    const funding = BigInt(terms.registrationBalanceLamports) - units(own.operatingLamports);
    Object.assign(terms, { record: wallet(own.address), registeredWorker: wallet(own.worker),
      registeredEndpoint: own.endpoint, registeredFeeBps: own.feeBps,
      operatingLamports: own.operatingLamports, remainingLamports: String(funding > 0n ? funding : 0n),
      stakedUnits: own.stakedUnits, remainingStakeBaseUnits: String(missing > 0n ? missing : 0n) });
    if (worker === undefined && !verify) return { status: 'existing_record', ...terms };
  }
  if (host === undefined && bps === undefined && worker === undefined && !verify)
    return { status: 'need_host_and_fee', ...terms };
  requireTrue(typeof host === 'string' && host.length <= 152 && /^[a-z0-9.-]+\.[a-z]{2,63}$/.test(host) &&
    host.split('.').every(part => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(part)) &&
    !/\.(localhost|internal|local|invalid|test|example|onion)$/.test(host), 'Expected a dedicated public DNS name.');
  requireTrue(typeof bps === 'string' && /^(2[5-9]|3[0-5])$/.test(bps), 'Choose 25 through 35 basis points.');
  const registration = { ...terms, operator, endpoint: 'https://' + host, feeBps: Number(bps) };
  requireTrue(!d.operators.some(r => r.operator !== operator && r.endpoint === registration.endpoint),
    'Endpoint already registered.');
  if (worker === undefined && !verify) return { status: 'ready_for_host', ...registration };
  requireTrue(wallet(worker) !== operator && !d.operators.some(r => r.operator !== operator &&
    r.worker === worker), 'Worker conflict.');
  Object.assign(registration, { worker });
  if (!own) {
    requireTrue(!verify, 'Registration is not finalized.');
    return { status: 'awaiting_wallet', action: d.mint ? 'Stake HURRI and register' : 'Register relayer', ...registration };
  }
  requireTrue(worker === own.worker && registration.endpoint === own.endpoint &&
    registration.feeBps === own.feeBps, 'Registration differs. Do not replace the worker or edit the record.');
  if (terms.remainingStakeBaseUnits !== '0') return { status: 'below_stake', ...registration };
  if (terms.remainingLamports !== '0') return { status: 'below_reserve_and_fee', ...registration };
  return { status: 'registered', ...registration };
}

export function confirmQuote(plan, quote) {
  requireTrue(plan.status === 'registered' && quote.genesis === genesis && quote.registry === registry &&
    quote.relayer === plan.record && quote.worker === plan.worker && quote.endpoint === plan.endpoint &&
    quote.feeBps === plan.feeBps && units(quote.denominationLamports) === 1000000000n &&
    units(quote.feeLamports) === BigInt(plan.feeBps) * 100000n &&
    units(quote.recipientLamports) + units(quote.feeLamports) === 1000000000n, 'Signed quote mismatch.');
  return { ...plan, status: 'online' };
}

async function run() {
  const { values } = parseArgs({ options: {
    operator: { type: 'string' }, host: { type: 'string' }, bps: { type: 'string' },
    worker: { type: 'string' }, verify: { type: 'boolean' },
  } });
  requireTrue(Number(process.versions.node.split('.')[0]) >= 24 && process.getuid?.() !== 0,
    'Run under the local agent account with Node.js 24 or later.');
  const cwd = await mkdtemp(join(tmpdir(), 'hc-inspect-'));
  try {
    const res = await fetch('https://hurri.cash/downloads/hurricash-cli-0.11.0.tgz',
      { redirect: 'error', signal: AbortSignal.timeout(60000) });
    requireTrue(res.ok, 'CLI download failed.');
    const data = Buffer.from(await res.arrayBuffer());
    requireTrue(createHash('sha256').update(data).digest('hex') === digest, 'CLI checksum mismatch.');
    await writeFile(join(cwd, 'cli.tgz'), data, { mode: 0o600 });
    const opts = { cwd, timeout: 180000, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] };
    execFileSync('npm', ['install', '--prefix', cwd, '--ignore-scripts', '--no-audit', '--no-fund',
      '--registry=https://registry.npmjs.org', './cli.tgz'], opts);
    const read = (...args) => JSON.parse(execFileSync(process.execPath,
      ['node_modules/hurricash-cli/dist/cli.js', 'classic', ...args, '--json'], opts));
    const plan = assess(read('relayers'), values);
    if (values.verify) {
      requireTrue(plan.status === 'registered', 'Worker is not ready for a signed check.');
      return confirmQuote(plan, read('quote', '1', '--relayer', plan.record));
    }
    return plan;
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}

if (fileURLToPath(import.meta.url) === process.argv[1]) {
  run().then(plan => console.log(JSON.stringify(plan, null, 2))).catch(error => {
    // No raw subprocess output. Provider errors can include private RPC URLs.
    console.error(error.cmd ? 'CLI install or Mainnet check failed. Verify connectivity and release pins.' : error.message);
    process.exitCode = 1;
  });
}
