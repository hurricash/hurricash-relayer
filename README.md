# Hurricash relayer

The Rust worker accepts a public withdrawal proof and payout terms. The user creates the proof locally and keeps the withdrawal note private. A Classic Mainnet worker signs an availability challenge on request. It includes the registry heartbeat and withdrawal in one Solana transaction.

## Set up with an agent

Copy the [operator prompt](https://hurri.cash/docs/relayers#set-up-with-an-agent) or share [AGENT.md](https://hurri.cash/downloads/hurricash-relayer-1.0.0-AGENT.md). The [skill](skills/hurricash-relayer/SKILL.md) checks the registry before touching a server. For eligible operators it stages a worker on a fresh Debian or Ubuntu host, prepares the wallet handoff and verifies a signed quote. The owner approves funding and registration in their wallet.

To check the installer without starting a worker, run `node --test tests/onboarding.test.mjs` and `shellcheck skills/hurricash-relayer/scripts/host.sh`. Build the public downloads with `python3 scripts/package-agent.py dist`. Use a new version and review the CLI digest, worker commit, release pin and script hashes whenever the programs or package change.

## Build and test

Use a Unix host with stable Rust, Cargo and a C compiler. The workspace builds SQLite from source. The service requires Solana Mainnet and checks its configuration against the bundled deployment pins. Older wire formats remain in offline regression tests.

```sh
git clone https://github.com/hurricash/hurricash-relayer.git
cd hurricash-relayer
cargo test --workspace --locked
cargo build --release --locked -p hurricash-server --bins
```

The tests exercise transaction encoding, RPC selection, worker accounting, challenge signatures and withdrawal recovery using fixtures. The binaries are `target/release/hc-relayer` and `target/release/hc-rpc`.

## Worker setup

Check the [Solana registry](https://hurri.cash/relayers) first. During bootstrap only the designated operator can register a worker. Public registration requires the registry and pool upgrade followed by mint activation. Each operator will need 0.5% of the total HURRI supply recorded at activation. The worker compares raw balances against that fixed minimum, rounded up to the nearest base unit. The operator sets the withdrawal fee between 25 and 35 basis points. The Mainnet pools accept 0.1, 1, 10, 25, 50 and 100 SOL.

Keep the operator key offline. Run the following commands under the service account to create a separate worker wallet outside the checkout. The command prints the worker's public address. If the file already exists it checks the file and reads the existing address.

```sh
umask 077
mkdir -p "$HOME/.config/hurricash" "$HOME/.local/state/hurricash/classic"
export HC_WORKER_KEYPAIR="$HOME/.config/hurricash/worker.json"
target/release/hc-relayer provision "$HC_WORKER_KEYPAIR"
```

Register the public worker address, an HTTPS endpoint and the fee with the operator wallet. Keep the 0.05 SOL registry reserve plus enough SOL for the next network fees. The worker pays the network fee when it submits a transaction. Account rent for the spend record is funded at deposit. Copy the **Relayer record** address from the registry. It differs from the worker address.

### Classic Mainnet

Verify [the release pin](releases/mainnet.json) against the deployment you intend to support. Replace the example endpoint and registration address below. Set the web origin to the application that will call this worker.

```sh
export HC_GENESIS=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d
export HC_CLASSIC_MAINNET=1
export HC_CLASSIC_ON_DEMAND=1
export HC_CLASSIC_RELEASE="$(cat releases/mainnet.json)"
export HC_CLASSIC_STATE_DIR="$HOME/.local/state/hurricash/classic"
export HC_WITHDRAWAL_CAP_LAMPORTS=10000
export HC_RELAYER_RECORD='REPLACE_WITH_REGISTERED_RECORD'
export HC_PUBLIC_ENDPOINT=https://worker.example.org
export HC_WORKER_BIND=127.0.0.1
export HC_WORKER_PORT=8792
export HC_RPC_MODE=public
export HC_WEB_ORIGIN=https://hurri.cash
target/release/hc-relayer check
```

`check` validates the release, registration and local state without broadcasting a transaction. After it succeeds, run `target/release/hc-relayer` as a supervised service with the same environment. Use a single signer process for each worker key. Keep the journal across restarts. Forward the registered HTTPS endpoint to the loopback listener and monitor `GET /health` through the public endpoint.

The on-demand worker pays no idle heartbeat fee. On submission it pays the network fee, including for failed transactions that reach execution. Check the configured allowance and reserve before changing the fee policy.

## Optional RPC proxy

The worker supports direct RPC selection. The separate `hc-rpc` binary serves `/rpc/mainnet` on loopback for a web deployment. Set `HC_HELIUS_KEY_FILE` to a private file containing only the provider key and `HC_RPC_PORT` to the desired port. The default port is 19462. Keep credentials outside the repository and the web bundle.

[Operator guide](https://github.com/hurricash/hurricash-docs/blob/main/docs/RELAYERS.md) · [Worker API](https://github.com/hurricash/hurricash-docs/blob/main/docs/API.md#classic-worker) · [SDK](https://github.com/hurricash/hurricash-sdk)
