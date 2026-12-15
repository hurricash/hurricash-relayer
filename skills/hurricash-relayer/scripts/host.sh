#!/usr/bin/env bash
# Dedicated Debian/Ubuntu host. Run prepare from a tested release checkout.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
account=hc-relayer
config=/etc/hurricash-relayer
home=/var/lib/hurricash-relayer
bin=/usr/local/lib/hurricash-relayer/hc-relayer
unit=/etc/systemd/system/hurricash-relayer.service
caddy=/etc/caddy/Caddyfile
release=8d6e7b979f944ed5130d6915f58d8b44235140839b0dea817a234d82a02bdf52

fail() { echo "$*" >&2; exit 1; }

valid_domain() {
    [[ ${#1} -le 152 && $1 =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] &&
        [[ ! $1 =~ \.(local|internal|localhost|test|invalid|onion|example)$ ]]
}

valid_key() {
    [[ $1 =~ ^[1-9A-HJ-NP-Za-km-z]{32,44}$ && $1 != 11111111111111111111111111111111 ]]
}

proxy() {
    cat <<EOF
$domain {
    header Cache-Control "no-store"
    respond /_hc/worker "$worker" 200
EOF
    if [[ $1 == live ]]; then
        cat <<'EOF'
    @api path /health /v2/withdrawals
    handle @api {
        request_body {
            max_size 2KB
        }
        reverse_proxy 127.0.0.1:8792 {
            header_up -*
            header_up Content-Type {http.request.header.Content-Type}
        }
    }
EOF
    fi
    echo '    respond 404'
    echo '}'
}

service() {
    cat <<EOF
[Unit]
Description=Hurricash Classic relayer
Wants=network-online.target
After=network-online.target caddy.service
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=exec
User=$account
Group=$account
EnvironmentFile=$config/worker.env
ExecStartPre=$bin check
ExecStart=$bin
StateDirectory=hurricash-relayer
StateDirectoryMode=0700
Restart=on-failure
RestartSec=10
TimeoutStartSec=180
UMask=0077
LimitCORE=0
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
EOF
}

settings() {
    cat <<EOF
HC_GENESIS=5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d
HC_CLASSIC_MAINNET=1
HC_CLASSIC_ON_DEMAND=1
HC_CLASSIC_RELEASE='$(tr -d '\n' < "$config/mainnet.json")'
HC_CLASSIC_STATE_DIR=$home/classic
HC_WORKER_KEYPAIR=$home/worker.json
HC_RELAYER_RECORD=$record
HC_PUBLIC_ENDPOINT=https://$domain
HC_WITHDRAWAL_CAP_LAMPORTS=10000
HC_WORKER_BIND=127.0.0.1
HC_WORKER_PORT=8792
HC_RPC_MODE=public
HC_WEB_ORIGIN=https://hurri.cash
EOF
}

check_pin() {
    [[ -f $1 && ! -L $1 && $(sha256sum < "$1" | cut -d' ' -f1) == "$release" ]] ||
        fail 'Release pin mismatch. Obtain a matching reviewed release.'
}

public_key() {
    runuser -u "$account" -- "$bin" provision "$home/worker.json"
}

owned_host() {
    [[ -f $config/domain && $(cat "$config/domain") == "$domain" && ! -L $config &&
        -f $home/worker.json && ! -L $home/worker.json && -x $bin && -f $config/worker ]] ||
        fail 'Missing or inconsistent managed installation. Preserve all keys and state.'
    check_pin "$config/mainnet.json"
    worker=$(cat "$config/worker")
    valid_key "$worker" && [[ $(public_key) == "$worker" ]] || fail 'Worker identity changed.'
}

reload_proxy() {
    proxy "$1" > "$config/next"
    caddy validate --config "$config/next" --adapter caddyfile
    cp "$caddy" "$config/before"
    install -m 0644 "$config/next" "$caddy"
    if ! systemctl reload caddy; then
        install -m 0644 "$config/before" "$caddy"
        systemctl reload caddy || true
        fail 'Caddy reload failed. Restored the previous file.'
    fi
}

prepare() {
    if [[ -e $config ]]; then
        owned_host
        printf 'Existing worker %s. No changes made.\n' "$worker"
        return
    fi
    check_pin releases/mainnet.json
    [[ -x target/release/hc-relayer && ! -L target/release/hc-relayer ]] || fail 'Build the pinned worker first.'
    for path in "$unit" "$home" "$bin" "$config"; do
        [[ ! -e $path && ! -L $path ]] || fail 'Existing installation. Stop.'
    done
    if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null ||
        systemctl cat hurricash-relayer.service &>/dev/null || pgrep -x hc-relayer >/dev/null; then
        fail 'Existing signer or service account. Stop.'
    fi
    [[ -f $caddy && ! -L $caddy ]] || fail 'Expected a fresh Caddy package.'
    stock=$(dpkg-query -W -f='${Conffiles}\n' caddy | awk -v name="$caddy" '$1 == name {print $2}')
    [[ -n $stock && $(md5sum < "$caddy" | cut -d' ' -f1) == "$stock" ]] ||
        fail 'Custom Caddy configuration. Refusing to change it.'
    systemctl is-active --quiet caddy || fail 'Start the stock Caddy service first.'
    install -d -m 0700 "$config"
    cp "$caddy" "$config/original.Caddyfile"
    install -m 0600 releases/mainnet.json "$config/mainnet.json"
    install -D -m 0755 target/release/hc-relayer "$bin"
    useradd --system --user-group --home-dir "$home" --no-create-home --shell /usr/sbin/nologin "$account"
    install -d -o "$account" -g "$account" -m 0700 "$home" "$home/classic"
    worker=$(public_key)
    valid_key "$worker" || fail 'Invalid worker address.'
    echo "$worker" > "$config/worker"
    echo "$domain" > "$config/domain"
    reload_proxy staged
    systemctl enable caddy
    printf 'Prepared %s. Confirm https://%s/_hc/worker before funding.\n' "$worker" "$domain"
}

start_worker() {
    owned_host
    [[ $worker == "$1" ]] && valid_key "$2" && [[ $worker != "$2" ]] || fail 'Invalid worker or relayer record.'
    record=$2
    if [[ -e $unit || -e $config/worker.env ]]; then
        if ! service | cmp -s - "$unit" || ! settings | cmp -s - "$config/worker.env"; then
            fail 'Different service configuration. Stop.'
        fi
        if systemctl is-active --quiet hurricash-relayer; then
            proxy live | cmp -s - "$caddy" || fail 'Proxy configuration changed.'
            echo 'Already running. Verify the signed quote.'
            return
        fi
    fi
    if pgrep -x hc-relayer >/dev/null; then fail 'Another signer is running.'; fi
    proxy staged | cmp -s - "$caddy" || proxy live | cmp -s - "$caddy" || fail 'Unrecognized proxy configuration.'
    [[ $(curl -fsS --max-time 15 "https://$domain/_hc/worker") == "$worker" ]] || fail 'HTTPS identity mismatch.'
    settings > "$config/worker.env"
    service > "$config/unit"
    install -m 0644 "$config/unit" "$unit"
    systemctl daemon-reload
    if ! systemctl start hurricash-relayer; then
        systemctl stop hurricash-relayer
        fail 'Worker preflight or startup failed. Check the local service log.'
    fi
    reload_proxy live
    systemctl enable hurricash-relayer
    systemctl is-active --quiet hurricash-relayer
    echo 'Service started. Verify a fresh signed quote before reporting availability.'
}

main() {
    domain=${2:-}
    valid_domain "$domain" || fail 'Use a public DNS name without a scheme, path or port.'
    [[ $EUID == 0 && -d /run/systemd/system && -f /etc/debian_version ]] || fail 'Requires a dedicated Debian or Ubuntu systemd host.'
    exec 9>/run/hurricash-relayer-setup.lock
    flock -n 9 || fail 'Another setup is running.'
    case "${1:-}:$#" in
        prepare:2) prepare ;;
        start:4) start_worker "$3" "$4" ;;
        *) fail 'Usage: host.sh prepare HOST | host.sh start HOST WORKER RECORD' ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
