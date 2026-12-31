#!/bin/sh
# Recreates the two results requested for the 31 Dec 2026 daily pack.
set -eu
cd "$(dirname "$0")"

nist=$(./check.sh www.nist.gov:443)
if ! printf '%s\n' "$nist" | grep -F 'Certificate key  P-256' >/dev/null; then
    printf '%s\n\nSTOP: NIST is no longer using a P-256 leaf certificate.\n' "$nist" >&2
    exit 1
fi
if ! printf '%s\n' "$nist" | grep -F 'Key exchange     X25519MLKEM768' >/dev/null; then
    printf '%s\n\nFAIL: NIST did not negotiate X25519MLKEM768.\n' "$nist" >&2
    exit 1
fi

port=${LOCAL_PORT:-18443}
tmp=$(mktemp -d)
pid=
cleanup() {
    [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup 0 1 2 15
./local_server.sh "$port" P-384 X25519 "$tmp" >"$tmp/server.log" 2>&1 &
pid=$!
sleep 1
if ! kill -0 "$pid" 2>/dev/null; then
    cat "$tmp/server.log" >&2
    exit 1
fi
local=$(./check.sh "127.0.0.1:$port")

for expected in \
    'Certificate key  P-384' \
    'Key exchange     X25519' \
    'Post-quantum KEX NO'
do
    if ! printf '%s\n' "$local" | grep -F "$expected" >/dev/null; then
        printf 'FAIL: local control expected "%s" but got:\n%s\n' "$expected" "$local" >&2
        exit 1
    fi
done

printf 'TLS certificate + key exchange\n'
printf 'OpenSSL %s\n' "$(openssl version | awk '{print $2}')"
printf 'Checked %s\n\n' "$(date -u '+%Y-%m-%d %H:%M UTC')"
printf '1. www.nist.gov\n%s\n\n' "$nist"
printf '2. Local test server\n%s\n\n' "$local"
printf 'PASS: both expected combinations observed.\n'
printf 'One run, one place; leaf certificate only; not a site safety verdict.\n'
