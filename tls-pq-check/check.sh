#!/bin/sh
# Reports the leaf certificate key and negotiated TLS 1.3 group for one target.
set -eu

fail() {
    echo "ERROR: $*" >&2
    exit 2
}

version=$(openssl version | awk '{print $2}')
major=${version%%.*}
after_major=${version#*.}
minor=${after_major%%.*}
case "$major:$minor" in
    *[!0-9]*:*|*:*[!0-9]*) fail "cannot parse OpenSSL version: $version" ;;
esac
if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
    fail "OpenSSL 3.5 or newer is required; found $version"
fi

target=${1:-}
[ -n "$target" ] || fail "usage: ./check.sh host[:port]"
host=$target
port=443
case "$target" in
    *:*) host=${target%:*}; port=${target##*:} ;;
esac
[ -n "$host" ] && [ -n "$port" ] || fail "usage: ./check.sh host[:port]"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' 0 1 2 15
raw=$tmp/handshake.txt
cert=$tmp/leaf.pem

# A single ordinary TLS connection supplies both the certificate and group.
timeout 25 openssl s_client \
    -connect "$host:$port" -servername "$host" -showcerts \
    </dev/null >"$raw" 2>&1 || true

awk '/-----BEGIN CERTIFICATE-----/{copy=1} copy{print} /-----END CERTIFICATE-----/{exit}' \
    "$raw" >"$cert"
if [ ! -s "$cert" ]; then
    cat "$raw" >&2
    fail "no leaf certificate received from $target"
fi

group=$(awk -F': ' '/^Negotiated TLS1\.3 group:/{print $2; exit}' "$raw")
# OpenSSL 3.5 labels classical TLS 1.3 groups as Peer Temp Key instead.
if [ -z "$group" ]; then
    group=$(awk -F': ' '/^Peer Temp Key:/{split($2, part, ","); print part[1]; exit}' "$raw")
fi
if [ -z "$group" ]; then
    cat "$raw" >&2
    fail "no negotiated TLS 1.3 group reported for $target"
fi

cert_text=$(openssl x509 -in "$cert" -noout -text)
key=$(printf '%s\n' "$cert_text" | awk -F': ' '/NIST CURVE:/{print $2; exit}')
if [ -z "$key" ]; then
    algorithm=$(printf '%s\n' "$cert_text" | awk -F': ' '/Public Key Algorithm:/{print $2; exit}')
    bits=$(printf '%s\n' "$cert_text" | awk -F'[()]' '/Public-Key:/{print $2; exit}')
    key=${algorithm:-unknown}${bits:+ ($bits)}
fi

case "$group" in
    *MLKEM*|*ML-KEM*|*KYBER*|*Kyber*) pq=YES ;;
    *) pq=NO ;;
esac

printf 'Target           %s\n' "$target"
printf 'Certificate key  %s\n' "$key"
printf 'Key exchange     %s\n' "$group"
printf 'Post-quantum KEX %s\n' "$pq"
