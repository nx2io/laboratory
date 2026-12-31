#!/bin/sh
# Offline integration tests: both certificate curves and both KEX answers.
set -eu
cd "$(dirname "$0")"

base_port=${LOCAL_TEST_PORT:-19443}
checks=0

expect_line() {
    if ! printf '%s\n' "$1" | grep -F "$2" >/dev/null; then
        printf 'FAIL: expected "%s" in:\n%s\n' "$2" "$1" >&2
        exit 1
    fi
    checks=$((checks + 1))
}

run_case() {
    port=$1
    curve=$2
    group=$3
    expected_pq=$4
    tmp=$(mktemp -d)
    ./local_server.sh "$port" "$curve" "$group" "$tmp" >"$tmp/server.log" 2>&1 &
    pid=$!
    sleep 1
    if ! kill -0 "$pid" 2>/dev/null; then
        cat "$tmp/server.log" >&2
        rm -rf "$tmp"
        exit 1
    fi
    output=$(./check.sh "127.0.0.1:$port") || {
        cat "$tmp/server.log" >&2
        kill "$pid" 2>/dev/null || true
        rm -rf "$tmp"
        exit 1
    }
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -rf "$tmp"
    expect_line "$output" "Certificate key  $curve"
    expect_line "$output" "Key exchange     $group"
    expect_line "$output" "Post-quantum KEX $expected_pq"
}

run_case "$base_port" P-384 X25519 NO
run_case "$((base_port + 1))" P-256 X25519MLKEM768 YES
printf 'PASS: %s/%s offline checks (P-256/P-384; PQ YES/NO).\n' "$checks" "$checks"
