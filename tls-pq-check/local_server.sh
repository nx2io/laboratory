#!/bin/sh
# Internal helper: starts a throwaway local TLS 1.3 server.
set -eu

[ "$#" -eq 4 ] || { echo "usage: $0 port curve group workdir" >&2; exit 2; }
port=$1
curve=$2
group=$3
workdir=$4

openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$curve" \
    -nodes -days 1 -subj '/CN=local.test' \
    -keyout "$workdir/key.pem" -out "$workdir/cert.pem" \
    >/dev/null 2>&1

exec openssl s_server \
    -accept "127.0.0.1:$port" \
    -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
    -tls1_3 -groups "$group" -quiet -www
