#!/usr/bin/env bash
# Copyright 2026 gomaja. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."
pkg-config --exact-version=3.5.10 openssl
work=$(mktemp -d)
pid=
cleanup() {
    if [[ -n "$pid" ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
if [[ -n ${GO_PEER:-} ]]; then
    cp "$GO_PEER" "$work/go_peer"
else
    CGO_ENABLED=0 go build -o "$work/go_peer" ./interop/go_peer
fi
read -r -a cflags <<<"$(pkg-config --cflags openssl)"
read -r -a libs <<<"$(pkg-config --libs openssl)"
cc -std=gnu11 -Wall -Wextra -Werror "${cflags[@]}" \
    interop/openssl_peer.c -o "$work/openssl_peer" "${libs[@]}"
cd "$work"
port=4444
for algorithm in ECDSA RSA; do
    keyargs=(-newkey ec -pkeyopt ec_paramgen_curve:P-256)
    if [[ $algorithm == RSA ]]; then
        keyargs=(-newkey rsa:2048)
    fi
    openssl req -x509 "${keyargs[@]}" -noenc -sha256 \
        -subj /CN=interop-root -days 1 -keyout ca.key -out ca.pem \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
    for role in client server; do
        openssl req -new "${keyargs[@]}" -noenc \
            -subj "/CN=$role" -keyout "$role.key" -out "$role.csr"
        printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=%sAuth\nkeyUsage=digitalSignature\n' "$role" > extensions
        openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
            -sha256 -days 1 -extfile extensions -out "$role.pem"
    done

    for cipher in AES128-GCM-SHA256 AES256-GCM-SHA384; do
        suite="ECDHE-$algorithm-$cipher"
        for server in go_peer openssl_peer; do
            for client in go_peer openssl_peer; do
                echo "$client -> $server on $port ($suite)"
                "./$server" --role server --cert server.pem --key server.key \
                    --suite "$suite" --port "$port" >server.log &
                pid=$!
                for _ in {1..100}; do
                    if grep -q '^listening' server.log; then break; fi
                    kill -0 "$pid"
                    sleep 0.05
                done
                grep -q '^listening' server.log
                "./$client" --role client --cert client.pem --key client.key \
                    --suite "$suite" --port "$port"
                wait "$pid"
                pid=
                cat server.log
                port=$((port + 1))
            done
        done
    done
done
