# OpenSSL 3.5.10 interop

Run in an isolated Rocky Linux 9 Docker container with kernel SCTP, GCC, lksctp-tools-devel, pkg-config, Go 1.26 or newer and OpenSSL 3.5.10 built with `enable-sctp`. Point PATH, PKG_CONFIG_PATH and the dynamic loader at the same OpenSSL installation. Enable SCTP-AUTH in the container network namespace. The OpenSSL BIO checks AUTH on the accepted socket as well as on the original endpoint.

From the repository root in that container run

```sh
sysctl -w net.sctp.auth_enable=1
bash interop/run.sh
```

The script generates short-lived test identities in a private temporary directory and runs all four pairings for each of the four ECDHE AES-GCM suites (16 associations). The RSA cases use PKCS#1 v1.5 issuer signatures and require RSA-PSS handshake signatures. The peers check the negotiated suite and extended master secret. Each process handles one association. The client verifies the server SAN. Both endpoints require a trusted certificate and check the echo on streams 1, 2 and 3, with PPID 47, a one-byte message, a 257-byte unordered message and a 16,384-byte final message. [OpenSSL SSL_write_ex](https://docs.openssl.org/3.5/man3/SSL_write/) sends no application data for a zero-length write. The Go kernel tests exercise empty application records. Both close with a protected alert. A mismatch or timeout fails the run.

For a separate two-container lab, build the peers with

```sh
export GOCACHE=/private/tmp/gds-harden-build
export GOLANGCI_LINT_CACHE=/private/tmp/gds-harden-build/lint
CGO_ENABLED=0 go build -o /tmp/go_peer ./interop/go_peer
cc -std=gnu11 -Wall -Wextra -Werror $(pkg-config --cflags openssl) \
  interop/openssl_peer.c -o /tmp/openssl_peer $(pkg-config --libs openssl)
```

Both programs accept `--role server` or `--role client`, `--host` (IPv4), `--port`, `--name` (expected server identity), `--ca`, `--cert`, `--key` and `--suite` (OpenSSL cipher name). Defaults are 127.0.0.1, 4444, localhost, ca.pem, cert.pem, key.pem and ECDHE-ECDSA-AES128-GCM-SHA256. Set `--host` to the server's reachable address. Start the server first.

Verify the INIT and INIT ACK chunk lists, ordered stream-zero controls, sender-dry before CCS, key ID on each Finished, application metadata, payload lengths and both close alerts in a packet capture. The Go sender must use key 1 for Finished. An affected [OpenSSL client](https://github.com/openssl/openssl/issues/28998) can send Finished with key zero. Linux receive metadata cannot prove which key protected any individual message. See the [3.5.10 BIO implementation](https://github.com/openssl/openssl/blob/openssl-3.5.10/crypto/bio/bss_dgram.c) for the send and receive controls.
