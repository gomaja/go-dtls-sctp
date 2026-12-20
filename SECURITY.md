# Security policy

This package implements a narrow DTLS 1.2 profile for existing SCTP deployments. Qualify it with the target kernel and peers before deployment. Review [the standards mapping](STANDARDS.md) when changing protocol behavior.

## Trust boundaries

- A client verifies the server name or IP SAN, server EKU and chain against explicit roots. The server requires a verified client certificate by default. Configure application authorization in `VerifyConnection`. Do not authorize by a transport address, PPID or stream number.
- DTLS authenticates the protected content. SCTP-AUTH covers transport metadata. Key zero begins with an empty shared secret. During rollover Linux accepts traffic with either installed key and exposes no per-record AUTH key ID. The local active key, DTLS epoch and key change events cannot supply that evidence.
- The default and explicitly compatible policies tolerate a cryptographically verified Finished with unknown attribution or observed key zero during rollover. This accommodates [OpenSSL #28998](https://github.com/openssl/openssl/issues/28998). A known unrelated key is rejected. Strict mode fails closed when evidence is unavailable. Early application records remain quarantined until authorization. Metadata received during overlap does not acquire retroactive proof of key 1.
- The package relies on exclusive ownership of an initially fresh association. A detected restart invalidates pending data and aborts the socket. A send already committed to the kernel cannot be recalled.
- Limits bound queues and handshake processing. Overflow terminates the association. Rotate connections before certificate expiry or record-budget exhaustion. There is no session resumption, rekeying or renegotiation. Renewing a certificate affects subsequent connections only.

## Diagnostics

Use a dedicated logger and a prompt observer. Library log fields contain event codes, sizes, stream, epoch and AUTH observations. Application callbacks and error strings may independently contain private information. Treat certificate objects as immutable.

Leave `KeyLogWriter` nil in production. Enabling it writes NSS CLIENT_RANDOM lines containing the master secret. Captures and that output together expose application data. Restrict test file permissions, avoid shared logs and dispose of test material after use.

## Reporting

Send a private security advisory through the repository's security reporting channel if enabled, or contact the maintainer privately. Include the revision, Go and kernel versions and a minimal synthetic reproduction. Exclude credentials, keys, real subscriber data and production captures.
