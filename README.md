# go-dtls-sctp

A message-oriented DTLS 1.2 endpoint for existing [RFC 6083](https://www.rfc-editor.org/rfc/rfc6083.html) applications. One connection owns one Linux kernel SCTP association. Go handles the handshake and record protection. The kernel handles SCTP delivery, fragmentation and SCTP-AUTH.

Production builds use the Go standard library for cryptography and [go-sctp](https://github.com/gomaja/go-sctp) for sockets. They support `CGO_ENABLED=0`. The C peer in [interop](interop/) is a separate test program. Non-Linux builds provide the same API and return `ErrUnsupportedPlatform` from socket operations.

## Connect

Use Go 1.26 or later. Supply a certificate with a signing key and explicit trust roots. This example assumes a populated `*x509.CertPool`, a `tls.Certificate` and an application-owned context.

```go
import (
    dtls "github.com/gomaja/go-dtls-sctp"
    "github.com/gomaja/go-sctp"
)
```

```go
peer, err := sctp.ResolveAddr("sctp4", "192.0.2.10:4444")
if err != nil {
    return err
}
c, err := dtls.DialContext(ctx, "sctp4", nil, peer, &dtls.Config{
    ServerName: "server.example",
    Certificates: []tls.Certificate{clientCert},
    RootCAs: roots,
    ControlPPID: 47,
})
if err != nil {
    return err
}
defer c.Abort()
if err := c.WriteMessage(ctx, dtls.Message{
    Stream: 1, PPID: 47, Payload: []byte("hello"),
}); err != nil {
    return err
}
return c.CloseContext(ctx)
```

On the server, call `Listen("sctp4", local, cfg)` with `Certificates` or `GetCertificate` and a populated `ClientCAs` pool. The default `RequireAndVerifyClientCert` enforces mutual X.509 authentication. `VerifyClientCertIfGiven` and `NoClientCert` are explicit server policies. A client supplies a certificate only when requested. A literal IP in `ServerName` requires an IP SAN and suppresses SNI.

`Accept` and `AcceptContext` return admitted connections. Use a bounded pool to call `HandshakeContext` or let the first read or write initiate it. Concurrent callers share the first caller's handshake context. A waiting caller can cancel its own wait. `DialContext` returns after authentication.

## Messages and lifetime

- Each call carries one message of 0 through 16,384 bytes. Larger messages fail with `ErrMessageTooLarge`. Choose a stream below `ConnectionState().OutStreams`. Stream counts are fixed at admission. The profile disables stream additions on new and adopted sockets (RFC 6525 §6.3.1). The PPID uses host byte order. Set the application's control PPID explicitly when needed.
- `ReadMessage(ctx)` returns an owned payload and the stream, PPID and unordered flag. SCTP may deliver across streams in any order. All sends are reliable.
- `LocalAddrs` and `RemoteAddrs` query the address sets. Use the verified certificate identity to authorize a peer. Certificate objects in snapshots are read-only.
- `CloseContext` fences writes, exchanges protected close notifications and closes SCTP. Queued plaintext remains readable before EOF. A missing peer alert gives `ErrTruncated`. A restart gives `ErrAssociationRestart` and aborts the connection. Reconnect with a new association.
- `Client` and `Server` adopt a fresh `*sctp.Conn` on success. Use a socket with AUTH negotiated for DATA and FORWARD-TSN in both directions, key zero active, fragmentation enabled, interleaving disabled and buffers and partial-delivery point at least 18,445 bytes. No prior traffic, private keys, pending deadlines or notification handlers are permitted. These last preconditions cannot all be inspected. Relinquish direct socket access on success.

## Policy and diagnostics

`InteropDefault` is the zero value. It switches the sender before Finished and retires bootstrap key zero as soon as both sides of the transition complete. `InteropOpenSSLCompat` names the same behavior. `InteropStrict` requires a trustworthy incoming AUTH key ID and fails at `Listen` or association admission on Linux with `ErrAuthKeyUnavailable`. See [security boundaries](SECURITY.md) and [standards](STANDARDS.md).

Use `GetCertificate` and `GetClientCertificateContext` for rotation. The context-aware client callback takes precedence over `GetClientCertificate`. Use its first argument for cancellation. Go keeps the context field of `tls.CertificateRequestInfo` private, so the request's `Context()` returns nil in both callbacks.

`ConnectionState.ValidUntil` uses the earliest expiration in the presented local chain and the longest-lived verified peer path, whichever expires first. Each peer path includes its trust anchor. `LocalNotAfter` and `PeerNotAfter` describe the leaves. Reconnect before expiry. RSA PKCS#1 v1.5 signatures with SHA-256, SHA-384 or SHA-512 are supported on certificates. Handshake signing uses RSA-PSS or ECDSA.

`VerifyPeerCertificate` runs after normal chain verification. `VerifyConnection` runs after Finished verification and key retirement, before application delivery. Callbacks should return promptly and be concurrency-safe. `ClientCANames` optionally advertises DER issuer names independently of the verification pool.

`Stats` provides atomic counters. Observer events and debug logs share a bounded asynchronous queue. One worker per connection delivers events serially. A full queue drops events and increments `ObserverDrops`. Neither delivery nor the final close event is guaranteed. Close returns independently of the worker. A blocked observer or logger retains the worker and connection until it returns. Use `ObserverContext` for cancellable work. It takes precedence over `Observer` and receives a context canceled on termination. Queued events may arrive after cancellation. Key logging is disabled by default.

| Default limit | Value |
|---|---:|
| Handshake and shutdown timeouts | 15 s and 5 s |
| Logical handshake message and cumulative inbound bodies | 1 MiB and 2 MiB |
| Certificate list and count | 1 MiB less 3 bytes and 16 |
| Fragments per message | 1,024 |
| Queued messages and bytes per queue | 256 and 4 MiB |
| Records following a CCS or alert in one drain | 256 application and 256 control records by default |
| Records per directional epoch | 8,388,608 |

Each drain permits at most `MaxDrainMessages` (4,096) additional records. The drain and receive queue each allow up to `MaxPendingMessages` (256) application records and a separate control allowance of `max(8, MaxPendingMessages)` for handshake flights and alerts. The shared byte limit can bind first. The triggering CCS or alert counts in the receive queue and is excluded from the drain count. Drain boundaries and the terminal result need no extra slots. Restart classification uses `MaxDrainMessages` as its lookahead budget and reports `ErrLimitExceeded` if exhausted.

`MaxRecordsPerEpoch` defaults to 2²³. The final protected send slot is reserved for `close_notify`. Raising the limit can exceed the AES-GCM recommendation of `2^24.5` records per key in [RFC 9325 §4.4](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.4), well below the 48-bit sequence space.

## Test

```sh
export GOCACHE=/private/tmp/gds-harden-build
export GOLANGCI_LINT_CACHE=/private/tmp/gds-harden-build/lint
go test -race -count=1 ./...
CGO_ENABLED=0 GOOS=linux go test -c -o "$GOCACHE/kernel.test" .
docker run --rm --privileged --network none -e DTLSSCTP_KERNEL=1 \
  -v "$GOCACHE/kernel.test:/kernel.test:ro" rockylinux:9 \
  /kernel.test -test.v -test.run '^TestKernel'
```

Use a Docker VM with kernel SCTP enabled and the same CPU architecture as the test binary. The restart test additionally requires `-e DTLSSCTP_RESTART=1` and an image with iptables and SCTP match support. Use an isolated container network namespace. The test removes its own temporary rule. Ordinary test runs exercise the portable pipe only.

See [the interop instructions](interop/README.md) for the four client/server combinations.
