# Standards and interoperability

## Profile boundary

The [RFC Editor](https://www.rfc-editor.org/rfc/rfc6083) and [Datatracker](https://datatracker.ietf.org/doc/rfc6083/) identify [RFC 8996](https://datatracker.ietf.org/doc/rfc8996/) as an update to RFC 6083. This implementation negotiates only DTLS 1.2. An initial ClientHello or HelloVerifyRequest may use legacy record framing. No lower protocol version can be selected. The [TSVWG revision](https://datatracker.ietf.org/doc/draft-ietf-tsvwg-dtls-over-sctp-bis/) was listed as expired when checked. The [TSVWG document list](https://datatracker.ietf.org/wg/tsvwg/documents/) also lists separate SCTP DTLS Chunk work. That draft does not change this profile.

This is an interoperability profile for existing deployments. [RFC 9147](https://datatracker.ietf.org/doc/rfc9147/) supersedes RFC 6347. [RFC 9846](https://datatracker.ietf.org/doc/rfc9846/) supersedes RFCs 5246, 7627 and 8422. Their historical 1.2 layouts, transcript and EMS definitions remain necessary for this wire version. DTLS 1.3 requires different records, negotiation, key schedule and handshake. See [RFC 9852 §4](https://datatracker.ietf.org/doc/rfc9852/) for new protocols.

## Implementation map

| Area | Source and implementation |
|---|---|
| Transport | [RFC 6083 §§3–4.4](https://www.rfc-editor.org/rfc/rfc6083.html) maps one record to one message. Control traffic is ordered, reliable and on stream zero. SCTP provides delivery and fragmentation. There is no DTLS replay window, UDP retransmission timer or DTLS path MTU discovery. |
| Admission | [RFC 4895 §§3, 6](https://datatracker.ietf.org/doc/rfc4895/) and RFC 6083 §4.5 govern authenticated DATA. FORWARD-TSN authentication is required by default even without PR-SCTP. The opt-out applies only when partial reliability was not negotiated. |
| Socket metadata | [RFC 6458 §§5.3.4–5.3.5, 6.1, 8.3, 9.13](https://datatracker.ietf.org/doc/rfc6458/) and [Erratum 6111](https://www.rfc-editor.org/errata/rfc6458). Linux sends whole messages. The receive pump assembles fragments through EOR. RCVINFO lacks an AUTH key identifier. |
| Association | [RFC 9260 §5.2.4](https://datatracker.ietf.org/doc/rfc9260/) with [verified Erratum 7387](https://www.rfc-editor.org/errata/eid7387) and RFC 6083 §4.2. A restart is terminal. Transport restart generation is checked independently of notification parsing. |
| Handshake | Historical [RFC 6347 §§4.1–4.2](https://datatracker.ietf.org/doc/rfc6347/), [RFC 5246 §§6–7](https://datatracker.ietf.org/doc/rfc5246/), [RFC 7627 §§3–5](https://datatracker.ietf.org/doc/rfc7627/), [RFC 5746 §3](https://datatracker.ietf.org/doc/rfc5746/) and [RFC 6066 §3](https://datatracker.ietf.org/doc/rfc6066/). Canonical complete messages enter the transcript. A single cookie challenge resets it. Both EMS and the secure renegotiation indication are required. An empty HelloRequest during negotiation advances the peer sequence and stays outside the transcript (historical RFC 5246 §7.4.1.1 and verified Erratum 4507). Reassembly covers protected Finished and post-handshake ClientHello messages. Renegotiation receives a protected warning. |
| Certificate selection | [RFC 9846 §4.3.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.3) separates issuer signatures from handshake signing. Historical RFC 8422 §§5.2–5.3 constrain point formats and certificate curves independently of ephemeral key selection. |
| Algorithms | [RFC 5289 §3.2](https://datatracker.ietf.org/doc/rfc5289/), [RFC 5288 §§3, 6.1](https://datatracker.ietf.org/doc/rfc5288/), [Erratum 4694](https://www.rfc-editor.org/errata/rfc5288), [RFC 9325 §4](https://datatracker.ietf.org/doc/rfc9325/), [RFC 9155 §2](https://datatracker.ietf.org/doc/rfc9155/) and [RFC 10015](https://datatracker.ietf.org/doc/rfc10015/). ECDHE with X25519, P-256 or P-384. ECDSA or RSA-PSS signatures. AES-128-GCM/SHA-256 or AES-256-GCM/SHA-384. |
| AUTH rollover | [RFC 5705 §4](https://datatracker.ietf.org/doc/rfc5705/) and RFC 6083 §§4.7–4.8, 5. Derive 64 bytes with the registered label and absent context after ClientKeyExchange. Install key 1, wait for sender-dry, send CCS under key 0 and switch before Finished. Retire key 0 as soon as both peer verification and the local switch have completed. The server does this before preparing Finished. See [SECURITY.md](SECURITY.md) for the incoming attribution limit. |
| Shutdown | RFC 6083 §4.9 and RFC 9260 §9.2. Drain before processing peer close and wait for sender-dry before sending close. After the alert exchange, keep reading through SCTP shutdown, require orderly EOF, release the descriptor and recheck the restart generation. |

## Errata observations

The [RFC 6083 errata report](https://www.rfc-editor.org/errata_search.php?rfc=6083) lists **5744** as held for document update. It proposes relaxing the sender switch. Senders here always switch before Finished. The report lists **6323** as rejected. Application plaintext stays capped at 16,384 bytes independently of handshake fragmentation.

The handshake codecs reference [verified RFC 5246 corrections](https://www.rfc-editor.org/errata/rfc5246) for certificate lists, signature vectors, lengths and hello processing at the relevant checks. The following entries are recorded for review and do not change this profile.

| Document | Held for document update | Rejected |
|---|---|---|
| [4895](https://www.rfc-editor.org/errata/rfc4895) | 995 | — |
| [5246](https://www.rfc-editor.org/errata/rfc5246) | 2165, 2390, 4007, 4885, 6244 | 3191, 4382, 5036, 5352, 5409, 5535, 6572 |
| [6458](https://www.rfc-editor.org/errata/rfc6458) | 4921, 6113, 6114, 6116 | 6081, 6131, 6132, 6133 |
| [7748](https://www.rfc-editor.org/errata_search.php?rfc=7748) | 7096 | 5568, 5651, 7824, 7879 |
| [8422](https://www.rfc-editor.org/errata/rfc8422) | 5466, 5468 | — |
| [8996](https://www.rfc-editor.org/errata/rfc8996) | 7769 | — |

These observations are partial. Some relationship and errata queries were unavailable, including the complete SCTP errata list. Repeat both registry checks and validate captures on the deployment kernel before claiming wire conformance.
