# Copyright 2026 gomaja. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check TestKernelDial's isolated IPv4 loopback capture from tshark -T jsonraw."""

import json
import struct
import sys


def chunks(packet):
    # RFC 9260 §3.2. Chunk lengths exclude alignment padding.
    offset = 12
    while offset < len(packet):
        kind, flags, size = struct.unpack_from("!BBH", packet, offset)
        assert 4 <= size <= len(packet) - offset, "invalid chunk length"
        yield kind, flags, packet[offset + 4:offset + size]
        offset += (size + 3) & ~3
    assert offset == len(packet), "truncated SCTP packet"


# Stream, unordered, PPID and plaintext length in exercise (conn_test.go).
expected = [
    (1, False, 0, 0),
    (2, True, 0x89ABCDEF, 1),
    (3, False, 47, 16383),
    (1, True, 42, 257),
    (2, False, 0xFFFFFFFF, 16384),
]
phase = {}
last = {}
acked = {}
partial = {}
messages = []
data_chunks = 0


def record(src, meta, payload, previous, prior_ack):
    stream, _, unordered, ppid, key = meta
    kind, version, epoch, seq, length = struct.unpack_from("!BHH6sH", payload)
    assert version == 0xFEFD and len(payload) == 13 + length, "record framing"
    assert key == epoch, "AUTH key does not match DATA epoch"
    if kind == 23:
        assert src == client and phase[src] == "open" and epoch == 1
        messages.append((stream, unordered, ppid, length - 24))
        assert messages == expected[:len(messages)], f"application DATA {messages}"
        return

    # RFC 6083 §§4.3–4.5, 4.7–4.9. Only a cumulative SACK for the
    # last transmitted TSN proves the preceding sends cannot be revoked.
    assert (stream, unordered, ppid) == (0, False, 0x10203040), "control metadata"
    if kind in (20, 21):
        assert previous is not None and prior_ack == previous, "missing prior cumulative SACK"
        print(f"frame {number}: port {src}, prior TSN {previous} acknowledged, type {kind}, AUTH {key}")
    if kind == 20:
        assert phase[src] == "handshake" and epoch == 0 and payload[13:] == b"\x01"
        phase[src] = "ccs"
    elif kind == 22 and epoch == 0:
        assert phase[src] == "handshake"
    elif kind == 22:
        assert phase[src] == "ccs" and epoch == 1 and seq == bytes(6) and length == 48
        phase[src] = "open"
    else:
        assert kind == 21 and phase[src] == "open" and epoch == 1 and length == 26
        phase[src] = "closed"


def check_packet(layers):
    global client, data_chunks
    # Use tshark's IP offset. Multiple DATA chunks can produce duplicate
    # sctp_raw keys in JSON, so walk the original bytes of this packet.
    raw = bytes.fromhex(layers["frame_raw"][0])
    offset = layers["ip_raw"][1]
    assert raw[offset] >> 4 == 4 and raw[offset + 9] == 132, "expected IPv4 SCTP"
    size = struct.unpack_from("!H", raw, offset + 2)[0]
    assert len(raw) >= offset + size, "truncated capture"
    packet = raw[offset + 4 * (raw[offset] & 15):offset + size]
    src, dst = struct.unpack_from("!HH", packet)
    key = None
    for kind, flags, body in chunks(packet):
        if kind == 1:  # INIT
            assert not phase and src != dst, "expected exactly one association"
            client = src
            phase[src] = phase[dst] = "handshake"
        assert src in phase and dst in phase and src != dst
        if kind == 3:  # RFC 9260 §3.3.4
            assert len(body) >= 12, "short SACK"
            cumulative = struct.unpack_from("!I", body)[0]
            if last.get(dst) == cumulative:
                acked[dst] = cumulative
        elif kind == 15:  # RFC 4895 §§5.1, 6.2. AUTH covers following chunks only.
            assert key is None, "duplicate AUTH"
            key, algorithm = struct.unpack_from("!HH", body)
            assert (algorithm, len(body) - 4) in ((1, 20), (3, 32)), "invalid AUTH digest"
        elif kind == 0:  # RFC 9260 §3.3.1
            assert key is not None, "DATA without preceding AUTH"
            data_chunks += 1
            tsn, stream, ssn, ppid = struct.unpack_from("!IHHI", body)
            meta = stream, ssn, bool(flags & 4), ppid, key
            previous = last.get(src)
            assert previous is None or tsn == (previous + 1) & 0xFFFFFFFF, "missing DATA"
            last[src] = tsn
            if flags & 2:
                assert src not in partial, "interleaved DATA"
                partial[src] = meta, bytearray(), previous, acked.get(src)
            first, data, prior, prior_ack = partial[src]
            assert meta == first, "fragment metadata changed"
            data.extend(body[12:])
            if flags & 1:
                del partial[src]
                record(src, meta, data, prior, prior_ack)


if not __debug__:
    sys.exit("capture checks require Python assertions")
for number, frame in enumerate(json.load(sys.stdin), 1):
    try:
        check_packet(frame["_source"]["layers"])
    except Exception as exc:
        raise RuntimeError(f"invalid capture at frame {number}") from exc
assert not partial and list(phase.values()) == ["closed", "closed"], phase
assert messages == expected, messages
print(f"Verified AUTH placement and key IDs for {data_chunks} DATA chunks, both rollovers and closes, PPIDs {[m[2] for m in messages]}")
