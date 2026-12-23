// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"bytes"
	"crypto"
	"errors"
	"testing"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func splitHandshake(typ uint8, seq uint16, body []byte) [][]byte {
	h := record.CanonicalHeader(typ, seq, len(body))
	h[9], h[10], h[11] = 0, 0, 1
	first := append(h[:], body[0])
	h = record.CanonicalHeader(typ, seq, len(body))
	h[8] = 1
	h[11]--
	return [][]byte{first, append(h[:], body[1:]...)}
}

func beforePeerCCS(t *testing.T, s *Conn, limits record.Limits) *exchange {
	t.Helper()
	ctx := t.Context()
	assembler, err := record.NewReassembler(limits)
	must(t, err)
	x := exchange{Conn: s, flight: new(hs.Flight), local: hs.Server, peer: hs.Client, ctx: ctx, assembler: assembler}
	x.suite, _ = cipher.Lookup(0xc02b)
	ch, err := hs.NewClientHello("").Marshal()
	must(t, err)
	must(t, x.flight.Commit(hs.Client, hs.TypeClientHello, 0, ch))
	for i, typ := range []uint8{hs.TypeServerHello, hs.TypeCertificate, hs.TypeServerKeyExchange, hs.TypeServerHelloDone} {
		var body []byte
		if typ == hs.TypeCertificate {
			body = make([]byte, 4)
		}
		must(t, x.flight.Commit(hs.Server, typ, uint16(i), body))
	}
	must(t, x.flight.Commit(hs.Client, hs.TypeClientKeyExchange, 1, nil))
	// Advance the peer reassembler past both prior messages.
	for seq := range uint16(2) {
		_, _, err = assembler.Add(record.Fragment{Sequence: seq})
		must(t, err)
	}
	barrier, err := s.barrier(ctx)
	must(t, err)
	must(t, x.keys.Preinstall(barrier, &[64]byte{1}))
	x.readKey, err = cipher.NewRecordAEAD(make([]byte, 16), make([]byte, 4))
	must(t, err)
	return &x
}

func TestFinishedFragments(t *testing.T) {
	for _, mode := range []string{"split", "packed", "length", "fragments", "bytes", "mixed-auth"} {
		t.Run(mode, func(t *testing.T) {
			a, b := configs(t, false, false)
			_, s, _, _ := pair(t, a, b)
			limits := s.cfg.Limits.reassembly()
			if mode == "fragments" {
				limits.MaxFragments = 1
			}
			if mode == "bytes" {
				limits.MaxHandshakeBytes = 11
				limits.MaxHandshakeMessage = 11
			}
			x := beforePeerCCS(t, s, limits)
			s.post(packet{h: record.Header{Type: record.ChangeCipherSpec}, msg: Message{Payload: []byte{1}}})
			verify := cipher.VerifyData(x.suite.Hash, x.master[:], true, x.flight.Transcript.Sum(x.suite.Hash))
			body := verify[:]
			if mode == "length" {
				body = body[:11]
			}
			parts := splitHandshake(hs.TypeFinished, 2, body)
			if mode == "packed" {
				parts = [][]byte{bytes.Join(parts, nil)}
			}
			for i, part := range parts {
				data, err := x.readKey.Seal(nil, 1, uint64(i), record.Handshake, VersionDTLS12, part)
				must(t, err)
				key := uint16(1)
				if mode == "mixed-auth" && i == 0 {
					key = 0
				}
				s.post(packet{h: record.Header{Type: record.Handshake, Epoch: 1, Sequence: uint64(i), Version: VersionDTLS12}, msg: Message{Payload: data}, evidence: auth.PeerAuthEvidence{Known: true, KeyID: key}})
			}
			err := x.receiveFinished()
			switch mode {
			case "split", "packed":
				must(t, err)
			case "mixed-auth":
				if !errors.Is(err, ErrAuthKeyMismatch) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, ErrMalformedRecord) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestActiveHelloRequest(t *testing.T) {
	a, b := configs(t, false, false)
	c, _, _, _ := pair(t, a, b)
	assembler, err := record.NewReassembler(c.cfg.Limits.reassembly())
	must(t, err)
	x := exchange{Conn: c, ctx: t.Context(), peer: hs.Server, flight: new(hs.Flight), assembler: assembler}
	body, err := hs.NewClientHello("").Marshal()
	must(t, err)
	must(t, x.flight.Commit(hs.Client, hs.TypeClientHello, 0, body))
	before := x.flight.Transcript.Sum(crypto.SHA256)
	req := record.CanonicalHeader(hs.TypeHelloRequest, 0, 0)
	hello := record.CanonicalHeader(hs.TypeServerHello, 1, 0)
	c.post(packet{h: record.Header{Type: record.Handshake}, msg: Message{Payload: append(req[:], hello[:]...)}})
	m, err := x.receive(0)
	must(t, err)
	if m.typ != hs.TypeServerHello || m.seq != 1 || !bytes.Equal(before, x.flight.Transcript.Sum(crypto.SHA256)) {
		t.Fatal(m)
	}
	must(t, x.commit(m))
	if x.flight.Commit(hs.Server, hs.TypeHelloRequest, 2, []byte{1}) == nil {
		t.Fatal("nonempty HelloRequest")
	}
}

func TestFragmentedRenegotiation(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, _, y := pair(t, a, b)
	replies := make(chan frame, 2)
	y.hook = func(f frame) bool {
		if f.b[0] == record.Alert {
			replies <- f
		}
		return false
	}
	connect(t, c, s)
	body, err := hs.NewClientHello("").Marshal()
	must(t, err)
	parts := splitHandshake(hs.TypeClientHello, 0, body)
	must(t, c.control(t.Context(), record.Handshake, parts[0]))
	// A following ordered record proves the dispatcher has seen fragment 1.
	must(t, c.WriteMessage(t.Context(), Message{PPID: 47}))
	_, err = s.ReadMessage(t.Context())
	must(t, err)
	if len(replies) != 0 {
		t.Fatal("premature warning")
	}
	must(t, c.control(t.Context(), record.Handshake, parts[1]))
	select {
	case f := <-replies:
		h, p, err := record.Parse(f.b)
		must(t, err)
		plain, err := c.rx.Load().Open(nil, 1, h.Sequence, h.Type, h.Version, p)
		must(t, err)
		if !bytes.Equal(plain, []byte{hs.Warning, hs.NoRenegotiation}) {
			t.Fatal(plain)
		}
	case <-time.After(time.Second):
		t.Fatal("missing warning")
	}
}

func TestClosureReservation(t *testing.T) {
	a, b := configs(t, false, false)
	a.Limits.MaxRecordsPerEpoch = 8
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	for range 6 {
		must(t, c.WriteMessage(t.Context(), Message{PPID: 47}))
	}
	if err := c.alert(hs.Alert{Level: hs.Warning, Description: hs.NoRenegotiation}); !errors.Is(err, ErrKeyExhausted) {
		t.Fatal(err)
	}
	must(t, c.Close())
}

func TestUnsupportedExtensionAlert(t *testing.T) {
	a, b := configs(t, false, false)
	c, _, _, peer := pair(t, a, b)
	c.fail(ErrUnsupportedExtension)
	select {
	case sent := <-peer.input:
		h, p, err := record.Parse(sent.b)
		must(t, err)
		if h.Type != record.Alert || !bytes.Equal(p, []byte{hs.Fatal, 110}) {
			t.Fatal(h, p)
		}
	default:
		t.Fatal("missing alert")
	}
}

func TestFragmentedInitialHello(t *testing.T) {
	for _, typ := range []uint8{hs.TypeClientHello, hs.TypeHelloVerifyRequest} {
		a, b := configs(t, false, false)
		c, s, x, y := pair(t, a, b)
		body, err := hs.NewClientHello("").Marshal()
		must(t, err)
		r, p := receiver{c: s, initial: true}, y
		if typ == hs.TypeHelloVerifyRequest {
			r.c, p = c, x
			body = []byte{0xfe, 0xfd, 1, 42}
		}
		parts := splitHandshake(typ, 0, body)
		assembler, err := record.NewReassembler(r.c.cfg.Limits.reassembly())
		must(t, err)
		for i, part := range append(parts, parts[0]) {
			h := record.Header{Type: record.Handshake, Version: record.VersionDTLS10, Sequence: uint64(i), Length: uint16(len(part))}
			raw, err := h.Marshal(part)
			must(t, err)
			p.input <- frame{b: raw, info: sctp.MsgInfo{HasRcv: true}}
			item, err := r.read(true)
			if i == len(parts) {
				if !errors.Is(err, ErrMalformedRecord) {
					t.Fatalf("legacy record after hello: %v", err)
				}
				break
			}
			must(t, err)
			fs, err := record.ParseFragments(item.msg.Payload)
			must(t, err)
			got, complete, err := assembler.Add(fs[0])
			must(t, err)
			if complete != (i == 1) || complete && !bytes.Equal(got, body) {
				t.Fatalf("hello type %d fragment %d", typ, i)
			}
			if complete && typ == hs.TypeClientHello {
				if _, err = hs.ParseClientHello(got); err != nil {
					t.Fatal(err)
				}
				got[1] = 0xff
				if _, err = hs.ParseClientHello(got); err == nil {
					t.Fatal("negotiated DTLS 1.0")
				}
			}
			if complete && typ == hs.TypeHelloVerifyRequest {
				_, err = hs.ParseHelloVerifyRequest(item.h.Version, got)
				must(t, err)
			}
		}
	}
}

func TestLegacyHelloVersionAlert(t *testing.T) {
	offer := hs.NewClientHello("")
	client, err := offer.Marshal()
	must(t, err)
	server, err := hs.NewServerHello(offer.Suites[0]).Marshal(offer)
	must(t, err)
	for _, tc := range []struct {
		name string
		typ  uint8
		body []byte
	}{
		{"client", hs.TypeClientHello, client},
		{"server", hs.TypeServerHello, server},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, x, y := pair(t, a, b)
			endpoint, local, peer := s, y, x
			if tc.typ == hs.TypeServerHello {
				endpoint, local, peer = c, x, y
			}
			// Change the hello version, keeping the record version at 1.2.
			tc.body[1] = 0xff
			parts, err := record.FragmentHandshake(tc.typ, 0, tc.body)
			must(t, err)
			h := record.Header{Type: record.Handshake, Version: VersionDTLS12, Length: uint16(len(parts[0]))}
			raw, err := h.Marshal(parts[0])
			must(t, err)
			local.input <- frame{b: raw, info: sctp.MsgInfo{HasRcv: true}}
			if err = endpoint.HandshakeContext(t.Context()); !errors.Is(err, hs.ErrProtocolVersion) {
				t.Fatalf("handshake returned %v", err)
			}
			if tc.typ == hs.TypeServerHello {
				if len(peer.input) == 0 || (<-peer.input).b[0] != record.Handshake {
					t.Fatal("missing initial ClientHello")
				}
			}
			if len(peer.input) != 1 {
				t.Fatalf("got %d records, want one alert", len(peer.input))
			}
			h, payload, err := record.Parse((<-peer.input).b)
			must(t, err)
			if h.Type != record.Alert || !bytes.Equal(payload, []byte{hs.Fatal, 70}) {
				t.Fatal(h, payload)
			}
		})
	}
}
