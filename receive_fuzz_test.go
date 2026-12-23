// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"bytes"
	"errors"
	"io"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func fuzzReceiver(t *testing.T) (*Conn, *pipe) {
	t.Helper()
	p, _ := pipes()
	cfg := Config{ShutdownTimeout: time.Second, HandshakeTimeout: time.Second}
	must(t, cfg.Limits.defaults())
	c, err := admit(p, cfg, false)
	must(t, err)
	t.Cleanup(func() { _ = c.Abort() })
	return c, p
}

// Split a record at any byte, including inside the header. Simulate an
// empty socket and an optional notification before the remaining bytes.
func FuzzReceiveDrain(f *testing.F) {
	f.Add(true, uint16(7), []byte("last"), []byte{})
	f.Add(false, uint16(0), []byte("flight"), notice(sctp.EventAssocChange, uint16(sctp.AssocCommUp)).b)
	f.Add(true, uint16(12), []byte{}, notice(sctp.EventAssocChange, uint16(sctp.AssocRestart)).b)
	f.Add(false, uint16(7), []byte{1}, notice(sctp.EventPartialDelivery, 0).b)
	f.Fuzz(func(t *testing.T, alert bool, split uint16, payload, event []byte) {
		if len(payload) > MaxPlaintext || len(event) > 256 {
			t.Skip()
		}
		c, p := fuzzReceiver(t)
		h := record.Header{Type: record.ApplicationData, Epoch: 1, Version: VersionDTLS12, Length: uint16(len(payload))}
		raw, err := h.Marshal(payload)
		must(t, err)
		n := 1 + int(split)%(len(raw)-1)
		info := sctp.MsgInfo{HasRcv: true, Rcv: sctp.RcvInfo{Stream: 1, PPID: 0x89abcdef}}
		p.input <- frame{b: raw[:n], info: info, more: true}
		p.input <- frame{err: syscall.EAGAIN}
		var want error
		if len(event) > 0 {
			want = c.notification(event)
			p.input <- frame{b: event, info: sctp.MsgInfo{Notification: true}}
		}
		p.input <- frame{b: raw[n:], info: info}
		typ := uint8(record.ChangeCipherSpec)
		if alert {
			typ = record.Alert
		}
		r := receiver{c: c}
		err = r.drain(packet{h: record.Header{Type: typ}})
		batch := c.incoming.packets
		if want != nil {
			if !errors.Is(err, want) || len(batch) > 1 || len(batch) == 1 && (!alert || batch[0].boundary) {
				t.Fatalf("notification: %v, want %v", err, want)
			}
			return
		}
		must(t, err)
		if r.used != 0 || len(batch) != 2 || batch[0].boundary || !batch[1].boundary || batch[1].h != h || !bytes.Equal(batch[1].msg.Payload, payload) || batch[1].msg.PPID != info.Rcv.PPID {
			t.Fatal("partial delivery crossed the drain boundary")
		}
	})
}

// Vary the order of CCS, early application data and invalid epoch changes
// immediately before a valid protected Finished (RFC 6083 §4.7).
func FuzzEpochTransition(f *testing.F) {
	for _, order := range [][]byte{{}, {0}, {1, 0, 1}, {0, 0}, {2, 0}, {0, 3}, {4, 0}} {
		f.Add(order)
	}
	f.Fuzz(func(t *testing.T, order []byte) {
		if len(order) > 16 {
			t.Skip()
		}
		c, _ := fuzzReceiver(t)
		x := beforePeerCCS(t, c, c.cfg.Limits.reassembly())
		var switches, early int
		invalid := false
		for i, op := range order {
			p := packet{h: record.Header{Type: record.ChangeCipherSpec}, msg: Message{Payload: []byte{1}}}
			switch op % 5 {
			case 0:
				switches++
			case 1:
				p.h = record.Header{Type: record.ApplicationData, Epoch: 1, Version: VersionDTLS12, Sequence: uint64(i + 1)}
				early++
			case 2:
				p.msg.Payload[0] = 0
				invalid = true
			case 3:
				p.h.Epoch = 1
				invalid = true
			case 4:
				p.h.Type = record.ApplicationData
				invalid = true
			}
			if !c.post(p) {
				t.Fatal("input rejected")
			}
		}
		verify := cipher.VerifyData(x.suite.Hash, x.master[:], true, x.flight.Transcript.Sum(x.suite.Hash))
		parts, err := record.FragmentHandshake(hs.TypeFinished, 2, verify[:])
		must(t, err)
		data, err := x.readKey.Seal(nil, 1, 0, record.Handshake, VersionDTLS12, parts[0])
		must(t, err)
		c.post(packet{h: record.Header{Type: record.Handshake, Epoch: 1, Version: VersionDTLS12}, msg: Message{Payload: data}, evidence: auth.PeerAuthEvidence{Known: true, KeyID: 1}})
		c.incoming.err = io.EOF
		err = x.receiveFinished()
		want := switches == 1 && !invalid
		if (err == nil) != want || want && len(x.early) != early || len(c.queue) != 0 || c.state.Load().HandshakeComplete {
			t.Fatalf("order %x: received %v, buffered %d, delivered %d", order, err, len(x.early), len(c.queue))
		}
	})
}
