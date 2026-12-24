// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func TestCanceledFirstOperation(t *testing.T) {
	for _, op := range []string{"read", "write", "handshake"} {
		t.Run(op, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, _, _ := pair(t, a, b)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var err error
			switch op {
			case "read":
				_, err = c.ReadMessage(ctx)
			case "write":
				err = c.WriteMessage(ctx, Message{})
			case "handshake":
				err = c.HandshakeContext(ctx)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			connect(t, c, s)
		})
	}
}

type deadlinePipe struct {
	*pipe
	deadline chan time.Time
}

func (p deadlinePipe) BeginSendBarrier(ctx context.Context) (sendBarrier, error) {
	d, _ := ctx.Deadline()
	p.deadline <- d
	return p.pipe.BeginSendBarrier(ctx)
}

func TestHandshakeFatalDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := configs(t, false, false)
		b.HandshakeTimeout = 50 * time.Millisecond
		_, s, _, p := pair(t, a, b)
		d := make(chan time.Time, 1)
		s.raw = deadlinePipe{p, d}
		// A CCS in place of ClientHello requires a fatal unexpected_message.
		h := record.Header{Type: record.ChangeCipherSpec, Version: VersionDTLS12, Length: 1}
		raw, err := h.Marshal([]byte{1})
		must(t, err)
		p.input <- frame{b: raw, info: sctp.MsgInfo{HasRcv: true}}
		end := time.Now().Add(b.HandshakeTimeout)
		if err = s.HandshakeContext(t.Context()); !errors.Is(err, ErrUnexpectedMessage) {
			t.Fatal(err)
		}
		select {
		case got := <-d:
			if !got.Equal(end) {
				t.Fatalf("fatal send deadline = %s, handshake deadline = %s", got, end)
			}
		default:
			t.Fatal("no fatal send")
		}
	})
}

func TestUserCanceledThenClose(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	must(t, c.WriteMessage(t.Context(), Message{Stream: 1, Payload: []byte("last")}))
	m, err := s.ReadMessage(t.Context())
	must(t, err)
	if string(m.Payload) != "last" {
		t.Fatal(m)
	}
	must(t, c.alert(hs.Alert{Level: hs.Warning, Description: hs.UserCanceled}))
	must(t, c.Close())
	if _, err := s.ReadMessage(t.Context()); err != io.EOF {
		t.Fatalf("read after warning and close_notify = %v", err)
	}
}

// RFC 6083 §§4.1, 4.3–4.4. The pump reuses its fragment buffer and
// applications may reuse the send buffer immediately after each write.
func TestMessageOwnership(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	buf := make([]byte, MaxPlaintext)
	var held []Message
	for i, n := range []int{317, 318, MaxPlaintext, 0, 1, 1024, 16383} {
		for j := range buf {
			buf[j] = byte(i + 1)
		}
		m := Message{Payload: buf[:n], Stream: uint16(1 + i%3), PPID: 0xabcdef00 + uint32(i), Unordered: i%2 != 0}
		must(t, c.WriteMessage(t.Context(), m))
		if !bytes.Equal(buf, bytes.Repeat([]byte{byte(i + 1)}, len(buf))) {
			t.Fatal("send modified caller storage")
		}
		clear(buf)
		got, err := s.ReadMessage(t.Context())
		must(t, err)
		if got.Stream != m.Stream || got.PPID != m.PPID || got.Unordered != m.Unordered || len(got.Payload) != n || cap(got.Payload) != n {
			t.Fatalf("message %d: stream=%d PPID=%x unordered=%v size=%d/%d", i, got.Stream, got.PPID, got.Unordered, len(got.Payload), cap(got.Payload))
		}
		held = append(held, got)
	}
	must(t, c.Close())
	for i, m := range held {
		if !bytes.Equal(m.Payload, bytes.Repeat([]byte{byte(i + 1)}, len(m.Payload))) {
			t.Fatalf("message %d changed after delivery", i)
		}
		clear(m.Payload)
	}
}
