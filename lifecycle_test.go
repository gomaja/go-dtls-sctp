// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/record"
)

func TestLinuxMetadataPolicy(t *testing.T) {
	a, b := configs(t, false, false)
	x, y := pipes()
	a, err := normalize(&a, true)
	must(t, err)
	b, err = normalize(&b, false)
	must(t, err)
	c, err := admit(unattributed{x}, a, true)
	must(t, err)
	s, err := admit(unattributed{y}, b, false)
	must(t, err)
	t.Cleanup(func() { _ = c.Abort(); _ = s.Abort() })
	connect(t, c, s)
	for _, v := range []*Conn{c, s} {
		if v.ConnectionState().PeerFinishedAuthKnown || v.Stats().AuthKeyUnknown != 1 {
			t.Fatal(v.Stats())
		}
	}
	exercise(t, c, s)
}

func TestConcurrentHandshakeAndWrites(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, x, _ := pair(t, a, b)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := make(chan struct{})
	x.gate = start
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := range 16 {
		wg.Go(func() {
			errs <- c.WriteMessage(ctx, Message{Payload: []byte{byte(i)}, Stream: uint16(i % 4), PPID: 47})
		})
		wg.Go(func() { errs <- s.HandshakeContext(ctx) })
	}
	for x.waits.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	wait, stop := context.WithCancel(ctx)
	stop()
	if err := c.HandshakeContext(wait); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(start)
	wg.Wait()
	for range 32 {
		must(t, <-errs)
	}
	var seen [16]bool
	for range 16 {
		m, err := s.ReadMessage(ctx)
		must(t, err)
		if len(m.Payload) != 1 || seen[m.Payload[0]] || m.Stream != uint16(m.Payload[0]%4) {
			t.Fatal(m)
		}
		seen[m.Payload[0]] = true
	}
	if c.Stats().AuthKeySwitches != 1 {
		t.Fatal("handshake repeated")
	}
}

func TestKeyBudget(t *testing.T) {
	a, b := configs(t, false, false)
	a.Limits.MaxRecordsPerEpoch = 10
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	for range 8 {
		must(t, c.WriteMessage(t.Context(), Message{PPID: 47}))
	}
	if err := c.WriteMessage(t.Context(), Message{PPID: 47}); !errors.Is(err, ErrKeyExhausted) {
		t.Fatal(err)
	}
	must(t, c.Close())
	for range 8 {
		_, err := s.ReadMessage(t.Context())
		must(t, err)
	}
	if _, err := s.ReadMessage(t.Context()); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestDeliveryChecks(t *testing.T) {
	for _, mode := range []string{"oversize", "metadata", "tag", "wrong-stream", "legacy-hello"} {
		t.Run(mode, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, x, _ := pair(t, a, b)
			x.hook = func(f frame) bool {
				if mode == "legacy-hello" && f.b[0] == record.Handshake && f.b[record.HeaderSize] == 1 {
					f.b[2] = 0xff
					return false
				}
				if f.b[0] != record.ApplicationData {
					return false
				}
				switch mode {
				case "oversize":
					f.b = make([]byte, MaxRecordSize+1)
				case "metadata":
					f.info.HasRcv = false
				case "wrong-stream":
					f.info.Rcv.Stream = 8
				case "tag":
					f.b[len(f.b)-1] ^= 1
				}
				x.peer.input <- f
				return true
			}
			connect(t, c, s)
			must(t, c.WriteMessage(t.Context(), Message{PPID: 47}))
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err := s.ReadMessage(ctx)
			switch mode {
			case "legacy-hello":
				must(t, err)
			case "oversize":
				if !errors.Is(err, ErrMessageTooLarge) {
					t.Fatal(err)
				}
			case "tag":
				if err == nil || s.Stats().DecryptFailures != 1 {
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

func TestHandshakeTimeout(t *testing.T) {
	a, b := configs(t, false, false)
	a.HandshakeTimeout = 20 * time.Millisecond
	c, _, _, _ := pair(t, a, b)
	if err := c.HandshakeContext(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := c.HandshakeContext(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestQueueOverflow(t *testing.T) {
	a, b := configs(t, false, false)
	b.Limits.MaxPendingBytes = 4096
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	must(t, c.WriteMessage(t.Context(), Message{Payload: make([]byte, 3072), PPID: 47}))
	must(t, c.WriteMessage(t.Context(), Message{Payload: make([]byte, 3072), PPID: 47}))
	select {
	case <-s.done:
	case <-time.After(time.Second):
		t.Fatal("queue was not bounded")
	}
	if _, err := s.ReadMessage(t.Context()); !errors.Is(err, ErrLimitExceeded) {
		t.Fatal(err)
	}
}
