// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func notice(kind sctp.EventType, state uint16) frame {
	b := make([]byte, 32)
	binary.NativeEndian.PutUint16(b, uint16(kind))
	binary.NativeEndian.PutUint32(b[4:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[8:], state)
	return frame{b: b, info: sctp.MsgInfo{Notification: true}}
}

func TestRestartDrain(t *testing.T) {
	a, b := configs(t, false, false)
	for _, tc := range []struct {
		name     string
		typ      uint8
		failures int
		want     error
	}{
		{"blocking", 0, 100, ErrAssociationRestart},
		{"ccs", record.ChangeCipherSpec, 1, ErrAssociationRestart},
		{"alert", record.Alert, 100, ErrAssociationRestart},
		{"budget", record.Alert, 110, ErrLimitExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.Limits.MaxDrainMessages = 105
			c, _, p, _ := pair(t, a, b)
			for range tc.failures {
				p.input <- notice(sctp.EventSendFailed, 0)
			}
			p.input <- notice(sctp.EventAssocChange, uint16(sctp.AssocRestart))
			r := receiver{c: c}
			var err error
			if tc.typ == 0 {
				_, err = r.read(false)
			} else {
				_, err = r.drain(packet{h: record.Header{Type: tc.typ}})
			}
			if !errors.Is(err, tc.want) || errors.Is(err, ErrTruncated) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want == ErrAssociationRestart && c.Stats().RestartAborts != 1 {
				t.Fatal(c.Stats())
			}
		})
	}
}

type finalRestart struct{ *pipe }

func (p finalRestart) CloseWithTimeout(d time.Duration) error {
	p.gen.Add(1)
	return p.pipe.CloseWithTimeout(d)
}

func TestFinalRestart(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, p, _ := pair(t, a, b)
	c.raw = finalRestart{p}
	connect(t, c, s)
	must(t, c.enqueue(Message{Payload: []byte("discard")}))
	if err := c.Close(); !errors.Is(err, ErrAssociationRestart) || c.Stats().RestartAborts != 1 {
		t.Fatal(err, c.Stats())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.queue) != 0 || c.queued != 0 {
		t.Fatal("stale plaintext")
	}
}

func TestPumpOutcome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		end     frame
		missing bool
		want    error
	}{
		{"orderly", frame{err: io.EOF}, false, nil},
		{"failure", notice(sctp.EventAssocChange, uint16(sctp.AssocCommLost)), false, ErrTruncated},
		{"reset", frame{err: syscall.ECONNRESET}, false, syscall.ECONNRESET},
		{"status", frame{err: errors.Join(sctp.ErrDrainUncertain, syscall.EIO)}, false, syscall.EIO},
		{"missing", frame{err: io.EOF}, true, ErrTruncated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, p, q := pair(t, a, b)
			q.hook = func(f frame) bool {
				if f.b[0] != record.Alert {
					return false
				}
				if !tc.missing {
					p.input <- f
				}
				p.input <- tc.end
				return true
			}
			connect(t, c, s)
			if err := c.Close(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if p.waits.Load() != 2 {
				t.Fatalf("sender-dry waits including CCS = %d", p.waits.Load())
			}
		})
	}
}

type dryFailure struct {
	*pipe
	cause error
}

func (d dryFailure) BeginSendBarrier(ctx context.Context) (sendBarrier, error) {
	_, err := d.pipe.BeginSendBarrier(ctx)
	return d, err
}
func (d dryFailure) WaitSenderDry(ctx context.Context) error {
	if d.active.Load() == 1 {
		return d.cause
	}
	return d.pipe.WaitSenderDry(ctx)
}

func TestMandatoryDryFailure(t *testing.T) {
	for _, cause := range []error{syscall.ESHUTDOWN, sctp.ErrDrainUncertain, errors.Join(sctp.ErrDrainUncertain, syscall.EIO)} {
		a, b := configs(t, false, false)
		c, s, p, _ := pair(t, a, b)
		c.raw = dryFailure{p, cause}
		connect(t, c, s)
		if err := c.Close(); !errors.Is(err, cause) {
			t.Fatal(err)
		}
	}
}

func TestSmallShutdownQueue(t *testing.T) {
	a, b := configs(t, false, false)
	a.Limits.MaxPendingMessages = 1
	b.Limits.MaxPendingMessages = 1
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	must(t, c.WriteMessage(t.Context(), Message{Payload: []byte("last"), PPID: 47}))
	must(t, c.Close())
	m, err := s.ReadMessage(t.Context())
	must(t, err)
	if string(m.Payload) != "last" {
		t.Fatal(m)
	}
	must(t, s.Close())
}

func TestPendingCapacity(t *testing.T) {
	a, b := configs(t, false, false)
	a.Limits.MaxPendingMessages = 4097
	c, _, _, _ := pair(t, a, b)
	for i := range 4097 {
		if !c.post(packet{h: record.Header{Type: record.ApplicationData}}) {
			t.Fatal(i)
		}
	}
	if c.post(packet{h: record.Header{Type: record.ApplicationData}}) {
		t.Fatal("exceeded configured pending limit")
	}
}

// Cancel the first waiter at the first context check after its wakeup.
type cancelOnWake struct {
	context.Context
	cancel  context.CancelFunc
	checked bool
}

func (c *cancelOnWake) Err() error {
	if c.checked {
		c.cancel()
	}
	c.checked = true
	return c.Context.Err()
}

func TestCanceledReaderBroadcast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := configs(t, false, false)
		c, _, _, _ := pair(t, a, b)
		c.state.Store(&ConnectionState{HandshakeComplete: true})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := make(chan error, 1)
		go func() { _, err := c.ReadMessage(&cancelOnWake{ctx, cancel, false}); first <- err }()
		synctest.Wait()
		second := make(chan Message, 1)
		go func() { m, _ := c.ReadMessage(t.Context()); second <- m }()
		synctest.Wait()
		must(t, c.enqueue(Message{Payload: []byte("ready")}))
		synctest.Wait()
		if !errors.Is(<-first, context.Canceled) {
			t.Fatal("first reader consumed data")
		}
		select {
		case m := <-second:
			if string(m.Payload) != "ready" {
				t.Fatal(m)
			}
		default:
			t.Fatal("second reader stranded")
		}
	})
}

// Inject the terminal read only after the dispatcher crossed the authenticated
// close boundary. A result queued behind that boundary must still reach Close.
type lateEnd struct {
	*pipe
	end                frame
	startErr, closeErr error
}

func (p lateEnd) Shutdown() error {
	p.input <- p.end
	return p.startErr
}
func (p lateEnd) CloseWithTimeout(d time.Duration) error {
	return errors.Join(p.pipe.CloseWithTimeout(d), p.closeErr)
}

type passivePeer struct{ *pipe }

func (passivePeer) Shutdown() error { return nil }

func TestLateShutdownResult(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		end                      frame
		startErr, closeErr, want error
	}{
		{"peer-shutdown", frame{err: io.EOF}, syscall.ESHUTDOWN, nil, nil},
		{"joined-failure", frame{err: io.EOF}, errors.Join(syscall.ESHUTDOWN, syscall.EIO), nil, syscall.EIO},
		{"abort", frame{err: syscall.ECONNRESET}, syscall.ESHUTDOWN, nil, syscall.ECONNRESET},
		{"lost", notice(sctp.EventAssocChange, uint16(sctp.AssocCommLost)), nil, nil, ErrTruncated},
		{"restart", notice(sctp.EventAssocChange, uint16(sctp.AssocRestart)), nil, nil, ErrAssociationRestart},
		{"status", frame{err: io.EOF}, nil, errors.Join(sctp.ErrDrainUncertain, syscall.EIO), syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, x, y := pair(t, a, b)
			c.raw = lateEnd{x, tc.end, tc.startErr, tc.closeErr}
			// Do not deliver a second EOF from the fake peer before the scripted end.
			s.raw = passivePeer{y}
			connect(t, c, s)
			if err := c.Close(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestOneMessageCloseBatch(t *testing.T) {
	a, b := configs(t, false, false)
	a.Limits.MaxPendingMessages = 1
	c, _, p, _ := pair(t, a, b)
	// A complete peer flight and immediate shutdown can already be queued
	// by the time the pump sees CCS. No application slots are occupied.
	for _, typ := range []uint8{record.Handshake, record.Alert} {
		h := record.Header{Type: typ, Epoch: 1, Version: VersionDTLS12, Length: 26}
		raw, err := h.Marshal(make([]byte, h.Length))
		must(t, err)
		p.input <- frame{b: raw, info: sctp.MsgInfo{HasRcv: true}}
	}
	r := receiver{c: c}
	batch, err := r.drain(packet{h: record.Header{Type: record.ChangeCipherSpec}})
	must(t, err)
	if len(batch) != 2 {
		t.Fatal(len(batch))
	}
}
