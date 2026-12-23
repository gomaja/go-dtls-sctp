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

	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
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
				err = r.drain(packet{h: record.Header{Type: tc.typ}})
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
	err := r.drain(packet{h: record.Header{Type: record.ChangeCipherSpec}})
	must(t, err)
	if len(c.incoming.packets) != 3 {
		t.Fatal(len(c.incoming.packets))
	}
}

func TestPartialDrainAcrossEAGAIN(t *testing.T) {
	for _, typ := range []uint8{record.Alert, record.ChangeCipherSpec} {
		synctest.Test(t, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, _, p, _ := pair(t, a, b)
			h := record.Header{Type: record.ApplicationData, Epoch: 1, Version: VersionDTLS12, Length: 24}
			raw, err := h.Marshal(make([]byte, h.Length))
			must(t, err)
			info := sctp.MsgInfo{HasRcv: true, Rcv: sctp.RcvInfo{Stream: 1, PPID: 0x12345678}}
			p.input <- frame{b: raw[:7], info: info, more: true}
			r := receiver{c: c}
			done := make(chan struct{})
			go func() {
				err = r.drain(packet{h: record.Header{Type: typ}})
				close(done)
			}()
			synctest.Wait()
			select {
			case <-done:
				t.Fatalf("type %d published a boundary before EOR: %v", typ, err)
			default:
			}
			p.input <- notice(sctp.EventAssocChange, uint16(sctp.AssocCommUp))
			p.input <- frame{b: raw[7:], info: info}
			<-done
			must(t, err)
			batch := c.incoming.packets
			if len(batch) != 2 || batch[0].boundary || !batch[1].boundary || batch[1].h != h || batch[1].msg.PPID != info.Rcv.PPID || r.used != 0 {
				t.Fatalf("type %d: incomplete drain %+v", typ, batch)
			}
		})
	}
}

func TestPartialDrainDeadline(t *testing.T) {
	for _, typ := range []uint8{record.Alert, record.ChangeCipherSpec} {
		synctest.Test(t, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, _, p, _ := pair(t, a, b)
			p.input <- frame{b: []byte{record.ApplicationData}, info: sctp.MsgInfo{HasRcv: true}, more: true}
			r := receiver{c: c}
			want := a.ShutdownTimeout
			if typ == record.ChangeCipherSpec {
				want = a.HandshakeTimeout
			}
			start := time.Now()
			err := r.drain(packet{h: record.Header{Type: typ}})
			if !p.aborted.Load() {
				t.Fatal("drain left the association open")
			}
			if _, readErr := c.ReadMessage(t.Context()); !errors.Is(readErr, ErrTruncated) || errors.Is(readErr, context.DeadlineExceeded) {
				t.Fatalf("read after drain timeout: %v", readErr)
			}
			if !errors.Is(err, ErrTruncated) || errors.Is(err, context.DeadlineExceeded) || time.Since(start) != want {
				t.Fatalf("type %d: %v after %v, want deadline at %v", typ, err, time.Since(start), want)
			}
		})
	}
}

func TestSenderDryEventRequiresSuccess(t *testing.T) {
	for _, mode := range []string{"success", "failure", "restart"} {
		t.Run(mode, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, _, p, _ := pair(t, a, b)
			c.events = make(chan Event, 8)
			p.active.Store(1)
			var cause error
			if mode == "failure" {
				cause = sctp.ErrDrainUncertain
			}
			if mode == "restart" {
				p.gen.Add(1)
			}
			bar := barrier{dryFailure{p, cause}, c}
			err := bar.WaitSenderDry(t.Context())
			if (err == nil) != (mode == "success") {
				t.Fatal(err)
			}
			var dry int
			for len(c.events) > 0 {
				if (<-c.events).Kind == EventSenderDry {
					dry++
				}
			}
			if dry > 1 || (dry == 1) != (mode == "success") {
				t.Fatalf("got %d sender-dry events", dry)
			}
		})
	}
}

// Deliver stream zero ahead of a message already in flight on stream one.
// Queue the split message before the pump starts draining the peer alert.
type reorderedClose struct {
	*pipe
	data chan frame
}

func (p reorderedClose) RecvMsg(b []byte) (int, sctp.MsgInfo, error) {
	n, info, err := p.pipe.RecvMsg(b)
	if n > 0 && b[0] == record.Alert && len(p.data) > 0 {
		f := <-p.data
		p.input <- frame{b: f.b[:7], info: f.info, more: true}
		p.input <- frame{err: syscall.EAGAIN}
		p.input <- frame{b: f.b[7:], info: f.info}
	}
	return n, info, err
}

func TestCloseDeliversPartialPlaintextBeforeEOF(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, x, y := pair(t, a, b)
	p := reorderedClose{y, make(chan frame, 1)}
	s.raw = p
	x.hook = func(f frame) bool {
		if f.b[0] != record.ApplicationData {
			return false
		}
		p.data <- f
		return true
	}
	connect(t, c, s)
	must(t, c.WriteMessage(t.Context(), Message{Payload: []byte("last"), Stream: 1, PPID: 0x89abcdef}))
	must(t, c.Close())
	must(t, s.Close())
	m, err := s.ReadMessage(t.Context())
	must(t, err)
	if string(m.Payload) != "last" || m.Stream != 1 || m.PPID != 0x89abcdef {
		t.Fatal(m)
	}
	if _, err = s.ReadMessage(t.Context()); err != io.EOF {
		t.Fatal(err)
	}
}

// Script the transport tail before the pump can start its first nonblocking read.
type alertTail struct {
	*pipe
	tail []frame
}

func (p alertTail) RecvMsg(b []byte) (int, sctp.MsgInfo, error) {
	n, info, err := p.pipe.RecvMsg(b)
	if n > 0 && b[0] == record.Alert {
		for _, f := range p.tail {
			p.input <- f
		}
	}
	return n, info, err
}

func TestFatalAlertBeforeDrainFailure(t *testing.T) {
	partial := frame{b: []byte{record.ApplicationData}, info: sctp.MsgInfo{HasRcv: true}, more: true}
	abort := frame{err: syscall.ECONNRESET}
	for _, tc := range []struct {
		name string
		tail []frame
	}{
		{"queued-abort", []frame{abort}},
		{"comm-lost", []frame{notice(sctp.EventAssocChange, uint16(sctp.AssocCommLost))}},
		{"partial-abort", []frame{partial, {err: syscall.EAGAIN}, abort}},
		{"partial-silence", []frame{partial}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := configs(t, false, false)
				c, s, _, y := pair(t, a, b)
				s.raw = alertTail{y, tc.tail}
				connect(t, c, s)
				start := time.Now()
				must(t, c.alert(hs.Alert{Level: hs.Fatal, Description: hs.DecodeError}))
				_, err := s.ReadMessage(t.Context())
				var alert *AlertError
				if !errors.As(err, &alert) || !alert.Remote || alert.Level != hs.Fatal || alert.Description != hs.DecodeError || time.Since(start) != 0 {
					t.Fatalf("received %v after %v", err, time.Since(start))
				}
				<-s.incoming.done
			})
		})
	}
}
