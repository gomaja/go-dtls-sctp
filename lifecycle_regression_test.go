// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func TestFatalAlertFencesWriters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := configs(t, false, false)
		c, s, p, _ := pair(t, a, b)
		entered, release := make(chan struct{}), make(chan struct{})
		var writes atomic.Int32
		p.hook = func(f frame) bool {
			switch f.b[0] {
			case record.Alert:
				close(entered)
				<-release
				return true
			case record.ApplicationData:
				writes.Add(1)
			}
			return false
		}
		connect(t, c, s)
		// Queue a writer on each side of the failure transition.
		must(t, c.lock(t.Context()))
		results := make(chan error, 2)
		write := func() { results <- c.WriteMessage(t.Context(), Message{PPID: 47}) }
		go write()
		synctest.Wait()
		go c.fail(ErrMalformedRecord)
		synctest.Wait()
		c.unlock()
		<-entered
		go write()
		synctest.Wait()
		blocked := len(results) != 2
		close(release)
		<-c.done
		for range 2 {
			if err := <-results; !errors.Is(err, ErrMalformedRecord) {
				t.Errorf("writer returned %v", err)
			}
		}
		if blocked || writes.Load() != 0 || !errors.Is(c.check(nil), ErrMalformedRecord) {
			t.Fatalf("blocked during alert = %v, writes = %d, terminal = %v", blocked, writes.Load(), c.check(nil))
		}
	})
}

func TestFirstReadAfterGracefulHandshake(t *testing.T) {
	for _, queued := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, _, _, _ := pair(t, a, b)
			// Hold ready until termination so this first reader necessarily
			// observes the closed connection on leaving HandshakeContext.
			c.start.Do(func() {})
			handshake := make(chan error, 1)
			go func() { handshake <- c.HandshakeContext(t.Context()) }()
			result := make(chan error, 1)
			go func() {
				m, err := c.ReadMessage(t.Context())
				if err == nil && string(m.Payload) != "last" {
					err = ErrUnexpectedMessage
				}
				result <- err
			}()
			synctest.Wait()
			c.state.Store(&ConnectionState{HandshakeComplete: true})
			if queued {
				must(t, c.enqueue(Message{Payload: []byte("last")}))
			}
			must(t, c.terminate(nil))
			close(c.ready)
			must(t, <-handshake)
			must(t, c.HandshakeContext(t.Context()))
			err := <-result
			if queued && err != nil || !queued && err != io.EOF {
				t.Fatalf("queued = %v, first read = %v", queued, err)
			}
			if _, err = c.ReadMessage(t.Context()); err != io.EOF {
				t.Fatal(err)
			}
		})
	}
}

func TestAbortCancelsCertificateCallback(t *testing.T) {
	a, b := configs(t, false, false)
	entered, exited := make(chan struct{}), make(chan error, 1)
	a.GetClientCertificateContext = func(ctx context.Context, _ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		close(entered)
		<-ctx.Done()
		exited <- ctx.Err()
		return nil, ctx.Err()
	}
	c, s, _, _ := pair(t, a, b)
	client, server := make(chan error, 1), make(chan error, 1)
	go func() { server <- s.HandshakeContext(t.Context()) }()
	go func() { client <- c.HandshakeContext(t.Context()) }()
	select {
	case <-entered:
	case err := <-client:
		t.Fatalf("handshake ended before callback: %v", err)
	}
	must(t, c.Abort())
	select {
	case err := <-exited:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("callback still running after Abort")
	}
	if !errors.Is(<-client, net.ErrClosed) || <-server == nil {
		t.Fatal("unexpected handshake outcome")
	}
}

type failedRollover struct {
	*pipe
	retire   bool
	cause    error
	afterCCS atomic.Int32
	ccs      atomic.Bool
}

func (p *failedRollover) BeginSendBarrier(ctx context.Context) (sendBarrier, error) {
	_, err := p.pipe.BeginSendBarrier(ctx)
	return p, err
}

func (p *failedRollover) SetActiveAuthKey(id uint16) error {
	if !p.retire {
		return p.cause
	}
	return p.pipe.SetActiveAuthKey(id)
}

func (p *failedRollover) DeactivateAuthKey(uint16) error { return p.cause }

func (p *failedRollover) SendMsgContext(ctx context.Context, b []byte, o sctp.SendOptions) (int, error) {
	// Count attempts before the transport can reject a mismatched key.
	if p.ccs.Load() {
		p.afterCCS.Add(1)
	}
	n, err := p.pipe.SendMsgContext(ctx, b, o)
	if b[0] == record.ChangeCipherSpec && n == len(b) {
		p.ccs.Store(true)
	}
	return n, err
}

func TestAbortAfterCommittedCCS(t *testing.T) {
	for _, stage := range []string{"activate", "retire"} {
		t.Run(stage, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, _, y := pair(t, a, b)
			p := &failedRollover{pipe: y, retire: stage == "retire", cause: errors.New(stage)}
			s.raw = p
			client := make(chan error, 1)
			go func() { client <- c.HandshakeContext(t.Context()) }()
			if err := s.HandshakeContext(t.Context()); !errors.Is(err, p.cause) {
				t.Fatalf("server: %v", err)
			}
			if got := s.Stats().ProtocolErrors; got != 1 {
				t.Fatalf("protocol errors = %d, want 1", got)
			}
			if err := <-client; err == nil || !p.aborted.Load() || !p.ccs.Load() || p.reserved.Load() || p.afterCCS.Load() != 0 {
				t.Fatalf("client: %v, abort=%v, CCS=%v, barrier=%v, sends after CCS=%d", err, p.aborted.Load(), p.ccs.Load(), p.reserved.Load(), p.afterCCS.Load())
			}
		})
	}
}

func TestFatalAlertDryTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := configs(t, false, false)
		c, _, p, peer := pair(t, a, b)
		p.gate = make(chan struct{})
		start := time.Now()
		c.fail(ErrMalformedRecord)
		if elapsed := time.Since(start); elapsed != time.Second || len(peer.input) != 1 || p.reserved.Load() || !p.aborted.Load() || !errors.Is(c.check(nil), ErrMalformedRecord) {
			t.Fatalf("elapsed=%v queued=%d reserved=%v aborted=%v cause=%v", elapsed, len(peer.input), p.reserved.Load(), p.aborted.Load(), c.check(nil))
		}
	})
}

type dryEventPipe struct{ *pipe }

func (dryEventPipe) subscribeSenderDry() error { return nil }

func TestFatalAlertWaitsForNotificationAndDryQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := configs(t, false, false)
		c, _, p, peer := pair(t, a, b)
		c.raw = dryEventPipe{p}
		p.gate = make(chan struct{})
		go c.pump()
		go c.fail(ErrMalformedRecord)
		synctest.Wait()
		if len(peer.input) != 1 || p.waits.Load() != 0 || !p.reserved.Load() || p.aborted.Load() {
			t.Fatal("sender did not hold the queued alert for the dry event")
		}
		// An old notification alone cannot release the writer.
		p.input <- notice(sctp.EventSenderDry, 0)
		synctest.Wait()
		if p.waits.Load() != 1 || !p.reserved.Load() || p.aborted.Load() {
			t.Fatal("sender did not verify the backlog under the barrier")
		}
		if err := c.WriteMessage(t.Context(), Message{}); !errors.Is(err, ErrMalformedRecord) {
			t.Fatalf("write while draining: %v", err)
		}
		close(p.gate)
		synctest.Wait()
		if !p.aborted.Load() || p.reserved.Load() || !errors.Is(c.check(nil), ErrMalformedRecord) {
			t.Fatal("sender did not abort after the queue drained")
		}
	})
}
