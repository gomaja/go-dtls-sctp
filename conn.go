// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

type result struct{ err error }

// Conn owns one association. Methods may be used concurrently.
type Conn struct {
	raw            sctpTransport
	cfg            Config
	client, pr     bool
	generation     uint64
	keys           *auth.State
	state          atomic.Pointer[ConnectionState]
	stats          counters
	events         chan Event
	lifetime       context.Context
	cancelLifetime context.CancelFunc

	start                   sync.Once
	ready, done, peerClosed chan struct{}
	senderDry               chan struct{}
	terminal                atomic.Pointer[result]
	closing                 atomic.Pointer[result] // writer fence and pending failure cause
	peerClosing             atomic.Bool
	incoming                inbox

	// The handshake owns both epochs until it publishes ready. Afterwards
	// only the dispatcher decrypts, and write serializes all record reservations.
	writer   *record.Writer
	tx, rx   atomic.Pointer[cipher.RecordAEAD]
	write    chan struct{}
	received [2]uint64

	mu        sync.Mutex
	queue     []Message
	queued    int
	available chan struct{}
}

func (c *Conn) LocalAddr() net.Addr                    { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr                   { return c.raw.RemoteAddr() }
func (c *Conn) LocalAddrs() ([]netip.AddrPort, error)  { return c.raw.LocalAddrs() }
func (c *Conn) RemoteAddrs() ([]netip.AddrPort, error) { return c.raw.RemoteAddrs() }

// Abort and restart must never wait for the writer (RFC 6083 §4.2).
func (c *Conn) terminate(err error) error {
	if !c.terminal.CompareAndSwap(nil, &result{err}) {
		return nil
	}
	if errors.Is(err, ErrAssociationRestart) {
		c.stats.restarts.Add(1)
		c.emit(Event{Kind: EventRestart, Err: ErrAssociationRestart})
	}
	c.emit(Event{Kind: EventClosed})
	c.cancelLifetime()
	c.tx.Store(nil)
	c.rx.Store(nil)
	if err == nil {
		close(c.done)
		return nil
	}
	c.incoming.mu.Lock()
	c.incoming.packets = nil
	c.incoming.used = occupancy{}
	c.incoming.mu.Unlock()
	c.mu.Lock()
	c.queue = nil
	c.queued = 0
	c.mu.Unlock()
	close(c.done)
	return c.raw.Abort()
}

// Abort discards pending messages and terminates the association immediately.
func (c *Conn) Abort() error { return c.terminate(net.ErrClosed) }
func (c *Conn) check(err error) error {
	if errors.Is(err, sctp.ErrAssociationRestarted) || errors.Is(err, ErrAssociationRestart) || c.raw.RestartGeneration() != c.generation {
		_ = c.terminate(ErrAssociationRestart)
	}
	if r := c.terminal.Load(); r != nil {
		if r.err != nil {
			return r.err
		}
		return net.ErrClosed
	}
	return err
}

func (c *Conn) lock(ctx context.Context) error {
	select {
	case c.write <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.check(nil)
	}
}

func (c *Conn) unlock() { <-c.write }

func (c *Conn) seal(typ uint8, p []byte) ([]byte, error) {
	if err := c.check(nil); err != nil {
		return nil, err
	}
	a := c.tx.Load()
	size := len(p)
	if a != nil {
		size += cipher.Overhead
	}
	var h record.Header
	var err error
	if typ == record.Alert && len(p) == 2 && p[0] == hs.Warning && p[1] == hs.CloseNotify {
		h, err = c.writer.ReserveClose(size)
	} else {
		h, err = c.writer.Reserve(typ, size)
	}
	if err != nil {
		return nil, ErrKeyExhausted
	}
	if h.Epoch != 0 && a == nil {
		return nil, c.check(ErrKeyExhausted)
	}
	if a == nil {
		return h.Marshal(p)
	}
	buf, err := h.Buffer()
	if err != nil {
		return nil, err
	}
	return a.Seal(buf, h.Epoch, h.Sequence, typ, h.Version, p)
}

func (c *Conn) send(ctx context.Context, typ uint8, m Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := c.seal(typ, m.Payload)
	if err != nil {
		return err
	}
	if err = c.check(nil); err != nil {
		return err
	}
	n, err := c.raw.SendMsgContext(ctx, b, c.options(m))
	return c.sent(n, err, b, m.Stream)
}

func (c *Conn) control(ctx context.Context, typ uint8, p []byte) error {
	return c.send(ctx, typ, Message{Payload: p, PPID: c.cfg.ControlPPID})
}

func (c *Conn) writeClosed() error {
	if r := c.closing.Load(); r != nil {
		return c.check(r.err)
	}
	if c.peerClosing.Load() {
		return c.check(net.ErrClosed)
	}
	return nil
}

// WriteMessage sends one reliable SCTP message using the indicated metadata.
func (c *Conn) WriteMessage(ctx context.Context, m Message) error {
	if len(m.Payload) > MaxPlaintext {
		return ErrMessageTooLarge
	}
	if err := c.check(nil); err != nil {
		return err
	}
	if m.Stream >= c.state.Load().OutStreams {
		return ErrInvalidStream
	}
	if err := c.writeClosed(); err != nil {
		return err
	}
	if err := c.HandshakeContext(ctx); err != nil {
		return err
	}
	if err := c.lock(ctx); err != nil {
		return err
	}
	defer c.unlock()
	if err := c.writeClosed(); err != nil {
		return err
	}
	if err := c.send(ctx, record.ApplicationData, m); err != nil {
		return &OpError{"write", "OPEN", err}
	}
	c.stats.out.Add(uint64(len(m.Payload)))
	return nil
}

func (c *Conn) enqueue(m Message) error {
	if err := c.check(nil); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.terminal.Load(); r != nil {
		return net.ErrClosed
	}
	l := c.cfg.Limits
	if len(c.queue) >= l.MaxPendingMessages {
		return limit("pending messages", l.MaxPendingMessages, len(c.queue)+1)
	}
	if len(m.Payload) > l.MaxPendingBytes-c.queued {
		return limit("pending bytes", l.MaxPendingBytes, c.queued+len(m.Payload))
	}
	c.queue = append(c.queue, m)
	c.queued += len(m.Payload)
	c.stats.in.Add(uint64(len(m.Payload)))
	if len(c.queue) == 1 {
		close(c.available)
	}
	return nil
}

// ReadMessage waits for one complete authenticated message. It returns io.EOF
// only after a graceful close and delivery of all queued plaintext.
func (c *Conn) ReadMessage(ctx context.Context) (Message, error) {
	if !c.state.Load().HandshakeComplete {
		if err := c.HandshakeContext(ctx); err != nil {
			return Message{}, err
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return Message{}, err
		}
		c.mu.Lock()
		if len(c.queue) != 0 {
			m := c.queue[0]
			c.queue[0] = Message{}
			c.queue = c.queue[1:]
			c.queued -= len(m.Payload)
			if len(c.queue) == 0 {
				c.available = make(chan struct{})
			}
			c.mu.Unlock()
			if err := c.check(nil); err != nil && !c.graceful() {
				return Message{}, err
			}
			return m, nil
		}
		available := c.available
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return Message{}, ctx.Err()
		case <-available:
		case <-c.done:
			if !c.graceful() {
				return Message{}, c.check(nil)
			}
			c.mu.Lock()
			empty := len(c.queue) == 0
			c.mu.Unlock()
			if empty {
				return Message{}, io.EOF
			}
		}
	}
}

func (c *Conn) graceful() bool { r := c.terminal.Load(); return r != nil && r.err == nil }
