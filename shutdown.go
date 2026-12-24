// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

func (c *Conn) dispatch(f *hs.Flight) {
	draining := false
	request, err := record.NewReassembler(c.cfg.Limits.reassembly())
	if err != nil {
		c.fail(err)
		return
	}
	for {
		p, err := c.next(context.Background())
		if err != nil {
			c.fail(err)
			return
		}
		m, err := c.open(p)
		if err != nil {
			c.fail(err)
			return
		}
		switch p.h.Type {
		case record.ApplicationData:
			err = c.enqueue(m)
		case record.Alert:
			var alert hs.Alert
			alert, err = hs.ParseAlert(m.Payload)
			if err == nil {
				switch {
				case alert.Level == hs.Fatal:
					err = &AlertError{true, alert.Level, alert.Description}
				case alert.Description == hs.CloseNotify && !draining:
					draining = true
					c.peerClosing.Store(true)
				case alert.Description == hs.UserCanceled, alert.Description == hs.NoRenegotiation:
					// A user_canceled warning can precede close_notify.
					// Keep reading until the RFC 6083 §4.9 drain completes
					// (historical RFC 5246 §7.2.2, see also RFC 9846 §6.1).
				default:
					err = ErrUnexpectedMessage
				}
			}
		case record.Handshake:
			err = c.decline(f, request, m.Payload)
		default:
			err = ErrUnexpectedMessage
		}
		if err != nil {
			c.fail(err)
			return
		}
		if draining && p.boundary {
			close(c.peerClosed)
			c.startClose(context.Background())
			return
		}
	}
}

// Each renegotiation attempt starts a new message sequence (historical
// RFC 6347 §§4.2.2–3). Decline it only once the request is complete.
func (c *Conn) decline(f *hs.Flight, request *record.Reassembler, p []byte) error {
	parts, err := record.ParseFragments(p)
	if err != nil {
		return ErrMalformedRecord
	}
	from := hs.Client
	if c.client {
		from = hs.Server
	}
	for _, part := range parts {
		a, err := f.PostHandshake(from, part.Type)
		if err != nil || c.client && part.Length != 0 {
			return ErrUnexpectedMessage
		}
		c.stats.fragments.Add(1)
		ok, err := request.AddRequest(part)
		if err != nil {
			return ErrMalformedRecord
		}
		if !ok || c.closing.Load() != nil {
			continue
		}
		err = c.alert(a)
		switch {
		case errors.Is(err, ErrKeyExhausted):
			c.startClose(context.Background())
		case errors.Is(err, net.ErrClosed) && c.closing.Load() != nil:
			continue
		case err != nil:
			return err
		}
	}
	return nil
}

func (c *Conn) alert(a hs.Alert) error {
	p, err := a.Marshal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), min(c.cfg.ShutdownTimeout, time.Second))
	defer cancel()
	if err = c.lock(ctx); err != nil {
		return err
	}
	defer c.unlock()
	if c.closing.Load() != nil {
		return net.ErrClosed
	}
	return c.control(ctx, record.Alert, p)
}

func (c *Conn) fail(err error) {
	c.failContext(c.lifetime, err)
}

func (c *Conn) failContext(parent context.Context, err error) {
	if c.terminal.Load() != nil {
		return
	}
	c.stats.protocol.Add(1)
	var remote *AlertError
	// Fence new and queued application writes before waiting for the
	// current writer. A concurrent graceful close already owns this fence.
	if c.closing.CompareAndSwap(nil, &result{err}) && !errors.As(err, &remote) && !errors.Is(err, ErrTruncated) &&
		!errors.Is(err, ErrAssociationRestart) && !errors.Is(err, context.Canceled) &&
		!errors.Is(err, context.DeadlineExceeded) {
		code := uint8(hs.HandshakeFailure)
		switch {
		case errors.Is(err, hs.ErrProtocolVersion):
			code = hs.ProtocolVersion
		case errors.Is(err, ErrUnsupportedExtension):
			code = hs.UnsupportedExtension
		case errors.Is(err, cipher.ErrAuthentication):
			code = hs.BadRecordMAC
		case errors.Is(err, cipher.ErrSignature):
			code = hs.DecryptError
		case errors.Is(err, ErrMalformedRecord) || errors.Is(err, hs.ErrDecode):
			code = hs.DecodeError
		case errors.Is(err, ErrUnexpectedMessage) || errors.Is(err, hs.ErrSequence):
			code = hs.UnexpectedMessage
		case errors.Is(err, ErrMessageTooLarge):
			code = hs.RecordOverflow
		case errors.As(err, new(x509.UnknownAuthorityError)):
			code = hs.UnknownCA
		case errors.As(err, new(x509.CertificateInvalidError)), errors.As(err, new(x509.HostnameError)):
			code = hs.BadCertificate
		}
		ctx, cancel := context.WithTimeout(parent, min(c.cfg.ShutdownTimeout, time.Second))
		defer cancel()
		if c.lock(ctx) == nil {
			defer c.unlock() // Retain ownership through terminate, even on send failure.
			c.sendFatal(ctx, code)
		}
	}
	_ = c.terminate(err)
}

// RFC 6458 §6.1.9. Subscribe after queuing the alert so even an
// already dry sender produces a notification. A stale event from an
// adopted socket cannot prove delivery, so verify under the barrier.
func (c *Conn) sendFatal(ctx context.Context, code uint8) {
	b, err := c.barrier(ctx)
	if err != nil {
		return
	}
	defer func() { _ = b.Release() }()
	raw, err := c.seal(record.Alert, []byte{hs.Fatal, code})
	if err != nil {
		return
	}
	if _, err = b.SendControl(ctx, raw); err != nil {
		return
	}
	if t, ok := c.raw.(interface{ subscribeSenderDry() error }); ok && t.subscribeSenderDry() == nil {
		select {
		case <-c.senderDry:
		case <-c.incoming.done: // The pump can no longer deliver notifications.
		case <-c.done:
			return
		case <-ctx.Done():
			return
		}
	}
	_ = b.WaitSenderDry(ctx)
}

func (c *Conn) Close() error { return c.CloseContext(context.Background()) }
func (c *Conn) CloseContext(ctx context.Context) error {
	if !c.state.Load().HandshakeComplete && c.terminal.Load() == nil {
		return c.Abort()
	}
	if c.terminal.Load() == nil {
		c.startClose(ctx)
	}
	select {
	case <-c.done:
		return c.terminal.Load().err
	case <-ctx.Done():
		_ = c.terminate(ctx.Err())
		return c.terminal.Load().err
	}
}

func (c *Conn) startClose(parent context.Context) {
	if !c.closing.CompareAndSwap(nil, &result{net.ErrClosed}) {
		return
	}
	c.emit(Event{Kind: EventClosing})
	go func() {
		ctx, cancel := context.WithTimeout(parent, c.cfg.ShutdownTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = c.terminate(ctx.Err()) })
		defer stop()
		err := c.shutdown(ctx)
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		_ = c.terminate(err)
	}()
}

// RFC 6083 §4.9. Wait for sender-dry before close_notify, then exchange alerts.
func (c *Conn) shutdown(ctx context.Context) error {
	if err := c.lock(ctx); err != nil {
		return err
	}
	err := c.notify(ctx)
	c.unlock()
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.check(nil)
	case <-c.peerClosed:
	}
	if err := c.check(nil); err != nil {
		return err
	}
	// RFC 9260 §9.2. Start graceful shutdown without closing the reader.
	// CloseWithTimeout alone can also return nil after a forced abort.
	if err := c.check(c.raw.Shutdown()); err != nil {
		// A peer may already have initiated shutdown. Only a standalone
		// ESHUTDOWN permits waiting for EOF. Never discard joined failures.
		cause := err
		for errors.Unwrap(cause) != nil {
			cause = errors.Unwrap(cause)
		}
		if cause != syscall.ESHUTDOWN {
			return err
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.check(nil)
	case <-c.incoming.done:
	}
	if err := c.incoming.outcome(); err != nil {
		return c.check(err)
	}
	end, _ := ctx.Deadline()
	remaining := time.Until(end)
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	// The transport can observe a restart during final descriptor release.
	return c.check(c.raw.CloseWithTimeout(remaining))
}

func (c *Conn) notify(ctx context.Context) (err error) {
	b, err := c.barrier(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.Release()) }()
	if err = b.WaitSenderDry(ctx); err != nil {
		return err
	}
	p, err := (hs.Alert{Level: hs.Warning, Description: hs.CloseNotify}).Marshal()
	if err != nil {
		return err
	}
	raw, err := c.seal(record.Alert, p)
	if err != nil {
		return err
	}
	_, err = b.SendControl(ctx, raw)
	return err
}
