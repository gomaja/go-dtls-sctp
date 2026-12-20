// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package dtlssctp

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/gomaja/go-sctp"
)

// Listener accepts fresh associations. Dispatch HandshakeContext in a
// bounded worker pool before exposing the connection to applications.
type Listener struct {
	raw    *sctp.Listener
	cfg    Config
	accept chan struct{}
}

func (l *Listener) Addr() net.Addr {
	if l == nil || l.raw == nil {
		return nil
	}
	return l.raw.Addr()
}

func (l *Listener) Accept() (*Conn, error) { return l.AcceptContext(context.Background()) }
func (l *Listener) Close() error           { return l.raw.Close() }

// AcceptContext serializes deadline ownership, including cancellation cleanup.
func (l *Listener) AcceptContext(ctx context.Context) (*Conn, error) {
	select {
	case l.accept <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-l.accept }()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stopped := make(chan struct{})
		stop := context.AfterFunc(ctx, func() { _ = l.raw.SetDeadline(time.Now()); close(stopped) })
		raw, err := l.raw.AcceptSCTP()
		if !stop() {
			<-stopped
			_ = l.raw.SetDeadline(time.Time{})
		}
		if ctx.Err() != nil {
			if raw != nil {
				_ = raw.Abort()
			}
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		c, err := admit(linuxTransport{raw}, l.cfg, false)
		if err != nil {
			_ = raw.Abort()
			if errors.Is(err, ErrInvalidConfig) {
				return nil, err
			}
			continue
		}
		return c, nil
	}
}
