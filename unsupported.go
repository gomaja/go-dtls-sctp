// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package dtlssctp

import (
	"context"
	"net"

	"github.com/gomaja/go-sctp"
)

func DialContext(context.Context, string, *sctp.Addr, *sctp.Addr, *Config) (*Conn, error) {
	return nil, ErrUnsupportedPlatform
}

func Listen(string, *sctp.Addr, *Config) (*Listener, error)    { return nil, ErrUnsupportedPlatform }
func Client(*sctp.Conn, *Config) (*Conn, error)                { return nil, ErrUnsupportedPlatform }
func Server(*sctp.Conn, *Config) (*Conn, error)                { return nil, ErrUnsupportedPlatform }
func (*Listener) Accept() (*Conn, error)                       { return nil, ErrUnsupportedPlatform }
func (*Listener) AcceptContext(context.Context) (*Conn, error) { return nil, ErrUnsupportedPlatform }
func (*Listener) Close() error                                 { return ErrUnsupportedPlatform }

type Listener struct{}

func (*Listener) Addr() net.Addr { return nil }
