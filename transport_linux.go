// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package dtlssctp

import (
	"context"
	"net/netip"

	"github.com/gomaja/go-sctp"
)

type linuxTransport struct{ *sctp.Conn }

func (t linuxTransport) BeginSendBarrier(ctx context.Context) (sendBarrier, error) {
	b, err := t.Conn.BeginSendBarrier(ctx)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func addrPorts(a *sctp.Addr, err error) ([]netip.AddrPort, error) {
	if err != nil {
		return nil, err
	}
	out := make([]netip.AddrPort, len(a.IPs))
	for i, ip := range a.IPs {
		out[i] = netip.AddrPortFrom(ip, a.Port)
	}
	return out, nil
}

func (t linuxTransport) LocalAddrs() ([]netip.AddrPort, error)  { return addrPorts(t.Conn.LocalAddrs()) }
func (t linuxTransport) RemoteAddrs() ([]netip.AddrPort, error) { return addrPorts(t.PeerAddrs()) }

var notifications = []sctp.EventType{sctp.EventAssocChange, sctp.EventShutdown, sctp.EventPartialDelivery, sctp.EventAuthentication, sctp.EventSendFailed}

// RFC 4895 §§3.2–3.3 and 6.1. AUTH and the chunk lists must precede INIT.
func socketConfig(s sctp.Config) sctp.Config {
	s.Authentication = new(true)
	s.HMACIdentifiers = []sctp.HMACID{sctp.HMACSHA256, sctp.HMACSHA1}
	s.AuthChunks = []uint8{0, 0xc0}
	s.MessageInterleaving = false
	s.FragmentsDisabled = new(false)
	s.ReadBuffer, s.WriteBuffer = new(256<<10), new(256<<10)
	s.PartialDeliveryPoint = new(20000)
	s.DefaultPrInfo = &sctp.PrInfo{Policy: sctp.PRNone}
	s.DefaultSndInfo = &sctp.SndInfo{}
	s.Notifications = notifications
	return s
}

// DialContext returns a fully authenticated association.
func DialContext(ctx context.Context, network string, laddr, raddr *sctp.Addr, cfg *Config) (*Conn, error) {
	conf, err := normalize(cfg, true)
	if err != nil {
		return nil, err
	}
	socket := socketConfig(conf.SCTP)
	raw, err := socket.Dial(ctx, network, laddr, raddr)
	if err != nil {
		return nil, err
	}
	c, err := admit(linuxTransport{raw}, conf, true)
	if err != nil {
		_ = raw.Abort()
		return nil, err
	}
	if err = c.HandshakeContext(ctx); err != nil {
		_ = c.Abort()
		return nil, err
	}
	return c, nil
}

// Listen configures SCTP-AUTH before any association is negotiated.
func Listen(network string, laddr *sctp.Addr, cfg *Config) (*Listener, error) {
	conf, err := normalize(cfg, false)
	if err != nil {
		return nil, err
	}
	socket := socketConfig(conf.SCTP)
	raw, err := socket.Listen(network, laddr)
	if err != nil {
		return nil, err
	}
	return &Listener{raw: raw, cfg: conf, accept: make(chan struct{}, 1)}, nil
}

// Client takes ownership on success. The socket must be fresh, with no
// private keys, deadlines, notification handler or previous traffic.
func Client(raw *sctp.Conn, cfg *Config) (*Conn, error) { return adopt(raw, cfg, true) }

// Server has the same adoption requirements as Client.
func Server(raw *sctp.Conn, cfg *Config) (*Conn, error) { return adopt(raw, cfg, false) }
func adopt(raw *sctp.Conn, cfg *Config, client bool) (*Conn, error) {
	conf, err := normalize(cfg, client)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, ErrInvalidConfig
	}
	for _, event := range notifications {
		if err = raw.Subscribe(event, true); err != nil {
			return nil, err
		}
	}
	return admit(linuxTransport{raw}, conf, client)
}
