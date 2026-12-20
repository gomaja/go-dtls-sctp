// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"sync/atomic"
	"time"
)

// ConnectionState is a snapshot. Certificate objects are read-only.
// LocalNotAfter and PeerNotAfter are leaf expirations, zero if absent.
// ValidUntil is the earlier of the presented local chain expiry and the
// longest-lived verified peer path. Each path expires at its first expiry,
// including the trust anchor. Absent chains impose no limit.
type ConnectionState struct {
	HandshakeComplete                                               bool
	Version, CipherSuite                                            uint16
	Curve                                                           tls.CurveID
	ServerName                                                      string
	LocalNotAfter, PeerNotAfter, ValidUntil                         time.Time
	LocalCertPresented                                              bool
	PeerCertificates                                                []*x509.Certificate
	VerifiedChains                                                  [][]*x509.Certificate
	ExtendedMasterSecret, SecureRenegotiation, MutualAuthentication bool
	ReadEpoch, WriteEpoch                                           uint16
	ActiveAuthKeyID, PeerFinishedAuthKeyID                          uint16
	PeerFinishedAuthKnown                                           bool
	InteropPolicy                                                   InteropPolicy
	InStreams, OutStreams                                           uint16
	RestartGeneration                                               uint64
}

func (s ConnectionState) clone() ConnectionState {
	s.PeerCertificates = slices.Clone(s.PeerCertificates)
	s.VerifiedChains = slices.Clone(s.VerifiedChains)
	for i, v := range s.VerifiedChains {
		s.VerifiedChains[i] = slices.Clone(v)
	}
	return s
}

func (c *Conn) ConnectionState() ConnectionState { return c.state.Load().clone() }

// Stats is a point-in-time collection of per-connection counters. Plaintext
// totals count application bytes. BufferedMessages counts early records.
type Stats struct {
	RecordsSent, RecordsReceived                                  uint64
	PlaintextSent, PlaintextReceived                              uint64
	HandshakeFragments                                            uint64
	SenderDryWaits                                                uint64
	SenderDryDuration                                             time.Duration
	DrainedMessages, BufferedMessages                             uint64
	AuthKeySwitches, AuthCompatUsed, AuthKeyUnknown               uint64
	RestartAborts, DecryptFailures, ProtocolErrors, ObserverDrops uint64
}

type counters struct {
	sent, received, out, in, fragments atomic.Uint64
	waits, drained, buffered           atomic.Uint64
	switches, compat, unknown          atomic.Uint64
	restarts, decrypt, protocol, drops atomic.Uint64
	waitTime                           atomic.Int64
}

func (c *Conn) Stats() Stats {
	s := &c.stats
	return Stats{
		RecordsSent: s.sent.Load(), RecordsReceived: s.received.Load(),
		PlaintextSent: s.out.Load(), PlaintextReceived: s.in.Load(),
		HandshakeFragments: s.fragments.Load(),
		SenderDryWaits:     s.waits.Load(), SenderDryDuration: time.Duration(s.waitTime.Load()),
		DrainedMessages: s.drained.Load(), BufferedMessages: s.buffered.Load(),
		AuthKeySwitches: s.switches.Load(), AuthCompatUsed: s.compat.Load(), AuthKeyUnknown: s.unknown.Load(),
		RestartAborts: s.restarts.Load(), DecryptFailures: s.decrypt.Load(),
		ProtocolErrors: s.protocol.Load(), ObserverDrops: s.drops.Load(),
	}
}
