// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

type exchange struct {
	*Conn
	ctx               context.Context
	local, peer       hs.Side
	flight            *hs.Flight
	seq               uint16
	assembler         *record.Reassembler
	parts             []record.Fragment
	version           uint16
	offer             hs.ClientHello
	hello             hs.ServerHello
	suite             cipher.Suite
	snapshot          ConnectionState
	master            [48]byte
	readKey, writeKey *cipher.RecordAEAD
	early             []packet
	earlyBytes        int
}

// HandshakeContext initiates the handshake once. The first caller with a
// live context controls its lifetime. Later callers can stop waiting.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	err := c.check(nil)
	if err == nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.start.Do(func() {
			if c.events != nil {
				go c.observe()
			}
			go c.pump()
			go c.handshake(ctx)
		})
		select {
		case <-c.ready:
		case <-c.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		err = c.check(nil)
	}
	// An orderly close can finish before a successful handshake waiter
	// wakes up. DialContext must still return the authenticated backlog.
	if err != nil && c.graceful() && c.state.Load().HandshakeComplete {
		return nil
	}
	return err
}

func (c *Conn) handshake(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, c.cfg.HandshakeTimeout)
	defer cancel()
	stopAbort := context.AfterFunc(c.lifetime, cancel)
	defer stopAbort()
	stop := context.AfterFunc(ctx, func() { _ = c.terminate(&OpError{"handshake", "NEGOTIATING", ctx.Err()}) })
	defer stop()
	c.emit(Event{Kind: EventHandshakeStart})
	x := exchange{Conn: c, flight: new(hs.Flight), ctx: ctx, local: hs.Server, peer: hs.Client, snapshot: c.ConnectionState()}
	defer func() {
		clear(x.master[:])
		if c.terminal.Load() != nil {
			c.tx.Store(nil)
			c.rx.Store(nil)
		}
	}()
	var err error
	x.assembler, err = record.NewReassembler(c.cfg.Limits.reassembly())
	if err == nil {
		if c.client {
			x.local, x.peer = hs.Client, hs.Server
			err = x.runClient()
		} else {
			x.flight.RequireClientCert = c.cfg.ClientAuth == RequireAndVerifyClientCert
			err = x.runServer()
		}
	}
	if err == nil {
		err = x.authorize()
	}
	if err = c.check(err); err != nil {
		err = &OpError{"handshake", "NEGOTIATING", err}
		// RFC 6083 §§4.7–4.8. Once CCS is on the wire, the old
		// epoch cannot carry even a fatal alert.
		if c.keys.CCSSent() && c.tx.Load() == nil {
			if c.terminal.Load() == nil {
				c.stats.protocol.Add(1)
			}
			_ = c.terminate(err)
			return
		}
		stop() // ctx bounds the alert, so err stays the terminal cause.
		c.failContext(ctx, err)
		return
	}
	if !stop() || ctx.Err() != nil {
		_ = c.terminate(&OpError{"handshake", "NEGOTIATING", ctx.Err()})
		return
	}
	snapshot := x.snapshot
	c.state.Store(&snapshot)
	c.emit(Event{Kind: EventHandshakeComplete, Epoch: 1})
	close(c.ready)
	go c.dispatch(x.flight)
}

func (x *exchange) authorize() error {
	if !x.flight.Complete() || x.keys.Phase() != auth.Established {
		return ErrHandshakeFailed
	}
	s := &x.snapshot
	s.Version, s.CipherSuite = VersionDTLS12, x.suite.ID
	s.HandshakeComplete, s.ExtendedMasterSecret, s.SecureRenegotiation = true, true, true
	s.ReadEpoch, s.WriteEpoch, s.ActiveAuthKeyID = 1, 1, 1
	e, _ := x.keys.PeerFinished()
	s.PeerFinishedAuthKeyID, s.PeerFinishedAuthKnown = e.KeyID, e.Known
	s.MutualAuthentication = s.LocalCertPresented && len(s.VerifiedChains) > 0
	s.ValidUntil = validUntil(s.ValidUntil, s.VerifiedChains)
	if verify := x.cfg.VerifyConnection; verify != nil {
		if err := verify(s.clone()); err != nil {
			return err
		}
	}
	for _, p := range x.early {
		m, err := x.open(p)
		if err != nil {
			return err
		}
		if err = x.enqueue(m); err != nil {
			return err
		}
	}
	x.early = nil
	return nil
}

// Commit complete messages only, regardless of record fragmentation.
// DTLS 1.2 historical wire format, RFC 6347 §§4.2.2–4.2.3, 4.2.6.
func (x *exchange) sendHandshake(typ uint8, body []byte) error {
	if len(body) > x.cfg.Limits.MaxHandshakeMessage {
		return limit("handshake message", x.cfg.Limits.MaxHandshakeMessage, len(body))
	}
	parts, err := record.FragmentHandshake(typ, x.seq, body)
	if err != nil {
		return err
	}
	if len(parts) > x.cfg.Limits.MaxFragments {
		return limit("fragments", x.cfg.Limits.MaxFragments, len(parts))
	}
	for _, p := range parts {
		if err = x.control(x.ctx, record.Handshake, p); err != nil {
			return err
		}
		x.stats.fragments.Add(1)
	}
	err = x.flight.Commit(x.local, typ, x.seq, body)
	x.seq++
	return err
}

type logical struct {
	typ  uint8
	seq  uint16
	body []byte
}

func (x *exchange) commit(m logical) error { return x.flight.Commit(x.peer, m.typ, m.seq, m.body) }
func (x *exchange) receive(typ uint8) (logical, error) {
	for {
		if len(x.parts) == 0 {
			p, err := x.next(x.ctx)
			if err != nil {
				return logical{}, err
			}
			if p.h.Epoch != 0 {
				return logical{}, ErrUnexpectedMessage
			}
			x.received[0]++
			if x.received[0] > x.cfg.Limits.MaxRecordsPerEpoch {
				return logical{}, ErrKeyExhausted
			}
			if p.h.Type == record.Alert {
				return logical{}, remoteAlert(p.msg.Payload)
			}
			if p.h.Type != record.Handshake {
				return logical{}, ErrUnexpectedMessage
			}
			x.version = p.h.Version
			x.parts, err = record.ParseFragments(p.msg.Payload)
			if err != nil {
				return logical{}, ErrMalformedRecord
			}
		}
		f := x.parts[0]
		x.parts = x.parts[1:]
		x.stats.fragments.Add(1)
		if x.client && f.Type == hs.TypeHelloRequest {
			if err := x.ignoreRequest(f); err != nil {
				return logical{}, err
			}
			continue
		}
		if typ != 0 && f.Type != typ {
			return logical{}, ErrUnexpectedMessage
		}
		if int(f.Length) > x.cfg.Limits.MaxHandshakeMessage {
			return logical{}, limit("handshake message", x.cfg.Limits.MaxHandshakeMessage, int(f.Length))
		}
		body, ok, err := x.assembler.Add(f)
		if err != nil {
			return logical{}, ErrMalformedRecord
		}
		if ok {
			return logical{f.Type, f.Sequence, body}, nil
		}
	}
}

func (x *exchange) ignoreRequest(f record.Fragment) error {
	if !x.client || f.Type != hs.TypeHelloRequest || f.Length != 0 {
		return ErrUnexpectedMessage
	}
	if _, ok, err := x.assembler.Add(f); err != nil || !ok {
		return ErrMalformedRecord
	}
	return x.flight.Commit(x.peer, f.Type, f.Sequence, nil)
}

func remoteAlert(p []byte) error {
	a, err := hs.ParseAlert(p)
	if err != nil {
		return ErrMalformedRecord
	}
	return &AlertError{true, a.Level, a.Description}
}

var keyLogMu sync.Mutex

func logSecret(w io.Writer, random [32]byte, master []byte) error {
	keyLogMu.Lock()
	defer keyLogMu.Unlock()
	line := fmt.Appendf(nil, "CLIENT_RANDOM %x %x\n", random, master)
	defer clear(line)
	n, err := w.Write(line)
	if err == nil && n != len(line) {
		return io.ErrShortWrite
	}
	return err
}

// RFC 6083 §4.8 and RFC 5705 §4 (Erratum 4395). Install the exporter synchronously
// at the ClientKeyExchange transcript boundary, before CertificateVerify.
func (x *exchange) derive(k *ecdh.PrivateKey, peer []byte) error {
	pre, err := cipher.SharedSecret(k, x.snapshot.Curve, peer)
	if err != nil {
		return err
	}
	var keys cipher.TrafficKeys
	x.master, keys, err = x.flight.Transcript.Derive(x.suite, pre, x.offer.Random, x.hello.Random, func(key *[64]byte) error {
		b, err := x.barrier(x.ctx)
		if err != nil {
			return err
		}
		return x.keys.Preinstall(b, key)
	})
	if err != nil {
		return err
	}
	defer keys.Clear()
	x.emit(Event{Kind: EventAuthInstalled, AuthKeyID: 1, AuthKnown: true})
	if w := x.cfg.KeyLogWriter; w != nil {
		if err = logSecret(w, x.offer.Random, x.master[:]); err != nil {
			return err
		}
	}
	client, err := cipher.NewRecordAEAD(keys.ClientWriteKey, keys.ClientWriteIV[:])
	if err != nil {
		return err
	}
	server, err := cipher.NewRecordAEAD(keys.ServerWriteKey, keys.ServerWriteIV[:])
	if err != nil {
		return err
	}
	x.readKey, x.writeKey = client, server
	if x.client {
		x.readKey, x.writeKey = server, client
	}
	return nil
}

func (x *exchange) sendFinished() error {
	ccs, err := x.seal(record.ChangeCipherSpec, []byte{1})
	if err != nil {
		return err
	}
	b, err := x.barrier(x.ctx)
	if err != nil {
		return err
	}
	var verify [12]byte
	err = x.keys.Switch(x.ctx, b, ccs, func() ([]byte, error) {
		if err := x.flight.ChangeCipherSpec(x.local, []byte{1}); err != nil {
			return nil, err
		}
		if err := x.writer.Switch(); err != nil {
			return nil, err
		}
		x.tx.Store(x.writeKey)
		x.stats.switches.Add(1)
		x.emit(Event{Kind: EventAuthSwitched, AuthKnown: true, AuthKeyID: 1})
		if !x.client {
			x.emit(Event{Kind: EventAuthRetired, AuthKnown: true})
		}
		verify = cipher.VerifyData(x.suite.Hash, x.master[:], x.client, x.flight.Transcript.Sum(x.suite.Hash))
		parts, err := record.FragmentHandshake(hs.TypeFinished, x.seq, verify[:])
		if err != nil {
			return nil, err
		}
		return x.seal(record.Handshake, parts[0])
	})
	if err != nil {
		return err
	}
	return x.flight.Finish(x.local, x.seq, verify[:], x.suite.Hash, x.master[:])
}

func (x *exchange) quarantine(p packet) error {
	l := x.cfg.Limits
	if len(x.early) >= l.MaxPendingMessages || len(p.msg.Payload) > l.MaxPendingBytes-x.earlyBytes {
		return ErrLimitExceeded
	}
	x.early = append(x.early, p)
	x.earlyBytes += len(p.msg.Payload)
	x.stats.buffered.Add(1)
	return nil
}

// Stream zero is ordered. Other streams can overtake both CCS and Finished.
// RFC 6083 §§4.4, 4.7. Commit the read epoch only at the drain boundary.
func (x *exchange) receiveFinished() error {
	for _, part := range x.parts {
		if err := x.ignoreRequest(part); err != nil {
			return err
		}
	}
	x.parts = nil
	var evidence *auth.PeerAuthEvidence
	switched := false
	for {
		p, err := x.next(x.ctx)
		if err != nil {
			return err
		}
		if p.h.Epoch == 0 {
			if switched {
				return ErrUnexpectedMessage
			}
			if p.h.Type == record.Alert {
				return remoteAlert(p.msg.Payload)
			}
			x.received[0]++
			if x.received[0] > x.cfg.Limits.MaxRecordsPerEpoch {
				return ErrKeyExhausted
			}
			if p.h.Type == record.Handshake && x.client {
				parts, err := record.ParseFragments(p.msg.Payload)
				if err != nil {
					return ErrMalformedRecord
				}
				for _, part := range parts {
					if err = x.ignoreRequest(part); err != nil {
						return err
					}
				}
				continue
			}
			if p.h.Type != record.ChangeCipherSpec {
				return ErrUnexpectedMessage
			}
			if err = x.flight.ChangeCipherSpec(x.peer, p.msg.Payload); err != nil {
				return err
			}
			x.rx.Store(x.readKey)
			switched = true
			continue
		}
		if p.h.Type == record.ApplicationData {
			if err = x.quarantine(p); err != nil {
				return err
			}
			continue
		}
		if !switched {
			return ErrUnexpectedMessage
		}
		m, err := x.open(p)
		if err != nil {
			return err
		}
		if p.h.Type == record.Alert {
			return remoteAlert(m.Payload)
		}
		if p.h.Type != record.Handshake {
			return ErrUnexpectedMessage
		}
		parts, err := record.ParseFragments(m.Payload)
		if err != nil {
			return ErrMalformedRecord
		}
		// Historical RFC 6347 §4.2.3 and RFC 5246 §7.4.9. Only one
		// complete Finished enters the transcript, regardless of packing.
		for i, f := range parts {
			x.stats.fragments.Add(1)
			if f.Type == hs.TypeHelloRequest {
				if err = x.ignoreRequest(f); err != nil {
					return err
				}
				continue
			}
			if f.Type != hs.TypeFinished {
				return ErrUnexpectedMessage
			}
			if f.Length != uint32(len(hs.Finished{})) {
				return ErrMalformedRecord
			}
			if evidence == nil {
				evidence = &p.evidence
			} else if *evidence != p.evidence {
				return ErrAuthKeyMismatch
			}
			body, ok, err := x.assembler.Add(f)
			if err != nil {
				return ErrMalformedRecord
			}
			if ok {
				if i != len(parts)-1 {
					return ErrUnexpectedMessage
				}
				return x.verifyFinished(f.Sequence, body, *evidence)
			}
		}
	}
}

func (x *exchange) verifyFinished(seq uint16, body []byte, evidence auth.PeerAuthEvidence) error {
	if err := x.flight.Finish(x.peer, seq, body, x.suite.Hash, x.master[:]); err != nil {
		return errors.Join(cipher.ErrSignature, err)
	}
	b, err := x.barrier(x.ctx)
	if err != nil {
		return err
	}
	if err = x.keys.AcceptFinished(b, evidence, true); err != nil {
		return err
	}
	if x.client {
		x.emit(Event{Kind: EventAuthRetired, AuthKnown: true})
	}
	if !evidence.Known {
		x.stats.unknown.Add(1)
	}
	if !evidence.Known || evidence.KeyID == 0 {
		x.stats.compat.Add(1)
	}
	return nil
}
