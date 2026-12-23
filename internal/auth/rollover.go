// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"errors"
	"io"

	"github.com/gomaja/go-dtls-sctp/internal/record"
)

// Barrier is exclusive writer ownership. SendControl sends one entire
// reliable ordered stream-zero record (RFC 6083 §§4.1, 4.4).
// SetAuthKey must synchronously consume the key. Each operation below
// takes ownership of its barrier and releases it even on failure.
type Barrier interface {
	SetAuthKey(uint16, []byte) error
	SetActiveAuthKey(uint16) error
	DeactivateAuthKey(uint16) error
	DeleteAuthKey(uint16) error
	WaitSenderDry(context.Context) error
	SendControl(context.Context, []byte) (int, error)
	Release() error
}

func (s *State) release(b Barrier, err *error) {
	if b != nil {
		*err = errors.Join(*err, b.Release())
	}
	if *err != nil {
		s.phase = Failed
	}
}

// Preinstall immediately after deriving EMS. RFC 6083 §4.8 installs
// receive key one without changing the sending key.
func (s *State) Preinstall(b Barrier, key *[64]byte) (err error) {
	defer s.release(b, &err)
	if key == nil {
		return ErrState
	}
	defer clear(key[:])
	if !s.admitted || s.phase != Bootstrap || b == nil {
		return ErrState
	}
	if err = b.SetAuthKey(NextAuthKeyID(0), key[:]); err != nil {
		return err
	}
	s.phase = Preinstalled
	return nil
}

func send(ctx context.Context, b Barrier, p []byte) error {
	n, err := b.SendControl(ctx, p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

// Switch keeps the barrier across sender-dry, CCS, activation and Finished
// (RFC 6083 §§4.7–4.8). protect switches the write epoch and seals the
// Finished at sequence zero. No failed transition may be retried.
func (s *State) Switch(ctx context.Context, b Barrier, ccs []byte, protect func() ([]byte, error)) (err error) {
	defer s.release(b, &err)
	if s.phase != Preinstalled || b == nil || protect == nil {
		return ErrState
	}
	h, p, err := record.Parse(ccs)
	if err != nil || h.Type != record.ChangeCipherSpec || h.Epoch != 0 || len(p) != 1 || p[0] != 1 {
		return ErrState
	}
	if err = b.WaitSenderDry(ctx); err != nil {
		return err
	}
	n, err := b.SendControl(ctx, ccs)
	s.ccsSent = n == len(ccs)
	if err != nil {
		return err
	}
	if !s.ccsSent {
		return io.ErrShortWrite
	}
	if err = b.SetActiveAuthKey(1); err != nil {
		return err
	}
	s.phase = Switched
	if err = s.retire(b); err != nil {
		return err
	}
	finished, err := protect()
	if err != nil {
		return err
	}
	h, _, err = record.Parse(finished)
	// RFC 5246 §7.4.9, RFC 6347 §4.2.2, RFC 5288 §3.
	if err != nil || h.Type != record.Handshake || h.Epoch != 1 || h.Sequence != 0 || h.Length != 12+12+24 {
		return ErrState
	}
	return send(ctx, b, finished)
}

// AcceptFinished takes the result of cryptographic verification. The server
// still needs bootstrap for its local CCS even after verifying the peer.
func (s *State) AcceptFinished(b Barrier, e PeerAuthEvidence, verified bool) (err error) {
	defer s.release(b, &err)
	if b == nil || !verified || s.verified || (s.phase != Preinstalled && s.phase != Switched) {
		return ErrState
	}
	if err = s.checkPeer(e); err != nil {
		return err
	}
	if !e.Known {
		e.KeyID = 0
	}
	s.peer, s.verified = e, true
	return s.retire(b)
}

// Deactivation already removes receive eligibility. Delay both operations
// until peer verification and local activation (RFC 6083 §4.8).
func (s *State) retire(b Barrier) error {
	if !s.verified || s.phase != Switched {
		return nil
	}
	if err := b.DeactivateAuthKey(0); err != nil {
		return err
	}
	if err := b.DeleteAuthKey(0); err != nil {
		return err
	}
	s.phase = Established
	return nil
}
