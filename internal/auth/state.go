// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package auth coordinates the initial SCTP-AUTH rollover. One handshake
// owner serializes calls. Only Established permits application delivery.
package auth

import "errors"

type Phase uint8

const (
	Bootstrap Phase = iota
	Preinstalled
	Switched
	Established
	Failed
)

type Policy uint8

const (
	InteropStrict Policy = iota
	InteropOpenSSLCompat
)

type PeerAuthEvidence struct {
	KeyID uint16
	Known bool
}

var (
	ErrAuthKeyUnavailable = errors.New("peer SCTP-AUTH key attribution unavailable")
	ErrAuthKey            = errors.New("unexpected peer SCTP-AUTH key")
	ErrState              = errors.New("invalid SCTP-AUTH transition")
)

type State struct {
	phase    Phase
	policy   Policy
	peer     PeerAuthEvidence
	verified bool
	ccsSent  bool
	admitted bool
}

// New checks capability at admission. RFC 6458 §5.3.5 receive metadata
// alone cannot establish the peer's key. Never infer it from the epoch.
func New(policy Policy, canAttribute bool) (*State, error) {
	if policy != InteropStrict && policy != InteropOpenSSLCompat {
		return nil, ErrState
	}
	if policy == InteropStrict && !canAttribute {
		return nil, ErrAuthKeyUnavailable
	}
	return &State{policy: policy, admitted: true}, nil
}

// CCSSent survives a failed activation, retirement or barrier release.
func (s *State) CCSSent() bool                          { return s.ccsSent }
func (s *State) Phase() Phase                           { return s.phase }
func (s *State) PeerFinished() (PeerAuthEvidence, bool) { return s.peer, s.verified }

// NextAuthKeyID skips the bootstrap key on wrap (RFC 6083 §4.8).
func NextAuthKeyID(current uint16) uint16 {
	if current == 65535 {
		return 1
	}
	return current + 1
}

// RFC 6083 §4.8 requires key one for Finished. Only the explicit
// compatibility policy accepts a verified Finished with key zero or
// unknown attribution. It provides no extra assurance about SCTP metadata.
func (s *State) checkPeer(e PeerAuthEvidence) error {
	if !e.Known {
		if s.policy == InteropStrict {
			return ErrAuthKeyUnavailable
		}
		return nil
	}
	if e.KeyID == 1 || e.KeyID == 0 && s.policy == InteropOpenSSLCompat {
		return nil
	}
	return ErrAuthKey
}
