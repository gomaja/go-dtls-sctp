// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"errors"
	"fmt"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/handshake"
)

var (
	ErrUnsupportedExtension = handshake.ErrUnsupportedExtension
	ErrUnsupportedPlatform  = errors.New("dtlssctp: unsupported platform")
	ErrInvalidConfig        = errors.New("dtlssctp: invalid configuration")
	ErrAuthRequired         = errors.New("dtlssctp: SCTP-AUTH required")
	ErrAuthKeyUnavailable   = auth.ErrAuthKeyUnavailable
	ErrAuthKeyMismatch      = auth.ErrAuthKey
	ErrMessageTooLarge      = errors.New("dtlssctp: message too large")
	ErrInvalidStream        = errors.New("dtlssctp: invalid stream")
	ErrMalformedRecord      = errors.New("dtlssctp: malformed record")
	ErrUnexpectedMessage    = errors.New("dtlssctp: unexpected message")
	ErrHandshakeFailed      = errors.New("dtlssctp: handshake failed")
	ErrLimitExceeded        = errors.New("dtlssctp: resource limit exceeded")
	ErrAssociationRestart   = errors.New("dtlssctp: SCTP association restarted")
	ErrTruncated            = errors.New("dtlssctp: missing close_notify")
	ErrKeyExhausted         = errors.New("dtlssctp: traffic key exhausted")
)

type OpError struct {
	Op, State string
	Err       error
}

func (e *OpError) Error() string        { return fmt.Sprintf("dtlssctp: %s (%s): %v", e.Op, e.State, e.Err) }
func (e *OpError) Unwrap() error        { return e.Err }
func (e *OpError) Is(target error) bool { return e.Op == "handshake" && target == ErrHandshakeFailed }

type AlertError struct {
	Remote             bool
	Level, Description uint8
}

func (e *AlertError) Error() string {
	return fmt.Sprintf("dtlssctp: alert level=%d description=%d remote=%t", e.Level, e.Description, e.Remote)
}

type LimitError struct {
	Name          string
	Limit, Actual uint64
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("dtlssctp: %s exceeds limit (%d > %d)", e.Name, e.Actual, e.Limit)
}

func (e *LimitError) Unwrap() error { return ErrLimitExceeded }
func limit(name string, maxValue, actual int) error {
	return &LimitError{name, uint64(maxValue), uint64(actual)}
}
