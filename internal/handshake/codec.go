// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package handshake implements strict DTLS 1.2 handshake body codecs.
// Parsed byte vectors borrow their input unless documented otherwise.
package handshake

import (
	"encoding/binary"
	"errors"
)

var ErrUnsupportedExtension = errors.New("unsolicited ServerHello extension")
var ErrProtocolVersion = errors.New("unsupported DTLS hello version")
var ErrDecode = errors.New("invalid DTLS handshake encoding")
var ErrNegotiation = errors.New("unacceptable DTLS handshake parameters")

// RFC 5246 §7.4 and RFC 6347 §4.2.2.
const (
	TypeHelloRequest       = 0
	TypeClientHello        = 1
	TypeServerHello        = 2
	TypeHelloVerifyRequest = 3
	TypeCertificate        = 11
	TypeServerKeyExchange  = 12
	TypeCertificateRequest = 13
	TypeServerHelloDone    = 14
	TypeCertificateVerify  = 15
	TypeClientKeyExchange  = 16
	TypeFinished           = 20
)

// reader records a failed length check and consumes no further input.
// RFC 5246 §4.3 (Errata 4750) measures vector lengths in bytes.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		r.b = nil
		return nil
	}
	b := r.b[:n:n]
	r.b = r.b[n:]
	return b
}
func (r *reader) num(width int) int {
	n := 0
	for _, v := range r.take(width) {
		n = n<<8 | int(v)
	}
	return n
}
func (r *reader) vec(width int) []byte { return r.take(r.num(width)) }
func (r *reader) done() bool           { return !r.bad && len(r.b) == 0 }

type builder struct {
	b   []byte
	bad bool
}

func (w *builder) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *builder) vec(width int, b []byte) {
	if w.bad || len(b) >= 1<<(8*width) {
		w.bad = true
		return
	}
	for i := width - 1; i >= 0; i-- {
		w.b = append(w.b, byte(len(b)>>(8*i)))
	}
	w.b = append(w.b, b...)
}
func (w *builder) result() ([]byte, error) {
	if w.bad {
		return nil, ErrDecode
	}
	return w.b, nil
}

func codes[T ~uint16](v []T) []byte {
	if len(v) == 0 || len(v) > 32767 {
		return nil
	}
	out := make([]byte, 0, len(v)*2)
	for _, x := range v {
		out = binary.BigEndian.AppendUint16(out, uint16(x))
	}
	return out
}
func parseCodes[T ~uint16](b []byte) []T {
	if len(b) == 0 || len(b)%2 != 0 {
		return nil
	}
	v := make([]T, len(b)/2)
	for i := range v {
		v[i] = T(binary.BigEndian.Uint16(b[2*i:]))
	}
	return v
}

// ServerHelloDone has no payload (RFC 5246 §7.4.5).
func MarshalServerHelloDone() []byte { return []byte{} }
func ParseServerHelloDone(b []byte) error {
	if len(b) != 0 {
		return ErrDecode
	}
	return nil
}

type Finished [12]byte

func (f Finished) Marshal() []byte { return f[:] }

// ParseFinished checks framing only. Verify before transcript insertion
// (RFC 5246 §7.4.9).
func ParseFinished(b []byte) (Finished, error) {
	if len(b) != 12 {
		return Finished{}, ErrDecode
	}
	return Finished(b), nil
}

// RFC 5246 §§7.2–7.2.2 and RFC 6066 §9.
const (
	Warning                = 1
	Fatal                  = 2
	CloseNotify            = 0
	UnexpectedMessage      = 10
	BadRecordMAC           = 20
	RecordOverflow         = 22
	HandshakeFailure       = 40
	BadCertificate         = 42
	UnsupportedCertificate = 43
	CertificateRevoked     = 44
	CertificateExpired     = 45
	CertificateUnknown     = 46
	IllegalParameter       = 47
	UnknownCA              = 48
	AccessDenied           = 49
	DecodeError            = 50
	DecryptError           = 51
	ProtocolVersion        = 70
	InsufficientSecurity   = 71
	InternalError          = 80
	UserCanceled           = 90
	NoRenegotiation        = 100
	UnsupportedExtension   = 110
)

type Alert struct{ Level, Description uint8 }

func (a Alert) Marshal() ([]byte, error) {
	b := []byte{a.Level, a.Description}
	if _, err := ParseAlert(b); err != nil {
		return nil, err
	}
	return b, nil
}
func ParseAlert(b []byte) (Alert, error) {
	if len(b) != 2 || (b[0] != Warning && b[0] != Fatal) {
		return Alert{}, ErrDecode
	}
	switch b[1] {
	case UnexpectedMessage, BadRecordMAC, RecordOverflow, HandshakeFailure, IllegalParameter, UnknownCA, AccessDenied, DecodeError, DecryptError, ProtocolVersion, InsufficientSecurity, InternalError, UnsupportedExtension:
		if b[0] != Fatal {
			return Alert{}, ErrDecode
		}
	case NoRenegotiation:
		if b[0] != Warning {
			return Alert{}, ErrDecode
		}
	case CloseNotify, BadCertificate, UnsupportedCertificate, CertificateRevoked, CertificateExpired, CertificateUnknown, UserCanceled:
	// Both alert levels are defined for these descriptions.
	default:
		return Alert{}, ErrDecode
	}
	return Alert{b[0], b[1]}, nil
}
