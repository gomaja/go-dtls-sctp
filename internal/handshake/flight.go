// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"bytes"
	"crypto"
	"errors"
	"slices"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

type Side uint8

const (
	Client Side = iota
	Server
)

type phase uint8

const (
	clientHello phase = iota
	serverHello
	serverCert
	serverKey
	requestOrDone
	serverDone
	clientCert
	clientKey
	clientVerify
	clientCCS
	clientFinished
	serverCCS
	serverFinished
	complete
)

var ErrSequence = errors.New("unexpected DTLS handshake message")

// Flight tracks both directions of a full handshake (RFC 5246 §7.3,
// RFC 6347 §§4.2.1–4.2.2). One owner calls Commit only after validating
// the body and its signatures, or after successful local transmission.
type Flight struct {
	Transcript         Transcript
	RequireClientCert  bool
	step               phase
	next               [2]uint16
	initial            []byte
	retry              []byte
	requested, hasCert bool
}

// Challenge is client-only. Preserve the exact initial offer, replacing
// just the cookie. Only one challenge is allowed before ServerHello.
func (f *Flight) Challenge(version uint16, seq uint16, b []byte) ([]byte, error) {
	if f.step != serverHello || seq != f.next[Server] || len(f.initial) < 36 {
		return nil, ErrSequence
	}
	h, err := ParseHelloVerifyRequest(version, b)
	if err != nil {
		return nil, err
	}
	f.Transcript.Reset()
	f.next[Server]++
	f.step = clientHello
	// RFC 6347 §4.2.1. Version, random and empty session ID occupy 35 bytes.
	f.retry = append(slices.Clone(f.initial[:35]), byte(len(h.Cookie)))
	f.retry = append(f.retry, h.Cookie...)
	f.retry = append(f.retry, f.initial[36:]...)
	f.initial = nil
	return slices.Clone(f.retry), nil
}

func (f *Flight) Commit(from Side, typ uint8, seq uint16, b []byte) error {
	if from > Server || seq != f.next[from] || len(b) > record.MaxUint24 {
		return ErrSequence
	}
	// Historical RFC 5246 §§7.4.1.1–2, verified Erratum 4507.
	// Consume the DTLS sequence without changing phase or transcript.
	if from == Server && typ == TypeHelloRequest {
		if len(b) != 0 || f.step == clientHello || f.step == complete {
			return ErrSequence
		}
		f.next[Server]++
		return nil
	}
	switch f.step {
	case clientHello:
		if from != Client || typ != TypeClientHello {
			return ErrSequence
		}
		if f.retry != nil {
			if !bytes.Equal(b, f.retry) {
				return ErrNegotiation
			}
			f.retry = nil
		} else {
			c, err := ParseClientHello(b)
			if err != nil || len(c.Cookie) != 0 {
				return ErrNegotiation
			}
			f.initial = slices.Clone(b)
		}
		f.step = serverHello
	case serverHello:
		// RFC 5246 §7.4.1.2, Errata 4507. Challenge handles the DTLS exception.
		if from != Server || typ != TypeServerHello {
			return ErrSequence
		}
		f.initial = nil
		f.step = serverCert
	case serverCert:
		if from != Server || typ != TypeCertificate || len(b) <= 3 {
			return ErrSequence
		}
		f.step = serverKey
	case serverKey:
		if from != Server || typ != TypeServerKeyExchange {
			return ErrSequence
		}
		f.step = requestOrDone
	case requestOrDone, serverDone:
		if from != Server {
			return ErrSequence
		}
		if typ == TypeCertificateRequest && f.step == requestOrDone {
			f.requested = true
			f.step = serverDone
			break
		}
		if typ != TypeServerHelloDone || len(b) != 0 || f.RequireClientCert && !f.requested {
			return ErrSequence
		}
		f.step = clientKey
		if f.requested {
			f.step = clientCert
		}
	case clientCert:
		if from != Client || typ != TypeCertificate || len(b) < 3 || f.RequireClientCert && len(b) == 3 {
			return ErrSequence
		}
		f.hasCert = len(b) > 3
		f.step = clientKey
	case clientKey:
		if from != Client || typ != TypeClientKeyExchange {
			return ErrSequence
		}
		f.step = clientCCS
		if f.hasCert {
			f.step = clientVerify
		}
	case clientVerify:
		if from != Client || typ != TypeCertificateVerify {
			return ErrSequence
		}
		f.step = clientCCS
	default:
		return ErrSequence
	}
	f.next[from]++
	return f.Transcript.Add(typ, seq, b)
}

// ChangeCipherSpec follows sender-dry or receive draining (RFC 6083 §4.7).
// CCS is never hashed or counted as a handshake message (RFC 5246 §7.1).
func (f *Flight) ChangeCipherSpec(from Side, p []byte) error {
	if len(p) != 1 || p[0] != 1 {
		return ErrDecode
	}
	switch {
	case from == Client && f.step == clientCCS:
		f.step = clientFinished
	case from == Server && f.step == serverCCS:
		f.step = serverFinished
	default:
		return ErrSequence
	}
	return nil
}

// Finish checks the pre-message snapshot before appending the verified
// or successfully sent Finished (RFC 5246 §7.4.9, RFC 6347 §4.2.6).
func (f *Flight) Finish(from Side, seq uint16, b []byte, h crypto.Hash, master []byte) error {
	if from > Server || seq != f.next[from] || from == Client && f.step != clientFinished || from == Server && f.step != serverFinished {
		return ErrSequence
	}
	if (h != crypto.SHA256 && h != crypto.SHA384) || len(master) != 48 {
		return ErrNegotiation
	}
	expected := cipher.VerifyData(h, master, from == Client, f.Transcript.Sum(h))
	if !cipher.VerifyFinished(expected, b) {
		return ErrNegotiation
	}
	f.next[from]++
	f.step = serverCCS
	if from == Server {
		f.step = complete
	}
	return f.Transcript.Add(TypeFinished, seq, b)
}

func (f *Flight) Complete() bool { return f.step == complete }

// PostHandshake declines renegotiation without touching established keys
// (RFC 6083 §4.6 and RFC 5246 §7.2.2). Send the response protected.
func (f *Flight) PostHandshake(from Side, typ uint8) (Alert, error) {
	if f.Complete() && (from == Server && typ == TypeHelloRequest || from == Client && typ == TypeClientHello) {
		return Alert{Warning, NoRenegotiation}, nil
	}
	return Alert{}, ErrSequence
}
