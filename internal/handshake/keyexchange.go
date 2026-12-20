// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"crypto"
	"crypto/tls"
	"slices"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
)

type CertificateVerify struct {
	Scheme    tls.SignatureScheme
	Signature []byte
}

func (v CertificateVerify) Marshal() ([]byte, error) {
	if _, _, err := cipher.Signature(v.Scheme); err != nil || len(v.Signature) == 0 {
		return nil, ErrDecode
	}
	var w builder
	w.u16(uint16(v.Scheme))
	w.vec(2, v.Signature)
	return w.result()
}
func ParseCertificateVerify(b []byte) (CertificateVerify, error) {
	r := reader{b: b}
	v := CertificateVerify{tls.SignatureScheme(r.num(2)), r.vec(2)}
	if _, _, err := cipher.Signature(v.Scheme); err != nil || !r.done() || len(v.Signature) == 0 {
		return CertificateVerify{}, ErrDecode
	}
	return v, nil
}

// RFC 5246 §7.4.8 and RFC 6347 §4.2.6. Take the snapshot after
// ClientKeyExchange and before adding CertificateVerify.
func SignCertificateVerify(t *Transcript, k crypto.Signer, s tls.SignatureScheme) (CertificateVerify, error) {
	h, _, err := cipher.Signature(s)
	if err != nil {
		return CertificateVerify{}, err
	}
	sig, err := cipher.Sign(k, s, t.Sum(h))
	return CertificateVerify{s, sig}, err
}
func (v CertificateVerify) Verify(t *Transcript, pub crypto.PublicKey, requested []tls.SignatureScheme) error {
	h, _, err := cipher.Signature(v.Scheme)
	if err != nil || !slices.Contains(requested, v.Scheme) {
		return ErrNegotiation
	}
	return cipher.Verify(pub, v.Scheme, t.Sum(h), v.Signature)
}

type ServerKeyExchange struct {
	Group  tls.CurveID
	Public []byte
	Signed CertificateVerify
}

func (s ServerKeyExchange) params() ([]byte, error) {
	if _, err := cipher.PublicKey(s.Group, s.Public); err != nil {
		return nil, err
	}
	var w builder
	w.b = append(w.b, 3) // named_curve, RFC 8422 §5.4
	w.u16(uint16(s.Group))
	w.vec(1, s.Public)
	return w.result()
}

// RFC 5246 §7.4.3 and RFC 8422 §5.4 sign both randoms and the full
// encoded parameters including curve type, group and vector length.
func (s ServerKeyExchange) digest(client, server [32]byte) ([]byte, error) {
	h, _, err := cipher.Signature(s.Signed.Scheme)
	if err != nil {
		return nil, err
	}
	params, err := s.params()
	if err != nil {
		return nil, err
	}
	d := h.New()
	d.Write(client[:])
	d.Write(server[:])
	d.Write(params)
	return d.Sum(nil), nil
}

func (s *ServerKeyExchange) Sign(k crypto.Signer, scheme tls.SignatureScheme, client, server [32]byte) error {
	s.Signed = CertificateVerify{Scheme: scheme}
	d, err := s.digest(client, server)
	if err != nil {
		return err
	}
	s.Signed.Signature, err = cipher.Sign(k, scheme, d)
	return err
}
func (s ServerKeyExchange) Verify(pub crypto.PublicKey, c ClientHello, h ServerHello) error {
	suite, ok := cipher.Lookup(h.Suite)
	if !ok || !slices.Contains(c.Suites, h.Suite) || cipher.CheckKey(pub, suite.Auth) != nil || !slices.Contains(c.Groups, s.Group) || !slices.Contains(c.Signatures, s.Signed.Scheme) {
		return ErrNegotiation
	}
	d, err := s.digest(c.Random, h.Random)
	if err != nil {
		return err
	}
	return cipher.Verify(pub, s.Signed.Scheme, d, s.Signed.Signature)
}
func (s ServerKeyExchange) Marshal() ([]byte, error) {
	p, err := s.params()
	if err != nil {
		return nil, err
	}
	sig, err := s.Signed.Marshal()
	if err != nil {
		return nil, err
	}
	return append(p, sig...), nil
}
func ParseServerKeyExchange(b []byte, offer ClientHello) (ServerKeyExchange, error) {
	r := reader{b: b}
	typ := r.num(1)
	s := ServerKeyExchange{Group: tls.CurveID(r.num(2)), Public: r.vec(1)}
	if typ != 3 || r.bad || !slices.Contains(offer.Groups, s.Group) {
		return ServerKeyExchange{}, ErrDecode
	}
	if _, err := cipher.PublicKey(s.Group, s.Public); err != nil {
		return ServerKeyExchange{}, err
	}
	v, err := ParseCertificateVerify(r.b)
	if err != nil || !slices.Contains(offer.Signatures, v.Scheme) {
		return ServerKeyExchange{}, ErrDecode
	}
	s.Signed = v
	return s, nil
}

type ClientKeyExchange struct{ Public []byte }

// RFC 8422 §§5.7, 5.11. The server-selected group is implicit.
func (c ClientKeyExchange) Marshal(group tls.CurveID) ([]byte, error) {
	if _, err := cipher.PublicKey(group, c.Public); err != nil {
		return nil, err
	}
	var w builder
	w.vec(1, c.Public)
	return w.result()
}
func ParseClientKeyExchange(b []byte, group tls.CurveID) (ClientKeyExchange, error) {
	r := reader{b: b}
	p := r.vec(1)
	if !r.done() {
		return ClientKeyExchange{}, ErrDecode
	}
	if _, err := cipher.PublicKey(group, p); err != nil {
		return ClientKeyExchange{}, err
	}
	return ClientKeyExchange{p}, nil
}
