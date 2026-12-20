// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package cipher implements the DTLS 1.2 ECDHE and AES-GCM profile.
package cipher

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
)

type AuthType uint8

const (
	ECDSA AuthType = iota + 1
	RSA
)

type Suite struct {
	ID                                      uint16
	Hash                                    crypto.Hash
	KeyLen, FixedIVLen, ExplicitLen, TagLen int
	Auth                                    AuthType
}

var ErrUnsupported = errors.New("unsupported DTLS parameter")

// Lookup returns values, never mutable registry entries. RFC 5289 §3.2,
// RFC 9325 §4.2 and RFC 10015 §§2–4 restrict this profile to ECDHE.
func Lookup(id uint16) (Suite, bool) {
	switch id {
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		return Suite{id, crypto.SHA256, 16, 4, 8, 16, ECDSA}, true
	case tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		return Suite{id, crypto.SHA384, 32, 4, 8, 16, ECDSA}, true
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		return Suite{id, crypto.SHA256, 16, 4, 8, 16, RSA}, true
	case tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		return Suite{id, crypto.SHA384, 32, 4, 8, 16, RSA}, true
	}
	return Suite{}, false
}

// Curve returns the group and exact encoded public key width (RFC 8422 §5.4).
func Curve(id tls.CurveID) (ecdh.Curve, int, error) {
	switch id {
	case tls.X25519:
		return ecdh.X25519(), 32, nil
	case tls.CurveP256:
		return ecdh.P256(), 65, nil
	case tls.CurveP384:
		return ecdh.P384(), 97, nil
	}
	return nil, 0, ErrUnsupported
}

func GenerateKey(group tls.CurveID) (*ecdh.PrivateKey, error) {
	c, _, err := Curve(group)
	if err != nil {
		return nil, err
	}
	return c.GenerateKey(rand.Reader)
}

func PublicKey(group tls.CurveID, b []byte) (*ecdh.PublicKey, error) {
	c, n, err := Curve(group)
	if err != nil || len(b) != n {
		return nil, ErrUnsupported
	}
	return c.NewPublicKey(b)
}

// SharedSecret preserves leading zeroes (RFC 8422 §§5.10–5.11).
// ECDH also rejects an all-zero X25519 result (RFC 7748 §6.1).
func SharedSecret(k *ecdh.PrivateKey, group tls.CurveID, peer []byte) ([]byte, error) {
	p, err := PublicKey(group, peer)
	if err != nil || k == nil || k.Curve() != p.Curve() {
		return nil, ErrUnsupported
	}
	return k.ECDH(p)
}
