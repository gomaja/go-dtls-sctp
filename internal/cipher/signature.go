// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package cipher

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
)

var ErrSignature = errors.New("invalid handshake signature")

// Signature selects a TLS 1.2 signature independently of the PRF.
// RFC 9846 §4.3.3 and RFC 9155 §2. No SHA-1 or PKCS#1 v1.5 fallback.
func Signature(s tls.SignatureScheme) (crypto.Hash, AuthType, error) {
	switch s {
	case tls.ECDSAWithP256AndSHA256:
		return crypto.SHA256, ECDSA, nil
	case tls.ECDSAWithP384AndSHA384:
		return crypto.SHA384, ECDSA, nil
	case tls.ECDSAWithP521AndSHA512:
		return crypto.SHA512, ECDSA, nil
	case tls.PSSWithSHA256:
		return crypto.SHA256, RSA, nil
	case tls.PSSWithSHA384:
		return crypto.SHA384, RSA, nil
	case tls.PSSWithSHA512:
		return crypto.SHA512, RSA, nil
	}
	return 0, 0, ErrUnsupported
}

// CheckKey enforces the RSA minimum (RFC 9325 §4.5). In TLS 1.2 the
// ECDSA scheme specifies a hash, not the curve (RFC 9846 §4.3.3).
func CheckKey(pub crypto.PublicKey, auth AuthType) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if auth == RSA && k != nil && k.N != nil && k.N.BitLen() >= 2048 && k.E >= 3 && k.E%2 == 1 {
			return nil
		}
	case *ecdsa.PublicKey:
		if auth == ECDSA && k != nil && (k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521()) {
			_, err := k.Bytes()
			return err
		}
	}
	return ErrUnsupported
}

func SelectSignature(pub crypto.PublicKey, auth AuthType, offered []tls.SignatureScheme) (tls.SignatureScheme, error) {
	if err := CheckKey(pub, auth); err != nil {
		return 0, err
	}
	for _, s := range offered {
		if _, a, err := Signature(s); err == nil && a == auth {
			return s, nil
		}
	}
	return 0, ErrUnsupported
}

// Sign and Verify operate on an already hashed input. RSA-PSS salt length
// equals the digest length (RFC 9846 §4.3.3).
func Sign(k crypto.Signer, s tls.SignatureScheme, digest []byte) ([]byte, error) {
	h, a, err := Signature(s)
	if err != nil || k == nil || len(digest) != h.Size() || CheckKey(k.Public(), a) != nil {
		return nil, ErrUnsupported
	}
	var opts crypto.SignerOpts = h
	if a == RSA {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	return k.Sign(rand.Reader, digest, opts)
}

func Verify(pub crypto.PublicKey, s tls.SignatureScheme, digest, sig []byte) error {
	h, a, err := Signature(s)
	if err != nil || len(digest) != h.Size() || CheckKey(pub, a) != nil {
		return ErrSignature
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest, sig) {
			return nil
		}
	case *rsa.PublicKey:
		if rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil {
			return nil
		}
	}
	return ErrSignature
}
