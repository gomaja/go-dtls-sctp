// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

type CertificateLimits struct{ MaxCertificateBytes, MaxCertificates int }

func (l CertificateLimits) defaults() CertificateLimits {
	if l.MaxCertificateBytes == 0 {
		l.MaxCertificateBytes = (1 << 20) - 3
	}
	if l.MaxCertificates == 0 {
		l.MaxCertificates = 16
	}
	return l
}
func (l CertificateLimits) valid() bool {
	return l.MaxCertificates > 0 && l.MaxCertificateBytes > 0 && l.MaxCertificateBytes <= record.MaxUint24-3
}

type Certificate []*x509.Certificate

// RFC 5246 §§7.4.2, 7.4.6 and Errata 4109. An empty list signals
// no client certificate. Each individual DER object must be nonempty.
func (c Certificate) Marshal(l CertificateLimits) ([]byte, error) {
	l = l.defaults()
	if !l.valid() || len(c) > l.MaxCertificates {
		return nil, ErrDecode
	}
	var list, w builder
	for _, crt := range c {
		if crt == nil || len(crt.Raw) == 0 || len(crt.Raw) > l.MaxCertificateBytes-len(list.b)-3 {
			return nil, ErrDecode
		}
		list.vec(3, crt.Raw)
	}
	w.vec(3, list.b)
	return w.result()
}

// ParseCertificate checks both limits before parsing any individual DER
// object. The caller must retain the input unmodified for the chain lifetime.
func ParseCertificate(b []byte, l CertificateLimits) (Certificate, error) {
	l = l.defaults()
	if !l.valid() || len(b) > l.MaxCertificateBytes+3 {
		return nil, ErrDecode
	}
	r := reader{b: b}
	list := reader{b: r.vec(3)}
	if !r.done() {
		return nil, ErrDecode
	}
	var chain Certificate
	for len(list.b) > 0 {
		if len(chain) >= l.MaxCertificates {
			return nil, ErrDecode
		}
		der := list.vec(3)
		if len(der) == 0 || list.bad {
			return nil, ErrDecode
		}
		crt, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		chain = append(chain, crt)
	}
	return chain, nil
}

// VerifyServer requires an explicit DNS name or IP SAN even if SNI was
// omitted (RFC 9325 §7.1, RFC 6066 §3).
func (c Certificate) VerifyServer(roots *x509.CertPool, name string, auth cipher.AuthType, now time.Time) ([][]*x509.Certificate, error) {
	if name == "" {
		return nil, ErrNegotiation
	}
	return c.verify(roots, name, x509.ExtKeyUsageServerAuth, auth, now)
}
func (c Certificate) VerifyClient(roots *x509.CertPool, auth cipher.AuthType, now time.Time) ([][]*x509.Certificate, error) {
	return c.verify(roots, "", x509.ExtKeyUsageClientAuth, auth, now)
}

// TLS signing key usage is independent of the issuer's certificate
// signature algorithm (RFC 5246 §§7.4.2, 7.4.6, RFC 9325 §4.5).
func (c Certificate) verify(roots *x509.CertPool, name string, usage x509.ExtKeyUsage, auth cipher.AuthType, now time.Time) ([][]*x509.Certificate, error) {
	if len(c) == 0 || c[0] == nil || roots == nil {
		return nil, ErrNegotiation
	}
	leaf := c[0]
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || cipher.CheckKey(leaf.PublicKey, auth) != nil {
		return nil, ErrNegotiation
	}
	pool := x509.NewCertPool()
	for _, crt := range c[1:] {
		if crt == nil {
			return nil, ErrNegotiation
		}
		pool.AddCert(crt)
	}
	return leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, DNSName: name, KeyUsages: []x509.ExtKeyUsage{usage}, CurrentTime: now})
}

const (
	RSASign   = 1
	ECDSASign = 64
)

type CertificateRequest struct {
	Types       []byte
	Signatures  []tls.SignatureScheme
	Authorities [][]byte
}

// CertificateSchemes includes RSA issuer signatures for certificate
// validation only. TLS 1.2 CertificateRequest has one shared vector
// (historical RFC 5246 §7.4.4). cipher.Signature still restricts signing.
func CertificateSchemes(signatures []tls.SignatureScheme) []tls.SignatureScheme {
	return append(slices.Clone(signatures), tls.PKCS1WithSHA256, tls.PKCS1WithSHA384, tls.PKCS1WithSHA512)
}

func validName(der []byte) bool {
	var dn pkix.RDNSequence
	rest, err := asn1.Unmarshal(der, &dn)
	return err == nil && len(rest) == 0
}

// RFC 5246 §7.4.4, Errata 1585, 2864, 2865. Signature pairs form a
// nonempty even-sized vector. The DER authority list is at most 65535 bytes.
func (q CertificateRequest) Marshal() ([]byte, error) {
	if len(q.Types) == 0 {
		q.Types = []byte{RSASign, ECDSASign}
	}
	if len(q.Types) > 255 || len(q.Signatures) == 0 || len(q.Signatures) > 32767 {
		return nil, ErrDecode
	}
	for _, t := range q.Types {
		if t != RSASign && t != ECDSASign {
			return nil, ErrNegotiation
		}
	}
	for _, s := range q.Signatures {
		if s == tls.PKCS1WithSHA256 || s == tls.PKCS1WithSHA384 || s == tls.PKCS1WithSHA512 {
			continue
		}
		if _, _, err := cipher.Signature(s); err != nil {
			return nil, err
		}
	}
	var names, w builder
	for _, name := range q.Authorities {
		if len(name) > 65535-len(names.b)-2 || !validName(name) {
			return nil, ErrDecode
		}
		names.vec(2, name)
	}
	w.vec(1, q.Types)
	w.vec(2, codes(q.Signatures))
	w.vec(2, names.b)
	return w.result()
}

func ParseCertificateRequest(b []byte) (CertificateRequest, error) {
	r := reader{b: b}
	q := CertificateRequest{Types: r.vec(1), Signatures: parseCodes[tls.SignatureScheme](r.vec(2))}
	names := reader{b: r.vec(2)}
	if !r.done() || len(q.Types) == 0 || len(q.Signatures) == 0 {
		return CertificateRequest{}, ErrDecode
	}
	for len(names.b) > 0 {
		dn := names.vec(2)
		if names.bad || !validName(dn) {
			return CertificateRequest{}, ErrDecode
		}
		q.Authorities = append(q.Authorities, dn)
	}
	return q, nil
}

// Select returns false when an empty Certificate should be sent
// (RFC 5246 §7.4.6). Unknown offered types cannot be selected.
func (q CertificateRequest) Select(c Certificate) (tls.SignatureScheme, bool) {
	if len(q.Types) == 0 {
		q.Types = []byte{RSASign, ECDSASign}
	}
	if len(c) == 0 || c[0] == nil || c[0].KeyUsage != 0 && c[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return 0, false
	}
	if len(q.Authorities) > 0 && !slices.ContainsFunc(c, func(crt *x509.Certificate) bool {
		return crt != nil && slices.ContainsFunc(q.Authorities, func(dn []byte) bool { return bytes.Equal(dn, crt.RawIssuer) })
	}) {
		return 0, false
	}
	for _, s := range q.Signatures {
		_, a, err := cipher.Signature(s)
		if err != nil || cipher.CheckKey(c[0].PublicKey, a) != nil {
			continue
		}
		if a == cipher.RSA && slices.Contains(q.Types, RSASign) || a == cipher.ECDSA && slices.Contains(q.Types, ECDSASign) {
			return s, true
		}
	}
	return 0, false
}
