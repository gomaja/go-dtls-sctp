// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"slices"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

type ClientHello struct {
	Random                [32]byte
	Cookie                []byte
	Suites                []uint16
	Groups                []tls.CurveID
	Signatures            []tls.SignatureScheme
	CertificateSignatures []tls.SignatureScheme
	HasPointFormats       bool
	ServerName            string
}

// NewClientHello uses fresh randomness for each full handshake (RFC 5246 §7.4.1.2).
func NewClientHello(name string) ClientHello {
	c := ClientHello{
		ServerName:      name,
		HasPointFormats: true,
		Suites:          []uint16{0xc02b, 0xc02c, 0xc02f, 0xc030},
		Groups:          []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		Signatures: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512,
			tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512,
		},
	}
	c.CertificateSignatures = CertificateSchemes(c.Signatures)
	rand.Read(c.Random[:])
	return c
}

// RFC 6347 §4.2.1 adds the cookie after the empty session ID.
func (c ClientHello) Marshal() ([]byte, error) {
	suites := codes(c.Suites)
	if len(suites) == 0 || len(c.Cookie) > 255 {
		return nil, ErrDecode
	}
	for _, id := range c.Suites {
		if _, ok := cipher.Lookup(id); !ok {
			return nil, ErrNegotiation
		}
	}
	ext, err := clientExtensions(c)
	if err != nil {
		return nil, err
	}
	var w builder
	w.u16(record.VersionDTLS12)
	w.b = append(w.b, c.Random[:]...)
	w.b = append(w.b, 0)
	w.vec(1, c.Cookie)
	w.vec(2, suites)
	w.vec(1, []byte{0})
	w.vec(2, ext)
	return w.result()
}

// Check the negotiated field independently of the record framing.
// RFC 9846 Appendices E.1 and E.2 (verified Erratum 9040).
func helloVersion(r *reader) error {
	switch r.num(2) {
	case record.VersionDTLS12:
		return nil
	case record.VersionDTLS10:
		return ErrProtocolVersion
	default:
		return ErrDecode
	}
}

func ParseClientHello(b []byte) (ClientHello, error) {
	var c ClientHello
	r := reader{b: b}
	if err := helloVersion(&r); err != nil {
		return ClientHello{}, err
	}
	copy(c.Random[:], r.take(32))
	session := r.vec(1)
	c.Cookie = r.vec(1)
	c.Suites = parseCodes[uint16](r.vec(2))
	compression := r.vec(1)
	m, err := ParseExtensions(r.vec(2))
	if !r.done() || err != nil || len(session) > 32 || len(c.Suites) == 0 || !slices.Contains(compression, 0) {
		return ClientHello{}, ErrDecode
	}
	if err = c.parseExtensions(m, slices.Contains(c.Suites, EmptyRenegotiationInfoSCSV)); err != nil {
		return ClientHello{}, err
	}
	return c, nil
}

// Select returns a locally enabled, offered suite, group and signature
// compatible with the signing key (RFC 5246 §§7.4.1.3, 7.4.3).
func (c ClientHello) Select(enabled []uint16, groups []tls.CurveID, key crypto.PublicKey) (cipher.Suite, tls.CurveID, tls.SignatureScheme, error) {
	// Historical RFC 8422 §5.3 constrains the certificate curve
	// independently of the ephemeral group and the TLS 1.2 signature hash.
	if k, ok := key.(*ecdsa.PublicKey); ok {
		var group tls.CurveID
		if k != nil {
			switch k.Curve {
			case elliptic.P256():
				group = tls.CurveP256
			case elliptic.P384():
				group = tls.CurveP384
			case elliptic.P521():
				group = tls.CurveP521
			}
		}
		if group == 0 || !slices.Contains(c.Groups, group) {
			return cipher.Suite{}, 0, 0, ErrNegotiation
		}
	}
	for _, id := range enabled {
		s, ok := cipher.Lookup(id)
		if !ok || !slices.Contains(c.Suites, id) {
			continue
		}
		sig, err := cipher.SelectSignature(key, s.Auth, c.Signatures)
		if err != nil {
			continue
		}
		for _, g := range groups {
			if _, _, err = cipher.Curve(g); err == nil && slices.Contains(c.Groups, g) {
				return s, g, sig, nil
			}
		}
	}
	return cipher.Suite{}, 0, 0, ErrNegotiation
}

type HelloVerifyRequest struct {
	Version uint16
	Cookie  []byte
}

func compatible(v uint16) bool { return v == record.VersionDTLS12 || v == record.VersionDTLS10 }
func (h HelloVerifyRequest) Marshal() ([]byte, error) {
	if !compatible(h.Version) {
		return nil, ErrDecode
	}
	var w builder
	w.u16(h.Version)
	w.vec(1, h.Cookie)
	return w.result()
}

// Both compatibility fields are advisory (RFC 6347 §4.2.1). Never
// propagate either into the retried ClientHello (RFC 9325 §3.1.2).
func ParseHelloVerifyRequest(recordVersion uint16, b []byte) (HelloVerifyRequest, error) {
	r := reader{b: b}
	h := HelloVerifyRequest{uint16(r.num(2)), r.vec(1)}
	if !r.done() || !compatible(recordVersion) || !compatible(h.Version) {
		return HelloVerifyRequest{}, ErrDecode
	}
	return h, nil
}

type ServerHello struct {
	Random                        [32]byte
	Suite                         uint16
	AcknowledgeName, PointFormats bool
}

// NewServerHello uses a fresh server random (RFC 5246 §7.4.1.3).
func NewServerHello(id uint16) ServerHello {
	s := ServerHello{Suite: id}
	rand.Read(s.Random[:])
	return s
}

// No resumption, no compression (RFC 5246 §7.4.1.3).
func (s ServerHello) Marshal(offer ClientHello) ([]byte, error) {
	if _, ok := cipher.Lookup(s.Suite); !ok || !slices.Contains(offer.Suites, s.Suite) {
		return nil, ErrNegotiation
	}
	var w, ext builder
	w.u16(record.VersionDTLS12)
	w.b = append(w.b, s.Random[:]...)
	w.b = append(w.b, 0)
	w.u16(s.Suite)
	w.b = append(w.b, 0)
	if s.AcknowledgeName {
		if !validDNS(offer.ServerName) {
			return nil, ErrNegotiation
		}
		ext.extension(extServerName, nil)
	}
	// Historical RFC 5246 §7.4.1.4 and RFC 8422 §5.2.
	if s.PointFormats && offer.HasPointFormats {
		ext.extension(extFormats, []byte{1, 0})
	}
	ext.extension(extEMS, nil)
	ext.extension(extRenegotiation, []byte{0})
	w.vec(2, ext.b)
	return w.result()
}

func ParseServerHello(b []byte, offer ClientHello) (ServerHello, error) {
	var s ServerHello
	r := reader{b: b}
	if err := helloVersion(&r); err != nil {
		return ServerHello{}, err
	}
	copy(s.Random[:], r.take(32))
	session := r.vec(1)
	s.Suite = uint16(r.num(2))
	compression := r.num(1)
	m, err := ParseExtensions(r.vec(2))
	if !r.done() || err != nil || len(session) > 32 || compression != 0 {
		return ServerHello{}, ErrDecode
	}
	if _, ok := cipher.Lookup(s.Suite); !ok || !slices.Contains(offer.Suites, s.Suite) {
		return ServerHello{}, ErrNegotiation
	}
	if err = serverExtensions(m, offer); err != nil {
		return ServerHello{}, err
	}
	_, s.AcknowledgeName = m[extServerName]
	_, s.PointFormats = m[extFormats]
	return s, nil
}
