// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"bytes"
	"crypto/tls"
	"net/netip"
	"slices"
	"strings"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
)

const (
	extServerName              = 0
	extGroups                  = 10
	extFormats                 = 11
	extSignatures              = 13
	extEMS                     = 23
	extCertificateSignatures   = 50
	extRenegotiation           = 0xff01
	EmptyRenegotiationInfoSCSV = 0x00ff
)

// ParseExtensions consumes the contents of the outer extensions vector.
// Duplicate types are forbidden even when unknown (RFC 5246 §7.4.1.4).
func ParseExtensions(b []byte) (map[uint16][]byte, error) {
	if len(b) > 65535 {
		return nil, ErrDecode
	}
	r := reader{b: b}
	m := make(map[uint16][]byte)
	for len(r.b) > 0 {
		id := uint16(r.num(2))
		data := r.vec(2)
		if _, dup := m[id]; dup || r.bad {
			return nil, ErrDecode
		}
		m[id] = data
	}
	return m, nil
}

func (w *builder) extension(id uint16, b []byte) { w.u16(id); w.vec(2, b) }
func (w *builder) vectorExtension(id uint16, b []byte) {
	if len(b) == 0 {
		w.bad = true
		return
	}
	var v builder
	v.vec(2, b)
	w.extension(id, v.b)
}

// RFC 6066 §3 excludes literal addresses and trailing dots from HostName.
func literal(name string) bool {
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		name = name[1 : len(name)-1]
	}
	_, err := netip.ParseAddr(name)
	return err == nil
}
func validDNS(name string) bool {
	if len(name) == 0 || len(name) > 253 || literal(name) {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
			if !valid {
				return false
			}
		}
	}
	return true
}

func clientExtensions(c ClientHello) ([]byte, error) {
	var w builder
	if c.ServerName != "" && !literal(c.ServerName) {
		if !validDNS(c.ServerName) {
			return nil, ErrDecode
		}
		var name builder
		name.b = append(name.b, 0)
		name.vec(2, []byte(c.ServerName))
		w.vectorExtension(extServerName, name.b)
	}
	// RFC 8422 §§5.1.1–5.1.2 and RFC 5246 §7.4.1.4.1 (Errata 4912).
	for _, group := range c.Groups {
		if _, _, err := cipher.Curve(group); err != nil {
			return nil, err
		}
	}
	for _, sig := range c.Signatures {
		if _, _, err := cipher.Signature(sig); err != nil {
			return nil, err
		}
	}
	w.vectorExtension(extGroups, codes(c.Groups))
	if c.HasPointFormats {
		w.extension(extFormats, []byte{1, 0})
	}
	if len(c.CertificateSignatures) > 0 {
		w.vectorExtension(extCertificateSignatures, codes(c.CertificateSignatures))
	}
	w.vectorExtension(extSignatures, codes(c.Signatures))
	w.extension(extEMS, nil)
	w.extension(extRenegotiation, []byte{0})
	return w.result()
}

// RFC 7627 §5.2 and RFC 5746 §§3.3–3.6. SCSV is an initial
// client indication only. The server must return the empty indication.
func checkIndications(m map[uint16][]byte, scsv bool) error {
	ems, ok := m[extEMS]
	if !ok || len(ems) != 0 {
		return ErrNegotiation
	}
	reneg, ok := m[extRenegotiation]
	if !ok && !scsv || ok && !bytes.Equal(reneg, []byte{0}) {
		return ErrNegotiation
	}
	return nil
}

func inner(b []byte) []byte {
	r := reader{b: b}
	v := r.vec(2)
	if !r.done() {
		return nil
	}
	return v
}

func validPointFormats(b []byte) bool {
	return len(b) >= 2 && int(b[0]) == len(b)-1 && slices.Contains(b[1:], 0)
}

func (c *ClientHello) parseExtensions(m map[uint16][]byte, scsv bool) error {
	if err := checkIndications(m, scsv); err != nil {
		return err
	}
	if b, ok := m[extServerName]; ok {
		r := reader{b: inner(b)}
		typ := r.num(1)
		c.ServerName = string(r.vec(2))
		if typ != 0 || !r.done() || !validDNS(c.ServerName) {
			return ErrDecode
		}
	}
	_, c.HasPointFormats = m[extFormats]
	c.CertificateSignatures = nil
	// RFC 9846 §4.3.3 uses the same vector encoding for extension 50.
	if b, ok := m[extCertificateSignatures]; ok {
		c.CertificateSignatures = parseCodes[tls.SignatureScheme](inner(b))
		if len(c.CertificateSignatures) == 0 {
			return ErrDecode
		}
	}
	if b, ok := m[extFormats]; ok && !validPointFormats(b) {
		return ErrDecode
	}
	c.Groups = parseCodes[tls.CurveID](inner(m[extGroups]))
	c.Signatures = parseCodes[tls.SignatureScheme](inner(m[extSignatures]))
	if len(c.Groups) == 0 || len(c.Signatures) == 0 {
		return ErrDecode
	}
	return nil
}

func serverExtensions(m map[uint16][]byte, offer ClientHello) error {
	for id, b := range m {
		switch id {
		case extEMS, extRenegotiation:
		case extServerName:
			if !validDNS(offer.ServerName) {
				return ErrUnsupportedExtension
			}
			if len(b) != 0 {
				return ErrNegotiation
			}
		case extFormats:
			if !offer.HasPointFormats {
				return ErrUnsupportedExtension
			}
			if !validPointFormats(b) {
				return ErrDecode
			}
		default:
			return ErrUnsupportedExtension // Historical RFC 5246 §7.4.1.4.
		}
	}
	return checkIndications(m, false)
}
