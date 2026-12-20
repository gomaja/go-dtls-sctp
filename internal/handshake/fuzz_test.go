// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"testing"
)

// Synthetic DTLS 1.2 ClientHello body from an OpenSSL memory BIO.
const opensslHello = "fefd119c473a75c7b5465cd4f66557e99afa82b8221ae484342494dde13c76b9c8b200000002c02b0100003eff01000100000b00020100000a00080006001d001700180016000000170000000d000600040403080400000011000f00000c6578616d706c652e74657374"

func FuzzClientHello(f *testing.F) {
	b, _ := hex.DecodeString(opensslHello)
	f.Add(b)
	c := NewClientHello("example.test")
	p, err := c.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(p)
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseClientHello(b)
		if err == nil && (len(c.Suites) == 0 || len(c.Groups) == 0 || len(c.Signatures) == 0) {
			t.Fatal("empty offer")
		}
	})
}

func FuzzServerHello(f *testing.F) {
	c := NewClientHello("example.test")
	s := NewServerHello(0xc02b)
	b, err := s.Marshal(c)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseServerHello(b, c)
		if err != nil {
			return
		}
		p, err := s.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ParseServerHello(p, c); err != nil || got != s {
			t.Fatal(err)
		}
	})
}

func FuzzExtensions(f *testing.F) {
	b, _ := hex.DecodeString(opensslHello)
	f.Add(b[44:])
	f.Add([]byte{0, 23, 0, 0, 0, 23, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseExtensions(b)
		if err != nil {
			return
		}
		n := 0
		for _, v := range m {
			n += 4 + len(v)
		}
		if n != len(b) {
			t.Fatal(n)
		}
	})
}

func FuzzCertificateList(f *testing.F) {
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{0, 0, 4, 0, 0, 1, 0})
	chain, _, _ := testChain(f)
	seed, err := chain.Marshal(CertificateLimits{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCertificate(b, CertificateLimits{})
		if err != nil {
			return
		}
		got, err := c.Marshal(CertificateLimits{})
		if err != nil || !bytes.Equal(b, got) {
			t.Fatal("chain changed")
		}
	})
}

func FuzzServerKeyExchange(f *testing.F) {
	c := NewClientHello("")
	s := ServerKeyExchange{Group: tls.X25519, Public: bytes.Repeat([]byte{9}, 32), Signed: CertificateVerify{tls.PSSWithSHA256, []byte{1}}}
	seed, err := s.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseServerKeyExchange(b, c)
		if err != nil {
			return
		}
		got, err := s.Marshal()
		if err != nil || !bytes.Equal(got, b) {
			t.Fatal("exchange changed")
		}
	})
}

func FuzzCertificateVerify(f *testing.F) {
	f.Add([]byte{4, 3, 0, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := ParseCertificateVerify(b)
		if err != nil {
			return
		}
		got, err := v.Marshal()
		if err != nil || !bytes.Equal(got, b) {
			t.Fatal("signature changed")
		}
	})
}

func FuzzAlert(f *testing.F) {
	f.Add([]byte{2, 40})
	f.Add([]byte{1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := ParseAlert(b)
		if err != nil {
			return
		}
		got, err := a.Marshal()
		if err != nil || !bytes.Equal(got, b) {
			t.Fatal("alert changed")
		}
	})
}
