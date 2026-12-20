// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
)

func TestChainLifetime(t *testing.T) {
	a, b := configs(t, false, false)
	now := time.Now().UTC().Truncate(time.Second)
	issue := func(serial int64, days int, key crypto.Signer, parent *x509.Certificate, issuer crypto.Signer) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: big.NewInt(serial).String()}, DNSNames: []string{"peer.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, days), BasicConstraintsValid: true, IsCA: serial != 3, KeyUsage: x509.KeyUsageDigitalSignature}
		if tmpl.IsCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), issuer)
		must(t, err)
		cert, err := x509.ParseCertificate(der)
		must(t, err)
		return cert
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	key := a.Certificates[0].PrivateKey.(crypto.Signer)
	root := issue(1, 60, rootKey, nil, rootKey)
	ca := issue(2, 1, caKey, root, rootKey)
	leaf := issue(3, 30, key, ca, caKey)
	if leaf.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Fatal(leaf.SignatureAlgorithm)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	a.RootCAs, b.ClientCAs = pool, pool
	b.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.Raw, ca.Raw}, PrivateKey: key}}
	// Give the client a direct path to the long-lived root. Only the
	// server presents the short-lived intermediate, so the two endpoints
	// exercise the local and verified peer bounds independently.
	clientLeaf := issue(3, 30, key, root, rootKey)
	a.Certificates = []tls.Certificate{{Certificate: [][]byte{clientLeaf.Raw}, PrivateKey: key}}
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	for _, conn := range []*Conn{c, s} {
		state := conn.ConnectionState()
		if !state.ValidUntil.Equal(ca.NotAfter) || !state.LocalNotAfter.Equal(leaf.NotAfter) || !state.PeerNotAfter.Equal(leaf.NotAfter) {
			t.Fatalf("valid until %v, local %v, peer %v", state.ValidUntil, state.LocalNotAfter, state.PeerNotAfter)
		}
	}
}

func TestCertificateGroup(t *testing.T) {
	a, _ := configs(t, false, false)
	a, err := normalize(&a, false)
	must(t, err)
	x := exchange{Conn: &Conn{cfg: a}, offer: hs.NewClientHello("")}
	x.offer.Groups = []tls.CurveID{tls.X25519}
	if _, err = x.serverIdentity(); !errors.Is(err, hs.ErrNegotiation) {
		t.Fatal(err)
	}
	x.offer.Groups = append(x.offer.Groups, tls.CurveP256)
	_, err = x.serverIdentity()
	must(t, err)
	if x.snapshot.Curve != tls.X25519 {
		t.Fatal(x.snapshot.Curve)
	}
}

func TestClientCertificateContext(t *testing.T) {
	a, b := configs(t, false, false)
	type tag struct{}
	ctx := context.WithValue(t.Context(), tag{}, 42)
	a.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return nil, ErrInvalidConfig }
	seen := make(chan context.Context, 1)
	a.GetClientCertificateContext = func(ctx context.Context, q *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if ctx == nil || ctx.Value(tag{}) != 42 || len(q.SignatureSchemes) == 0 {
			return nil, ErrInvalidConfig
		}
		seen <- ctx
		return &a.Certificates[0], nil
	}
	c, s, _, _ := pair(t, a, b)
	go func() { _ = s.HandshakeContext(ctx) }()
	must(t, c.HandshakeContext(ctx))
	var callback context.Context
	select {
	case callback = <-seen:
	default:
		t.Fatal("context callback not used")
	}
	select {
	case <-callback.Done():
	case <-time.After(time.Second):
		t.Fatal("handshake context not canceled")
	}
}

func TestCertificateSignaturePolicy(t *testing.T) {
	a, _ := configs(t, true, false)
	a, err := normalize(&a, false)
	must(t, err)
	x := exchange{Conn: &Conn{cfg: a}, offer: hs.NewClientHello("")}
	x.offer.Signatures = []tls.SignatureScheme{tls.PSSWithSHA256}
	for _, tc := range []struct {
		cert []tls.SignatureScheme
		ok   bool
	}{
		{nil, false}, {[]tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, false}, {[]tls.SignatureScheme{tls.PKCS1WithSHA256}, true},
	} {
		x.offer.CertificateSignatures = tc.cert
		id, err := x.serverIdentity()
		if (err == nil) != tc.ok || tc.ok && id.scheme != tls.PSSWithSHA256 {
			t.Fatal(id.scheme, err)
		}
	}
	x.offer.Signatures = []tls.SignatureScheme{tls.PKCS1WithSHA256}
	if _, err = x.serverIdentity(); err == nil {
		t.Fatal("PKCS1 handshake signature")
	}
}

func TestBestVerifiedPath(t *testing.T) {
	now := time.Now()
	cert := func(day int) *x509.Certificate { return &x509.Certificate{NotAfter: now.AddDate(0, 0, day)} }
	paths := [][]*x509.Certificate{{cert(30), cert(1)}, {cert(30), cert(7), cert(4)}, {cert(30), cert(2)}}
	if got := validUntil(time.Time{}, paths); !got.Equal(cert(4).NotAfter) {
		t.Fatal(got)
	}
	if got := validUntil(cert(3).NotAfter, paths); !got.Equal(cert(3).NotAfter) {
		t.Fatal(got)
	}
}
