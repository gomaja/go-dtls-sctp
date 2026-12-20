// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func reject(t testing.TB, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("unexpected success")
	}
}

func TestHellos(t *testing.T) {
	for _, name := range []string{"example.test", "192.0.2.1", "2001:db8::1", "[::1]", ""} {
		c := NewClientHello(name)
		c.Cookie = []byte{1, 2}
		b, err := c.Marshal()
		must(t, err)
		got, err := ParseClientHello(b)
		must(t, err)
		if got.Random != c.Random || !bytes.Equal(c.Cookie, got.Cookie) || !slices.Equal(got.Suites, c.Suites) || !slices.Equal(got.Groups, c.Groups) || !slices.Equal(got.Signatures, c.Signatures) || (got.ServerName != "") != (name == "example.test") {
			t.Fatal(got)
		}
		for i := range b {
			_, err = ParseClientHello(b[:i])
			reject(t, err)
		}
		for _, id := range c.Suites {
			sh := NewServerHello(id)
			sh.AcknowledgeName = got.ServerName != ""
			sh.PointFormats = true
			raw, err := sh.Marshal(c)
			must(t, err)
			parsed, err := ParseServerHello(raw, c)
			must(t, err)
			if parsed != sh {
				t.Fatal(parsed)
			}
			for i := range raw {
				_, err = ParseServerHello(raw[:i], c)
				reject(t, err)
			}
			for _, i := range []int{1, 34, 35, 37, 39, len(raw) - 1} {
				raw[i] ^= 2
				_, err = ParseServerHello(raw, c)
				reject(t, err)
				raw[i] ^= 2
			}
			other := c
			other.Suites = nil
			_, err = ParseServerHello(raw, other)
			reject(t, err)
		}
	}
	for _, name := range []string{"bad..name", "trailing.", "a\x00b", "-x", "*.test"} {
		_, err := NewClientHello(name).Marshal()
		reject(t, err)
	}
}

func TestIndications(t *testing.T) {
	b, err := hex.DecodeString(opensslHello)
	must(t, err)
	c, err := ParseClientHello(b)
	must(t, err)
	if c.ServerName != "example.test" || c.Suites[0] != 0xc02b {
		t.Fatal(c)
	}
	// Remove the initial renegotiation indication. Preserve all other
	// extensions, including the unknown-to-this-profile encrypt-then-MAC.
	without := append(slices.Clone(b[:44]), b[49:]...)
	binary.BigEndian.PutUint16(without[42:], uint16(len(without)-44))
	_, err = ParseClientHello(without)
	reject(t, err)
	scsv := append(slices.Clone(without[:40]), 0, 255)
	scsv = append(scsv, without[40:]...)
	scsv[37] = 4
	_, err = ParseClientHello(scsv)
	must(t, err)
	for _, x := range [][]byte{{0, 23, 0, 0, 0, 23, 0, 0}, {9, 9, 0, 0, 9, 9, 0, 0}, {0, 1, 0, 1}, {0}} {
		_, err := ParseExtensions(x)
		reject(t, err)
	}
	for _, idx := range []int{1, 34, 35, 37, 41, 48, 54, 55} {
		bad := slices.Clone(b)
		bad[idx] ^= 2
		_, err = ParseClientHello(bad)
		reject(t, err)
	}
	m, err := ParseExtensions(b[44:])
	must(t, err)
	for _, id := range []uint16{extGroups, extSignatures, extFormats, extEMS, extRenegotiation, extServerName} {
		old := m[id]
		m[id] = []byte{1}
		reject(t, c.parseExtensions(m, false))
		m[id] = old
	}
	sh := NewServerHello(c.Suites[0])
	raw, err := sh.Marshal(c)
	must(t, err)
	for _, id := range []uint16{35, 42, extGroups, extSignatures, extEMS, extRenegotiation} {
		bad := append(slices.Clone(raw), byte(id>>8), byte(id), 0, 0)
		bad[39] += 4
		_, err = ParseServerHello(bad, c)
		reject(t, err)
	}
}

func TestCookieAndTranscript(t *testing.T) {
	for _, version := range []uint16{record.VersionDTLS12, record.VersionDTLS10} {
		for _, n := range []int{0, 255} {
			h := HelloVerifyRequest{version, bytes.Repeat([]byte{7}, n)}
			b, err := h.Marshal()
			must(t, err)
			for _, v := range []uint16{record.VersionDTLS10, record.VersionDTLS12} {
				got, err := ParseHelloVerifyRequest(v, b)
				must(t, err)
				if !bytes.Equal(got.Cookie, h.Cookie) {
					t.Fatal(n)
				}
			}
			_, err = ParseHelloVerifyRequest(0, b)
			reject(t, err)
			_, err = ParseHelloVerifyRequest(version, append(b, 0))
			reject(t, err)
			c := NewClientHello("example.test")
			first, err := c.Marshal()
			must(t, err)
			var f Flight
			must(t, f.Commit(Client, TypeClientHello, 0, first))
			retry, err := f.Challenge(version, 0, b)
			must(t, err)
			c.Cookie = h.Cookie
			want, err := c.Marshal()
			must(t, err)
			if !bytes.Equal(retry, want) {
				t.Fatal("changed offer")
			}
			retry[2] ^= 1
			reject(t, f.Commit(Client, TypeClientHello, 1, retry))
			must(t, f.Commit(Client, TypeClientHello, 1, want))
			_, err = f.Challenge(version, 1, b)
			reject(t, err)
			for _, alg := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
				d := alg.New()
				d.Write([]byte{1, 0, byte(len(want) >> 8), byte(len(want)), 0, 1, 0, 0, 0, 0, byte(len(want) >> 8), byte(len(want))})
				d.Write(want)
				got := f.Transcript.Sum(alg)
				if !bytes.Equal(got, d.Sum(nil)) {
					t.Fatal(alg)
				}
				clear(got)
				must(t, f.Transcript.Add(TypeHelloRequest, 0, nil))
				if !bytes.Equal(d.Sum(nil), f.Transcript.Sum(alg)) {
					t.Fatal("mutated snapshot")
				}
			}
		}
	}
	_, err := (HelloVerifyRequest{record.VersionDTLS12, make([]byte, 256)}).Marshal()
	reject(t, err)
	_, err = ParseHelloVerifyRequest(record.VersionDTLS12, []byte{3, 3, 0})
	reject(t, err)
}

func testChain(t testing.TB) (Certificate, *x509.CertPool, *ecdsa.PrivateKey) {
	t.Helper()
	var issuer *x509.Certificate
	var signer *ecdsa.PrivateKey
	roots := x509.NewCertPool()
	var chain Certificate
	for i := 1; i <= 3; i++ {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i)), Subject: pkix.Name{CommonName: []string{"", "root", "intermediate", "leaf"}[i]}, NotBefore: time.Unix(100, 0), NotAfter: time.Unix(10000, 0), BasicConstraintsValid: true, IsCA: i < 3, KeyUsage: x509.KeyUsageCertSign}
		if i == 3 {
			tmpl.DNSNames = []string{"example.test"}
			tmpl.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)}
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		}
		if i == 1 {
			issuer, signer = tmpl, k
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, k.Public(), signer)
		must(t, err)
		issuer, err = x509.ParseCertificate(der)
		must(t, err)
		signer = k
		if i == 1 {
			roots.AddCert(issuer)
		} else {
			chain = append(Certificate{issuer}, chain...)
		}
	}
	return chain, roots, signer
}

func TestCertificates(t *testing.T) {
	chain, roots, _ := testChain(t)
	b, err := chain.Marshal(CertificateLimits{})
	must(t, err)
	got, err := ParseCertificate(b, CertificateLimits{len(b) - 3, 2})
	must(t, err)
	now := time.Unix(500, 0)
	for _, name := range []string{"example.test", "192.0.2.1"} {
		verified, err := got.VerifyServer(roots, name, cipher.ECDSA, now)
		must(t, err)
		if len(verified[0]) != 3 {
			t.Fatal("intermediate missing")
		}
	}
	_, err = got.VerifyClient(roots, cipher.ECDSA, now)
	must(t, err)
	for _, name := range []string{"", "wrong.test", "192.0.2.2", "leaf"} {
		_, err = got.VerifyServer(roots, name, cipher.ECDSA, now)
		reject(t, err)
	}
	_, err = got.VerifyClient(nil, cipher.ECDSA, now)
	reject(t, err)
	_, err = got.VerifyClient(x509.NewCertPool(), cipher.ECDSA, now)
	reject(t, err)
	_, err = got.VerifyClient(roots, cipher.RSA, now)
	reject(t, err)
	_, err = got.VerifyClient(roots, cipher.ECDSA, time.Unix(10001, 0))
	reject(t, err)
	_, err = got[:1].VerifyClient(roots, cipher.ECDSA, now)
	reject(t, err)
	got[0].ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	_, err = got.VerifyClient(roots, cipher.ECDSA, now)
	reject(t, err)
	got[0].KeyUsage = x509.KeyUsageKeyEncipherment
	_, err = got.VerifyServer(roots, "example.test", cipher.ECDSA, now)
	reject(t, err)
	for _, l := range []CertificateLimits{{len(b) - 4, 2}, {len(b), 1}, {-1, 2}, {0, -1}} {
		_, err = ParseCertificate(b, l)
		reject(t, err)
		_, err = chain.Marshal(l)
		reject(t, err)
	}
	for _, bad := range [][]byte{b[1:], b[:len(b)-1], append(b, 0), {0, 0, 3, 0, 0, 0}, {0, 0, 4, 0, 0, 1, 1}} {
		_, err = ParseCertificate(bad, CertificateLimits{})
		reject(t, err)
	}
	empty, err := ParseCertificate([]byte{0, 0, 0}, CertificateLimits{})
	must(t, err)
	_, err = empty.VerifyServer(roots, "example.test", cipher.ECDSA, now)
	reject(t, err)
}

func TestRequest(t *testing.T) {
	chain, _, _ := testChain(t)
	q := CertificateRequest{Signatures: NewClientHello("").Signatures, Authorities: [][]byte{chain[0].RawIssuer}}
	b, err := q.Marshal()
	must(t, err)
	parsed, err := ParseCertificateRequest(b)
	must(t, err)
	if s, ok := parsed.Select(chain); !ok || s != tls.ECDSAWithP256AndSHA256 {
		t.Fatal(s)
	}
	for i := range b {
		_, err = ParseCertificateRequest(b[:i])
		reject(t, err)
	}
	parsed.Types = []byte{1}
	if _, ok := parsed.Select(chain); ok {
		t.Fatal("wrong cert type")
	}
	parsed.Types = []byte{64}
	parsed.Authorities = [][]byte{chain[0].RawSubject}
	if _, ok := parsed.Select(chain); ok {
		t.Fatal("wrong issuer")
	}
	for _, bad := range [][]byte{{0}, make([]byte, 65534), append(slices.Clone(chain[0].RawIssuer), 0)} {
		q.Authorities = [][]byte{bad}
		_, err = q.Marshal()
		reject(t, err)
	}
}

func TestExchanges(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	c := NewClientHello("")
	for _, id := range c.Suites {
		for _, group := range c.Groups {
			s, ok := cipher.Lookup(id)
			if !ok {
				t.Fatal(id)
			}
			var k crypto.Signer = ec
			if s.Auth == cipher.RSA {
				k = rsaKey
			}
			enabled, g, sig, err := c.Select([]uint16{id}, []tls.CurveID{group}, k.Public())
			must(t, err)
			if enabled != s || g != group {
				t.Fatal(id, g)
			}
			hello := NewServerHello(id)
			ephemeral, err := cipher.GenerateKey(group)
			must(t, err)
			ske := ServerKeyExchange{Group: g, Public: ephemeral.PublicKey().Bytes()}
			must(t, ske.Sign(k, sig, c.Random, hello.Random))
			b, err := ske.Marshal()
			must(t, err)
			parsed, err := ParseServerKeyExchange(b, c)
			must(t, err)
			must(t, parsed.Verify(k.Public(), c, hello))
			// Independent signed-input construction for SHA-256 schemes.
			input := append(c.Random[:], hello.Random[:]...)
			input = append(input, b[:4+len(ske.Public)]...)
			digest := sha256.Sum256(input)
			must(t, cipher.Verify(k.Public(), sig, digest[:], parsed.Signed.Signature))
			hello.Random[0] ^= 1
			reject(t, parsed.Verify(k.Public(), c, hello))
			for _, i := range []int{0, 1, 3, len(b) - 1} {
				b[i] ^= 1
				got, err := ParseServerKeyExchange(b, c)
				if err == nil {
					hello.Random[0] ^= 1
					reject(t, got.Verify(k.Public(), c, hello))
					hello.Random[0] ^= 1
				}
				b[i] ^= 1
			}
			offer := c
			offer.Groups = nil
			_, err = ParseServerKeyExchange(b, offer)
			reject(t, err)
			offer = c
			offer.Signatures = nil
			_, err = ParseServerKeyExchange(b, offer)
			reject(t, err)
			ck := ClientKeyExchange{ske.Public}
			raw, err := ck.Marshal(group)
			must(t, err)
			peer, err := ParseClientKeyExchange(raw, group)
			must(t, err)
			if !bytes.Equal(peer.Public, ck.Public) {
				t.Fatal(group)
			}
			_, err = ParseClientKeyExchange(raw[:len(raw)-1], group)
			reject(t, err)
			raw[0]--
			_, err = ParseClientKeyExchange(raw[:len(raw)-1], group)
			reject(t, err)
		}
	}
}

func TestFullFlight(t *testing.T) {
	chain, _, k := testChain(t)
	cert, err := chain.Marshal(CertificateLimits{})
	must(t, err)
	for _, mode := range []string{"none", "empty", "required"} {
		t.Run(mode, func(t *testing.T) {
			f := Flight{RequireClientCert: mode == "required"}
			var seq [2]uint16
			commit := func(side Side, typ uint8, b []byte) {
				t.Helper()
				must(t, f.Commit(side, typ, seq[side], b))
				seq[side]++
			}
			c := NewClientHello("example.test")
			b, err := c.Marshal()
			must(t, err)
			commit(Client, TypeClientHello, b)
			s := NewServerHello(0xc02c)
			b, err = s.Marshal(c)
			must(t, err)
			commit(Server, TypeServerHello, b)
			commit(Server, TypeCertificate, cert)
			sk, err := cipher.GenerateKey(tls.X25519)
			must(t, err)
			ske := ServerKeyExchange{Group: tls.X25519, Public: sk.PublicKey().Bytes()}
			must(t, ske.Sign(k, tls.ECDSAWithP256AndSHA256, c.Random, s.Random))
			b, err = ske.Marshal()
			must(t, err)
			commit(Server, TypeServerKeyExchange, b)
			if mode != "none" {
				req := CertificateRequest{Signatures: c.Signatures}
				b, err = req.Marshal()
				must(t, err)
				commit(Server, TypeCertificateRequest, b)
			}
			commit(Server, TypeServerHelloDone, MarshalServerHelloDone())
			switch mode {
			case "required":
				reject(t, f.Commit(Client, TypeCertificate, seq[Client], []byte{0, 0, 0}))
				commit(Client, TypeCertificate, cert)
			case "empty":
				commit(Client, TypeCertificate, []byte{0, 0, 0})
			}
			ck, err := cipher.GenerateKey(tls.X25519)
			must(t, err)
			b, err = (ClientKeyExchange{ck.PublicKey().Bytes()}).Marshal(tls.X25519)
			must(t, err)
			commit(Client, TypeClientKeyExchange, b)
			pre, err := cipher.SharedSecret(ck, tls.X25519, ske.Public)
			must(t, err)
			suite, _ := cipher.Lookup(s.Suite)
			var retained *[64]byte
			master, keys, err := f.Transcript.Derive(suite, pre, c.Random, s.Random, func(key *[64]byte) error {
				retained = key
				if *key == [64]byte{} {
					t.Fatal("empty exporter")
				}
				return nil
			})
			must(t, err)
			defer keys.Clear()
			defer clear(master[:])
			if *retained != [64]byte{} || !bytes.Equal(pre, make([]byte, 32)) {
				t.Fatal("secret retained")
			}
			if mode == "required" {
				reject(t, f.ChangeCipherSpec(Client, []byte{1}))
				v, err := SignCertificateVerify(&f.Transcript, k, tls.ECDSAWithP521AndSHA512)
				must(t, err)
				body, err := v.Marshal()
				must(t, err)
				parsed, err := ParseCertificateVerify(body)
				must(t, err)
				reject(t, parsed.Verify(&f.Transcript, k.Public(), nil))
				must(t, parsed.Verify(&f.Transcript, k.Public(), c.Signatures))
				commit(Client, TypeCertificateVerify, body)
				reject(t, parsed.Verify(&f.Transcript, k.Public(), c.Signatures))
			} else {
				reject(t, f.Commit(Client, TypeCertificateVerify, seq[Client], nil))
			}
			for _, side := range []Side{Client, Server} {
				reject(t, f.ChangeCipherSpec(side, []byte{2}))
				must(t, f.ChangeCipherSpec(side, []byte{1}))
				data := cipher.VerifyData(suite.Hash, master[:], side == Client, f.Transcript.Sum(suite.Hash))
				body := Finished(data).Marshal()
				bad := data
				bad[0] ^= 1
				reject(t, f.Finish(side, seq[side], bad[:], suite.Hash, master[:]))
				key, iv := keys.ClientWriteKey, keys.ClientWriteIV
				if side == Server {
					key, iv = keys.ServerWriteKey, keys.ServerWriteIV
				}
				a, err := cipher.NewRecordAEAD(key, iv[:])
				must(t, err)
				parts, err := record.FragmentHandshake(TypeFinished, seq[side], body)
				must(t, err)
				enc, err := a.Seal(nil, 1, 0, record.Handshake, record.VersionDTLS12, parts[0])
				must(t, err)
				plain, err := a.Open(nil, 1, 0, record.Handshake, record.VersionDTLS12, enc)
				must(t, err)
				fs, err := record.ParseFragments(plain)
				must(t, err)
				got, err := ParseFinished(fs[0].Data)
				must(t, err)
				must(t, f.Finish(side, fs[0].Sequence, got[:], suite.Hash, master[:]))
			}
			if !f.Complete() {
				t.Fatal("unfinished")
			}
			alert, err := f.PostHandshake(Client, TypeClientHello)
			must(t, err)
			if alert != (Alert{Warning, NoRenegotiation}) {
				t.Fatal(alert)
			}
			_, err = f.PostHandshake(Server, TypeHelloRequest)
			must(t, err)
			reject(t, f.ChangeCipherSpec(Server, []byte{1}))
		})
	}
}

func TestFailedInstallAndAlerts(t *testing.T) {
	var tr Transcript
	suite, _ := cipher.Lookup(0xc02b)
	pre := bytes.Repeat([]byte{1}, 32)
	var retained *[64]byte
	master, _, err := tr.Derive(suite, pre, [32]byte{}, [32]byte{}, func(k *[64]byte) error { retained = k; return errors.New("install") })
	if err == nil || *retained != [64]byte{} || master != [48]byte{} || !bytes.Equal(pre, make([]byte, 32)) {
		t.Fatal("retained secret")
	}
	for _, bad := range [][]byte{nil, {1}, {3, 0}, {1, 20}, {2, 100}, {2, 255}, {2, 40, 0}} {
		_, err = ParseAlert(bad)
		reject(t, err)
	}
	for _, n := range []int{0, 11, 13} {
		_, err = ParseFinished(make([]byte, n))
		reject(t, err)
	}
	must(t, ParseServerHelloDone(nil))
	reject(t, ParseServerHelloDone([]byte{0}))
}

func TestOptionalHelloExtensions(t *testing.T) {
	for _, formats := range []bool{false, true} {
		c := NewClientHello("")
		c.HasPointFormats = formats
		raw, err := c.Marshal()
		must(t, err)
		got, err := ParseClientHello(raw)
		must(t, err)
		if got.HasPointFormats != formats || !slices.Equal(got.CertificateSignatures, c.CertificateSignatures) || !slices.Contains(got.CertificateSignatures, tls.PKCS1WithSHA256) || slices.Contains(got.Signatures, tls.PKCS1WithSHA256) {
			t.Fatal(got)
		}
		sh := NewServerHello(c.Suites[0])
		sh.PointFormats = true
		raw, err = sh.Marshal(got)
		must(t, err)
		parsed, err := ParseServerHello(raw, c)
		must(t, err)
		if parsed.PointFormats != formats {
			t.Fatal(parsed)
		}
		if formats {
			c.HasPointFormats = false
			_, err = ParseServerHello(raw, c)
			if !errors.Is(err, ErrUnsupportedExtension) {
				t.Fatal(err)
			}
		}
		ext, err := clientExtensions(c)
		must(t, err)
		m, err := ParseExtensions(ext)
		must(t, err)
		for _, bad := range [][]byte{nil, {0, 0}, {0, 1, 1}, {0, 2, 4}, {0, 2, 4, 1, 0}} {
			m[50] = bad
			if err = got.parseExtensions(m, false); !errors.Is(err, ErrDecode) {
				t.Fatal(bad, err)
			}
		}
	}
}
