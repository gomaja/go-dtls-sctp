// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package cipher

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"testing"

	"github.com/gomaja/go-dtls-sctp/internal/record"
)

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func check(t *testing.T, b []byte, want string) {
	t.Helper()
	if !bytes.Equal(b, decode(t, want)) {
		t.Fatalf("got %x, want %s", b, want)
	}
}

// Independent OpenSSL TLS1-PRF KDF vectors. Secret and client random
// are 00..1f, server random 20..3f, session digest is H("handshake").
// RFC 5246 §§5, 6.3, 7.4.9, RFC 7627 §4, RFC 5705 §4, RFC 6083 §4.8.
func TestSchedule(t *testing.T) {
	for _, v := range []struct {
		id                                      uint16
		prf, ems, block, client, server, export string
	}{
		{0xc02b, "aac32d2e63047ae4ff412114b5e05bd888000230bcf1e51d9b3a2e3c10cb7ab1b1d0b314c548eacf00901be024e53a3025f263567a7bbc52e54e310a20c371a4b66109cbe74f2f97b0c56991c1fc7d3df04f2a65e81ef09498922575cdb1580d017ea3ce",
			"7f4d93c007b440c188b5d4cdee6b98eae475bd534404fb92a96b2acb49fcf61efe152919e234c0390afb077711313fed",
			"09e4da2cd0b9165ea6640cb7a966f0717dd29908ca818848ec60f6b9a79d54dfbd8dc170c7a0215d",
			"7a3b58ee50f56832aee596b1",
			"e3c5abd0677eb817be1678ce",
			"c71357435ecbdedcaba9f566d457c1d7a714601f442a9dda55190b18b7515c16429c5d21b39802ef1c698615c8b42a479c15633ffb0f4ec68030902852086ec5"},
		{0xc030, "488d326129eb3fe0a609ab7d64e35cf0b0c625e2dfe07b39a8b694e054f6417b5f63e9258283b0addc54069e9e18aaf5c16e1cf2db277b6982b8d63f0d9e612647e09068f8fcfefb92fcff22010ee8da7ea0fd13c85984521978f51fc2747c5664d96cf3",
			"699e874040220964400fc1d53f121c154eeeeae699e526610371fb6e28408dfbff6b6145c8275cdb9a662b0d12b4c9e6",
			"4a43973371ab55303f866e0bcfed3cb418b43362d6520e6e9dc86d3ae39d459a41edfefd93545ebeb40a72745000256df6427b22a099305bf2b575b52b90562fb590661b36de1111",
			"4412a9e9a31fb1798098233d",
			"f7b8e7f436c818fab7b1063b",
			"1e5c0f9988dec959cb057135ed182a18e42f4ace4a76e0570e9e5ede36f9807536b912d238228cf41b9a01e3aa6729e7d1006520feb2ba1d9da53e6adf775413"},
	} {
		s, ok := Lookup(v.id)
		if !ok {
			t.Fatal(v.id)
		}
		var c, r [32]byte
		for i := range c {
			c[i] = byte(i)
			r[i] = byte(i + 32)
		}
		out := make([]byte, 100)
		if err := PRF(out, s.Hash, c[:], "test label", r[:]); err != nil {
			t.Fatal(err)
		}
		check(t, out, v.prf)
		hash := s.Hash.New()
		hash.Write([]byte("handshake"))
		digest := hash.Sum(nil)
		master := ExtendedMasterSecret(s.Hash, c[:], digest)
		check(t, master[:], v.ems)
		keys, err := DeriveTrafficKeys(s, master[:], c, r)
		if err != nil {
			t.Fatal(err)
		}
		check(t, bytes.Join([][]byte{keys.ClientWriteKey, keys.ServerWriteKey, keys.ClientWriteIV[:], keys.ServerWriteIV[:]}, nil), v.block)
		keys.Clear()
		if !bytes.Equal(keys.ClientWriteKey, make([]byte, s.KeyLen)) || keys.ServerWriteIV != [4]byte{} {
			t.Fatal("keys retained")
		}
		for client, want := range map[bool]string{true: v.client, false: v.server} {
			got := VerifyData(s.Hash, master[:], client, digest)
			check(t, got[:], want)
			bad := got
			bad[11] ^= 1
			if !VerifyFinished(got, decode(t, want)) || VerifyFinished(got, bad[:]) || VerifyFinished(got, got[:11]) {
				t.Fatal("Finished comparison")
			}
		}
		key := ExportSCTPAuthKey(s.Hash, master[:], c, r)
		check(t, key[:], v.export)
	}
	if PRF(nil, crypto.SHA1, nil, "", nil) == nil {
		t.Fatal("legacy PRF")
	}
}

// NIST GCM-AES128 Example 1 tests the configured primitive without DTLS
// framing. The EVP vectors below exercise the actual 13-byte DTLS AAD.
func TestNIST(t *testing.T) {
	key := decode(t, "feffe9928665731c6d6a8f9467308308")
	nonce := decode(t, "cafebabefacedbaddecaf888")
	a, err := NewRecordAEAD(key, nonce[:4])
	if err != nil {
		t.Fatal(err)
	}
	check(t, a.gcm.Seal(nil, nonce, nil, nil), "3247184b3c4f69a44dbcd22887bbb418")
}

// OpenSSL EVP AES-GCM, zero key, salt and plaintext. The maximum-length
// expected value is SHA-256 of explicit nonce || ciphertext || tag.
func TestRecordAEAD(t *testing.T) {
	const seq = 0x010203040506
	for _, v := range []struct {
		n                          int
		empty, large, normal, peer string
	}{
		{16, "000101020304050607948099941a6da6581f8e2f508beaf5",
			"2c890d187f99300b20d7910f6cfe35c28498fdad8cc06983aaf72bb8ddbb1e13",
			"00010102030405069c67a3c96bc12c16edb32fe58327ef700c7853b9e9bc97c6d428d4d5c5b696a7",
			"80818283848586877d8630f83b95de8af8ba5d05a2d6e6232ba600f5c7962ad262013f1e3f338102"},
		{32, "0001010203040506030c8b88f3f97565b2095997d99909fb",
			"d1092ae60aec4f5bd9e9777d0b7cef9e7aa2202dcd93347180c3dbf1d8b23586",
			"0001010203040506f8f7270ad50531f1cce652162a9134d5117c0886b278ef9d48a61427a50d3096",
			"8081828384858687a7d2c11404acedae651c1be42467e4ec2510c258593ab1556a43c1d6dcfac268"},
	} {
		a, err := NewRecordAEAD(make([]byte, v.n), make([]byte, 4))
		if err != nil {
			t.Fatal(err)
		}
		for n, want := range map[int]string{0: v.empty, 16: v.normal, 16384: v.large} {
			p := make([]byte, n)
			b, err := a.Seal([]byte{9}, 1, seq, 23, 0xfefd, p)
			if err != nil || b[0] != 9 || len(b) != n+25 {
				t.Fatal(n, err)
			}
			b = b[1:]
			if n == 16384 {
				sum := sha256.Sum256(b)
				check(t, sum[:], want)
			} else {
				check(t, b, want)
			}
			got, err := a.Open([]byte{1}, 1, seq, 23, 0xfefd, b)
			if err != nil || !bytes.Equal(got, append([]byte{1}, p...)) {
				t.Fatal(n, err)
			}
		}
		b := decode(t, v.peer)
		plain, err := a.Open(nil, 1, seq, 23, 0xfefd, b)
		if err != nil || !bytes.Equal(plain, make([]byte, 16)) {
			t.Fatal(err)
		}
		for i := range b {
			b[i] ^= 1
			if out, err := a.Open(nil, 1, seq, 23, 0xfefd, b); err == nil || out != nil {
				t.Fatal("unauthenticated", i)
			}
			b[i] ^= 1
		}
		for _, h := range []record.Header{{Epoch: 2, Sequence: seq, Type: 23, Version: 0xfefd}, {Epoch: 1, Sequence: seq + 1, Type: 23, Version: 0xfefd}, {Epoch: 1, Sequence: seq, Type: 22, Version: 0xfefd}, {Epoch: 1, Sequence: seq, Type: 23, Version: 0xfeff}} {
			if _, err = a.Open(nil, h.Epoch, h.Sequence, h.Type, h.Version, b); err == nil {
				t.Fatal(h)
			}
		}
		for _, bad := range [][]byte{b[:23], b[:39], make([]byte, 16409)} {
			if _, err = a.Open(nil, 1, seq, 23, 0xfefd, bad); err == nil {
				t.Fatal(len(bad))
			}
		}
		if _, err = a.Seal(nil, 1, 1<<48, 23, 0xfefd, nil); err == nil {
			t.Fatal("overflow")
		}
		if _, err = a.Seal(nil, 1, 0, 23, 0xfefd, make([]byte, 16385)); err == nil {
			t.Fatal("oversize")
		}
		p := make([]byte, 16, 40)
		got, err := a.Seal(p[:0], 1, seq, 23, 0xfefd, p)
		if err != nil {
			t.Fatal(err)
		}
		check(t, got, v.normal)
	}
	if _, err := NewRecordAEAD(make([]byte, 24), make([]byte, 4)); err == nil {
		t.Fatal("AES-192")
	}
}

func TestECDH(t *testing.T) {
	// RFC 7748 §6.1.
	a, err := ecdh.X25519().NewPrivateKey(decode(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := SharedSecret(a, tls.X25519, decode(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
	if err != nil {
		t.Fatal(err)
	}
	check(t, secret, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
	if _, err = SharedSecret(a, tls.X25519, make([]byte, 32)); err == nil {
		t.Fatal("zero result")
	}
	for _, g := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
		k, err := GenerateKey(g)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := GenerateKey(g)
		if err != nil {
			t.Fatal(err)
		}
		x, err := SharedSecret(k, g, peer.PublicKey().Bytes())
		if err != nil {
			t.Fatal(err)
		}
		y, err := SharedSecret(peer, g, k.PublicKey().Bytes())
		if err != nil || !bytes.Equal(x, y) {
			t.Fatal(g, err)
		}
	}
	// Scalar one and 379*G have a leading zero x-coordinate on P-256.
	var scalar [32]byte
	scalar[31] = 1
	k, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		t.Fatal(err)
	}
	scalar[30], scalar[31] = 1, 123
	p, err := ecdh.P256().NewPrivateKey(scalar[:])
	if err != nil {
		t.Fatal(err)
	}
	x, err := SharedSecret(k, tls.CurveP256, p.PublicKey().Bytes())
	if err != nil || len(x) != 32 || x[0] != 0 || !bytes.Equal(x, p.PublicKey().Bytes()[1:33]) {
		t.Fatal("fixed width", err)
	}
}

func TestSignatures(t *testing.T) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Sign(weak, tls.PSSWithSHA256, make([]byte, 32)); err == nil {
		t.Fatal("weak RSA")
	}
	for i, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for scheme, key := range map[tls.SignatureScheme]crypto.Signer{tls.SignatureScheme(0x0403 + 256*i): k, tls.SignatureScheme(0x0804 + i): r} {
			h, a, err := Signature(scheme)
			if err != nil {
				t.Fatal(err)
			}
			chosen, err := SelectSignature(key.Public(), a, []tls.SignatureScheme{0x0201, 0x0401, scheme})
			if err != nil || chosen != scheme {
				t.Fatal(err)
			}
			digest := h.New().Sum(nil)
			sig, err := Sign(key, scheme, digest)
			if err != nil || Verify(key.Public(), scheme, digest, sig) != nil {
				t.Fatal(scheme, err)
			}
			sig[0] ^= 1
			if Verify(key.Public(), scheme, digest, sig) == nil {
				t.Fatal("bad signature")
			}
			if a == RSA {
				wrong, err := rsa.SignPSS(rand.Reader, r, h, digest, &rsa.PSSOptions{SaltLength: 8})
				if err != nil || Verify(r.Public(), scheme, digest, wrong) == nil {
					t.Fatal("salt policy", err)
				}
			}
		}
	}
	for _, s := range []tls.SignatureScheme{0x0101, 0x0203, 0x0401, 0x0402, 0x0807} {
		if _, _, err = Signature(s); err == nil {
			t.Fatal(s)
		}
	}
	if _, ok := Lookup(0xcca9); ok {
		t.Fatal("unsupported suite")
	}
}

func TestRecordBufferOwnership(t *testing.T) {
	a, err := NewRecordAEAD(make([]byte, 16), make([]byte, 4))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("borrowed plaintext")
	h := record.Header{Type: record.ApplicationData, Version: record.VersionDTLS12, Epoch: 1, Length: uint16(len(plain) + Overhead)}
	header, err := h.Buffer()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.Seal(header, h.Epoch, h.Sequence, h.Type, h.Version, plain)
	if err != nil || &raw[0] != &header[0] || string(plain) != "borrowed plaintext" {
		t.Fatal("seal reallocated or modified input", err)
	}
	got, fragment, err := record.Parse(raw)
	if err != nil || got != h {
		t.Fatal(got, err)
	}
	bad := bytes.Clone(fragment)
	bad[len(bad)-1] ^= 1
	if out, err := a.OpenInPlace(h, bad); err != ErrAuthentication || out != nil {
		t.Fatal("unauthenticated output", err)
	}
	out, err := a.OpenInPlace(h, fragment)
	if err != nil || !bytes.Equal(out, plain) || &out[0] != &fragment[8] || cap(out) != len(out) {
		t.Fatal("unexpected plaintext storage", err)
	}
}
