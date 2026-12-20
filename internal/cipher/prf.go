// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package cipher

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"hash"
)

// PRF implements RFC 5246 §5. A(0) is label || seed without a NUL.
// The output must be disjoint from the inputs.
func PRF(out []byte, h crypto.Hash, secret []byte, label string, seed []byte) error {
	var newHash func() hash.Hash
	switch h {
	case crypto.SHA256:
		newHash = sha256.New
	case crypto.SHA384:
		newHash = sha512.New384
	default:
		return ErrUnsupported
	}
	mac := hmac.New(newHash, secret)
	writeSeed := func() { mac.Write([]byte(label)); mac.Write(seed) }
	var a, block [sha512.Size384]byte
	defer clear(a[:])
	defer clear(block[:])
	writeSeed()
	for len(out) > 0 {
		ai := mac.Sum(a[:0])
		mac.Reset()
		mac.Write(ai)
		writeSeed()
		out = out[copy(out, mac.Sum(block[:0])):]
		mac.Reset()
		mac.Write(ai)
	}
	mac.Reset()
	return nil
}

// derive is used only with a validated suite hash. An invalid hash is a
// programming error and must never silently yield a zero secret.
func derive(out []byte, h crypto.Hash, secret []byte, label string, seed []byte) {
	if err := PRF(out, h, secret, label, seed); err != nil {
		panic(err)
	}
}

// ExtendedMasterSecret uses the transcript through ClientKeyExchange,
// before CertificateVerify (RFC 7627 §§3–4).
func ExtendedMasterSecret(h crypto.Hash, preMasterSecret, sessionHash []byte) (master [48]byte) {
	derive(master[:], h, preMasterSecret, "extended master secret", sessionHash)
	return master
}

type TrafficKeys struct {
	ClientWriteKey, ServerWriteKey []byte
	ClientWriteIV, ServerWriteIV   [4]byte
}

func (k *TrafficKeys) Clear() {
	clear(k.ClientWriteKey)
	clear(k.ServerWriteKey)
	clear(k.ClientWriteIV[:])
	clear(k.ServerWriteIV[:])
}

// DeriveTrafficKeys consumes no MAC keys for AEAD and reverses the randoms
// relative to the exporter (RFC 5246 §6.3, RFC 5288 §3).
func DeriveTrafficKeys(s Suite, master []byte, client, server [32]byte) (TrafficKeys, error) {
	if known, ok := Lookup(s.ID); !ok || known != s || len(master) != 48 {
		return TrafficKeys{}, ErrUnsupported
	}
	n := s.KeyLen
	var block [72]byte
	defer clear(block[:])
	derive(block[:2*n+8], s.Hash, master, "key expansion", append(server[:], client[:]...))
	return TrafficKeys{
		ClientWriteKey: append([]byte(nil), block[:n]...),
		ServerWriteKey: append([]byte(nil), block[n:2*n]...),
		ClientWriteIV:  [4]byte(block[2*n:]),
		ServerWriteIV:  [4]byte(block[2*n+4:]),
	}, nil
}

// VerifyData excludes this Finished (RFC 5246 §7.4.9, RFC 6347 §4.2.6).
func VerifyData(h crypto.Hash, master []byte, isClient bool, transcriptHash []byte) (out [12]byte) {
	label := "server finished"
	if isClient {
		label = "client finished"
	}
	derive(out[:], h, master, label, transcriptHash)
	return out
}

func VerifyFinished(expected [12]byte, received []byte) bool {
	return len(received) == len(expected) && subtle.ConstantTimeCompare(expected[:], received) == 1
}

// ExportSCTPAuthKey uses an absent context, including no context length
// (RFC 5705 §4, RFC 6083 §§4.8, 5).
func ExportSCTPAuthKey(h crypto.Hash, master []byte, client, server [32]byte) (out [64]byte) {
	derive(out[:], h, master, "EXPORTER_DTLS_OVER_SCTP", append(client[:], server[:]...))
	return out
}
