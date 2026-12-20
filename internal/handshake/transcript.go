// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package handshake

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"hash"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

// Transcript maintains independent snapshots for EMS, CertificateVerify
// and Finished. The zero value is ready for use. Do not copy after use.
type Transcript struct{ hashes [3]hash.Hash }

func (t *Transcript) Reset() {
	t.hashes = [3]hash.Hash{sha256.New(), sha512.New384(), sha512.New()}
}

// Add accepts complete logical messages only (RFC 6347 §4.2.6).
// A cookie challenge removes the first ClientHello and is itself excluded.
// HelloRequest is never authenticated (RFC 5246 §7.4.1.1).
func (t *Transcript) Add(typ uint8, seq uint16, body []byte) error {
	if len(body) > record.MaxUint24 {
		return ErrDecode
	}
	switch typ {
	case TypeHelloRequest:
		return nil
	case TypeHelloVerifyRequest:
		t.Reset()
		return nil
	}
	if t.hashes[0] == nil {
		t.Reset()
	}
	header := record.CanonicalHeader(typ, seq, len(body))
	for _, h := range t.hashes {
		h.Write(header[:])
		h.Write(body)
	}
	return nil
}

func (t *Transcript) Sum(h crypto.Hash) []byte {
	if t.hashes[0] == nil {
		t.Reset()
	}
	switch h {
	case crypto.SHA256:
		return t.hashes[0].Sum(nil)
	case crypto.SHA384:
		return t.hashes[1].Sum(nil)
	case crypto.SHA512:
		return t.hashes[2].Sum(nil)
	}
	return nil
}

// Derive consumes the pre-master secret immediately after ClientKeyExchange.
// install must synchronously preinstall key one under a send barrier.
// RFC 7627 §§3–4, RFC 6083 §4.8 and RFC 5246 §6.3.
func (t *Transcript) Derive(s cipher.Suite, pre []byte, client, server [32]byte, install func(*[64]byte) error) ([48]byte, cipher.TrafficKeys, error) {
	defer clear(pre)
	if known, ok := cipher.Lookup(s.ID); !ok || s != known || (len(pre) != 32 && len(pre) != 48) || install == nil {
		return [48]byte{}, cipher.TrafficKeys{}, ErrNegotiation
	}
	master := cipher.ExtendedMasterSecret(s.Hash, pre, t.Sum(s.Hash))
	defer clear(master[:])
	key := cipher.ExportSCTPAuthKey(s.Hash, master[:], client, server)
	defer clear(key[:])
	err := install(&key)
	clear(key[:])
	if err != nil {
		return [48]byte{}, cipher.TrafficKeys{}, err
	}
	keys, err := cipher.DeriveTrafficKeys(s, master[:], client, server)
	if err != nil {
		return [48]byte{}, cipher.TrafficKeys{}, err
	}
	return master, keys, nil
}
