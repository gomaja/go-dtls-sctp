// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package cipher

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/gomaja/go-dtls-sctp/internal/record"
)

const Overhead = 8 + 16 // RFC 5288 §3
var ErrAuthentication = errors.New("DTLS authentication failed")

// RecordAEAD holds one directional key. Its sender owns sequence allocation.
type RecordAEAD struct {
	gcm cipher.AEAD
	iv  [4]byte
}

func NewRecordAEAD(key, iv []byte) (*RecordAEAD, error) {
	if len(key) != 16 && len(key) != 32 || len(iv) != 4 {
		return nil, ErrUnsupported
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &RecordAEAD{gcm, [4]byte(iv)}, nil
}

// RFC 5246 §6.2.3.3 and RFC 6347 §§4.1.2.1, 4.1.2.4 authenticate the actual record
// number and plaintext length, independent of the transmitted nonce.
func aad(epoch uint16, seq uint64, typ uint8, version uint16, n int) (b [13]byte) {
	binary.BigEndian.PutUint64(b[:], uint64(epoch)<<48|seq)
	b[8] = typ
	binary.BigEndian.PutUint16(b[9:], version)
	binary.BigEndian.PutUint16(b[11:], uint16(n))
	return b
}

// Seal appends to dst. Each (key, epoch, sequence) is single-use
// (RFC 5288 §§3, 6.1, Errata 4694).
func (a *RecordAEAD) Seal(dst []byte, epoch uint16, seq uint64, typ uint8, version uint16, plain []byte) ([]byte, error) {
	if seq > record.MaxSequence || len(plain) > record.MaxPlaintext {
		return nil, record.ErrRecord
	}
	ad := aad(epoch, seq, typ, version, len(plain))
	var nonce [12]byte
	copy(nonce[:], a.iv[:])
	copy(nonce[4:], ad[:8])
	// Stage plaintext before writing the prefix so dst may reuse its storage.
	start := len(dst)
	dst = slices.Grow(dst, len(plain)+Overhead)[:start+len(plain)+Overhead]
	copy(dst[start+8:], plain)
	copy(dst[start:], nonce[4:])
	return a.gcm.Seal(dst[:start+8], nonce[:], dst[start+8:start+8+len(plain)], ad[:]), nil
}

// Open uses the peer's explicit nonce (RFC 5288 §3). It appends only
// authenticated plaintext, leaving dst intact on failure.
func (a *RecordAEAD) Open(dst []byte, epoch uint16, seq uint64, typ uint8, version uint16, fragment []byte) ([]byte, error) {
	if seq > record.MaxSequence || len(fragment) < Overhead || len(fragment) > record.MaxPlaintext+Overhead {
		return nil, ErrAuthentication
	}
	ad := aad(epoch, seq, typ, version, len(fragment)-Overhead)
	var nonce [12]byte
	copy(nonce[:], a.iv[:])
	copy(nonce[4:], fragment[:8])
	plain, err := a.gcm.Open(nil, nonce[:], fragment[8:], ad[:])
	if err != nil {
		return nil, ErrAuthentication
	}
	if dst == nil {
		return plain, nil
	}
	defer clear(plain)
	return append(dst, plain...), nil
}
