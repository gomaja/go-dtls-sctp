// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/binary"
	"errors"
)

const (
	FragmentHeaderSize   = 12
	maxHandshakeFragment = MaxPlaintext - FragmentHeaderSize
	MaxUint24            = 1<<24 - 1
)

var ErrFragment = errors.New("invalid DTLS handshake fragment")

type Fragment struct {
	Type     uint8
	Length   uint32
	Sequence uint16
	Offset   uint32
	Data     []byte
}

func read24(b []byte) uint32 { return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]) }
func put24(b []byte, n int)  { b[0], b[1], b[2] = byte(n>>16), byte(n>>8), byte(n) }

// CanonicalHeader requires a validated uint24 body length. RFC 6347 §4.2.6
// hashes the logical message as a single offset-zero fragment.
func CanonicalHeader(msgType uint8, seq uint16, bodyLen int) (h [12]byte) {
	if bodyLen < 0 || bodyLen > MaxUint24 {
		panic("handshake length outside uint24")
	}
	h[0] = msgType
	put24(h[1:], bodyLen)
	binary.BigEndian.PutUint16(h[4:], seq)
	put24(h[9:], bodyLen)
	return h
}

// FragmentHandshake emits one record payload per fragment (RFC 6347 §4.2.3).
func FragmentHandshake(typ uint8, seq uint16, body []byte) ([][]byte, error) {
	if len(body) > MaxUint24 {
		return nil, ErrFragment
	}
	h := CanonicalHeader(typ, seq, len(body))
	var out [][]byte
	for offset := 0; ; {
		n := min(len(body)-offset, maxHandshakeFragment)
		put24(h[6:], offset)
		put24(h[9:], n)
		out = append(out, append(h[:len(h):len(h)], body[offset:offset+n]...))
		offset += n
		if offset == len(body) {
			return out, nil
		}
	}
}

func (f Fragment) valid() bool {
	return f.Length <= MaxUint24 && f.Offset <= f.Length && len(f.Data) <= maxHandshakeFragment &&
		len(f.Data) <= int(f.Length-f.Offset) && (f.Length == 0 || len(f.Data) > 0)
}

// ParseFragments validates all packed structures before returning any views
// into the plaintext (RFC 6347 §§4.2.2–4.2.3).
func ParseFragments(b []byte) ([]Fragment, error) {
	if len(b) == 0 || len(b) > MaxPlaintext {
		return nil, ErrFragment
	}
	var fs []Fragment
	for len(b) > 0 {
		if len(b) < FragmentHeaderSize {
			return nil, ErrFragment
		}
		n := int(read24(b[9:]))
		if n > len(b)-FragmentHeaderSize {
			return nil, ErrFragment
		}
		end := FragmentHeaderSize + n
		f := Fragment{b[0], read24(b[1:]), binary.BigEndian.Uint16(b[4:]), read24(b[6:]), b[12:end:end]}
		if !f.valid() {
			return nil, ErrFragment
		}
		fs = append(fs, f)
		b = b[end:]
	}
	return fs, nil
}
