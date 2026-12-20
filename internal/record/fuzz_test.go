// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Synthetic DTLS 1.2 ClientHello from OpenSSL's in-memory BIO.
const helloSeed = "16feff000000000000000000760100006a000000000000006afefd119c473a75c7b5465cd4f66557e99afa82b8221ae484342494dde13c76b9c8b200000002c02b0100003eff01000100000b00020100000a00080006001d001700180016000000170000000d000600040403080400000011000f00000c6578616d706c652e74657374"

func FuzzRecordHeader(f *testing.F) {
	b, _ := hex.DecodeString(helloSeed)
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, p, err := Parse(b)
		if err != nil {
			return
		}
		encoded, err := h.Marshal(p)
		if err != nil || !bytes.Equal(b, encoded) {
			t.Fatal("round trip")
		}
	})
}
func FuzzHandshakeFragment(f *testing.F) {
	b, _ := hex.DecodeString(helloSeed)
	f.Add(b[13:])
	f.Add(make([]byte, 12))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs, err := ParseFragments(b)
		if err != nil {
			return
		}
		n := 0
		for _, v := range fs {
			if !v.valid() {
				t.Fatal(v)
			}
			n += 12 + len(v.Data)
		}
		if n != len(b) {
			t.Fatal(n)
		}
	})
}
func FuzzHandshakeReassembly(f *testing.F) {
	a := CanonicalHeader(14, 0, 0)
	f.Add(a[:], []byte{})
	b, _ := hex.DecodeString(helloSeed)
	f.Add(b[13:], a[:])
	f.Add([]byte{1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 1}, []byte{1, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0, 1, 2})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		r, err := NewReassembler(Limits{32768, 65536, 16})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range [][]byte{a, b} {
			fs, err := ParseFragments(p)
			if err != nil {
				return
			}
			for _, v := range fs {
				got, done, err := r.Add(v)
				if err != nil {
					return
				}
				if done && (len(got) != int(v.Length) || r.buf != nil) {
					t.Fatal("incomplete body")
				}
			}
		}
	})
}
