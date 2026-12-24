// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"testing"
)

func TestHeader(t *testing.T) {
	for _, seq := range []uint64{0, 1, 1 << 32, 0x010203040506, MaxSequence} {
		h := Header{ApplicationData, VersionDTLS12, 1, seq, 1}
		raw, err := h.Marshal([]byte{9})
		if err != nil {
			t.Fatal(err)
		}
		if seq == 0x010203040506 && !bytes.Equal(raw, []byte{23, 254, 253, 0, 1, 1, 2, 3, 4, 5, 6, 0, 1, 9}) {
			t.Fatalf("%x", raw)
		}
		got, p, err := Parse(raw)
		if err != nil || got != h || !bytes.Equal(p, []byte{9}) {
			t.Fatal(got, err)
		}
		for _, bad := range [][]byte{raw[:12], raw[:13], append(raw, 1), append(raw, raw...)} {
			if _, _, err = Parse(bad); err == nil {
				t.Fatal("length accepted")
			}
		}
	}
	h := Header{Handshake, VersionDTLS12, 1, MaxSequence, 18432}
	b, err := h.Marshal(make([]byte, h.Length))
	if err != nil || len(b) != 18445 {
		t.Fatal(err)
	}
	if _, _, err = Parse(b); err != nil {
		t.Fatal(err)
	}
	b[12]++
	if _, _, err = Parse(append(b, 0)); err == nil {
		t.Fatal("oversize ciphertext")
	}
	for _, bad := range []Header{{Handshake, VersionDTLS12, 1, MaxSequence + 1, 1}, {19, VersionDTLS12, 1, 0, 1}, {Handshake, 0, 1, 0, 1}, {ApplicationData, VersionDTLS12, 0, 0, 1}, {Handshake, VersionDTLS12, 0, 0, 16385}, {Alert, VersionDTLS10, 1, 0, 1}} {
		if _, err := bad.Marshal(make([]byte, bad.Length)); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestDeliveryAndWriter(t *testing.T) {
	d := Delivery{HasRcv: true, EOR: true, InboundStreams: 2}
	h := Header{Handshake, VersionDTLS10, 0, 0, 12}
	p := CanonicalHeader(1, 0, 0)
	b, err := h.Marshal(p[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Receive(b, d, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Receive(b, d, 0, false); err == nil {
		t.Fatal("legacy after hello")
	}
	for _, bad := range []Delivery{{false, true, false, 0, 2}, {true, false, false, 0, 2}, {true, true, true, 0, 2}, {true, true, false, 1, 2}, {true, true, false, 2, 2}} {
		if _, _, err = Receive(b, bad, 0, true); err == nil {
			t.Fatal(bad)
		}
	}
	w, err := NewWriter(3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Reserve(Handshake, 12); err != nil {
		t.Fatal(err)
	}
	if err = w.Switch(); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		got, err := w.Reserve(ApplicationData, 24)
		if err != nil || got.Epoch != 1 || got.Sequence != uint64(i) {
			t.Fatal(got, err)
		}
	}
	if _, err = w.Reserve(ApplicationData, 24); err == nil {
		t.Fatal("closure capacity exhausted")
	}
	for _, typ := range []uint8{Alert, Handshake, ChangeCipherSpec} {
		if _, err = w.Reserve(typ, 26); err == nil {
			t.Fatal("used close slot", typ)
		}
	}
	if _, err = w.ReserveClose(26); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Reserve(Alert, 26); err == nil || w.Switch() == nil {
		t.Fatal("reused epoch")
	}
}

func TestFragments(t *testing.T) {
	h := CanonicalHeader(11, 0xabcd, 0x123456)
	if h != [12]byte{11, 0x12, 0x34, 0x56, 0xab, 0xcd, 0, 0, 0, 0x12, 0x34, 0x56} {
		t.Fatal(h)
	}
	r, err := NewReassembler(Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range []int{0, 1, 16372, 16373, 65537} {
		body := bytes.Repeat([]byte{byte(i)}, n)
		parts, err := FragmentHandshake(11, uint16(i), body)
		if err != nil || len(parts) != max(1, (n+16371)/16372) {
			t.Fatal(n, err)
		}
		for j, b := range parts {
			fs, err := ParseFragments(b)
			if err != nil || len(fs) != 1 {
				t.Fatal(err)
			}
			got, done, err := r.Add(fs[0])
			if err != nil || done != (j == len(parts)-1) || done && (!bytes.Equal(got, body) || r.buf != nil) {
				t.Fatal(n, j, err)
			}
		}
	}
	a := CanonicalHeader(14, 0, 0)
	z := CanonicalHeader(20, 1, 12)
	packed := append(append(a[:], z[:]...), make([]byte, 12)...)
	if fs, err := ParseFragments(packed); err != nil || len(fs) != 2 {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, packed[:11], packed[:35], append(packed, 0), make([]byte, MaxPlaintext+1)} {
		if _, err := ParseFragments(bad); err == nil {
			t.Fatal("bad packing")
		}
	}
}

func TestReassemblyGuards(t *testing.T) {
	for _, l := range []Limits{{-1, 2, 1}, {1, -1, 1}, {1, 2, -1}, {3, 2, 1}} {
		if _, err := NewReassembler(l); err == nil {
			t.Fatal(l)
		}
	}
	r, err := NewReassembler(Limits{4, 5, 2})
	if err != nil {
		t.Fatal(err)
	}
	first := Fragment{11, 4, 0, 0, []byte{1, 2}}
	if _, _, err = r.Add(first); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Fragment{first, {11, 4, 0, 1, []byte{1}}, {11, 4, 0, 3, []byte{1}}, {11, 4, 1, 2, []byte{1}}, {12, 4, 0, 2, []byte{1}}, {11, 3, 0, 2, []byte{1}}, {11, 4, 0, 2, nil}, {11, 4, 0, 2, []byte{1, 2, 3}}, {11, 4, 0, 0xffffffff, []byte{1}}} {
		if _, _, err = r.Add(bad); err == nil {
			t.Fatal(bad)
		}
	}
	if _, ok, err := r.Add(Fragment{11, 4, 0, 2, []byte{3, 4}}); !ok || err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Fragment{first, {11, 2, 1, 0, []byte{1}}, {11, 5, 1, 0, []byte{1}}} {
		if _, _, err = r.Add(bad); err == nil || r.buf != nil {
			t.Fatal("allocated before limit check")
		}
	}
	r, err = NewReassembler(Limits{4, 4, 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = r.Add(first); err != nil {
		t.Fatal(err)
	}
	if _, _, err = r.Add(Fragment{11, 4, 0, 2, []byte{3, 4}}); err == nil {
		t.Fatal("fragment count")
	}
}

func TestRequestReassemblyBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limits Limits
		reject int
	}{
		{"fragment", Limits{4, 5, 1}, 1},
		{"message", Limits{1, 5, 2}, 0},
		{"cumulative", Limits{2, 3, 2}, 2},
		{"two attempts", Limits{2, 4, 2}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NewReassembler(tc.limits)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 4 {
				complete, err := r.AddRequest(Fragment{Type: 1, Length: 2, Offset: uint32(i % 2), Data: []byte{1}})
				if i == tc.reject {
					if err == nil {
						t.Fatal("limit ignored", i)
					}
					return
				}
				if err != nil || complete != (i%2 == 1) {
					t.Fatal(i, complete, err)
				}
			}
		})
	}
}

func TestParseBoundsFragment(t *testing.T) {
	h := Header{ApplicationData, VersionDTLS12, 1, 1, 1}
	raw, err := h.Marshal([]byte{42})
	if err != nil {
		t.Fatal(err)
	}
	n := len(raw)
	raw = append(raw, 99)
	_, p, err := Parse(raw[:n])
	if err != nil || len(p) != cap(p) {
		t.Fatalf("fragment length %d capacity %d: %v", len(p), cap(p), err)
	}
	if v := append(p, 0); v[0] != 42 || raw[n] != 99 {
		t.Fatal("append overwrote the next record")
	}
}
