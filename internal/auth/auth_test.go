// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

var errTest = errors.New("barrier failure")

type fake struct {
	calls       []string
	fail, short string
	active      uint16
	key         []byte
}

func (b *fake) op(name string) error {
	b.calls = append(b.calls, name)
	if b.fail == name {
		return errTest
	}
	return nil
}
func (b *fake) SetAuthKey(id uint16, key []byte) error {
	b.key = key
	if len(key) != 64 || key[0] != 7 {
		return ErrState
	}
	return b.op(fmt.Sprint("install", id))
}
func (b *fake) SetActiveAuthKey(id uint16) error {
	b.active = id
	return b.op(fmt.Sprint("active", id))
}
func (b *fake) DeactivateAuthKey(id uint16) error   { return b.op(fmt.Sprint("deactivate", id)) }
func (b *fake) DeleteAuthKey(id uint16) error       { return b.op(fmt.Sprint("delete", id)) }
func (b *fake) WaitSenderDry(context.Context) error { return b.op("dry") }
func (b *fake) SendControl(_ context.Context, p []byte) (int, error) {
	name := fmt.Sprintf("send%d/%d", p[0], b.active)
	n := len(p)
	if name == b.short {
		n--
	}
	return n, b.op(name)
}
func (b *fake) Release() error {
	if b.key != nil && b.key[0] != 0 {
		return ErrState
	}
	return b.op("release")
}
func (b *fake) switchKey(t *testing.T, s *State) error {
	t.Helper()
	wire, err := (record.Header{Type: 20, Version: 0xfefd, Length: 1}).Marshal([]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	return s.Switch(t.Context(), b, wire, func() ([]byte, error) {
		if err := b.op("protect"); err != nil {
			return nil, err
		}
		return (record.Header{Type: 22, Version: 0xfefd, Epoch: 1, Length: 48}).Marshal(make([]byte, 48))
	})
}

func installed(t *testing.T, p Policy) (*State, *fake) {
	t.Helper()
	s, err := New(p, true)
	if err != nil || s.Phase() != Bootstrap {
		t.Fatal(err)
	}
	b := new(fake)
	key := [64]byte{7, 8, 9}
	if err = s.Preinstall(b, &key); err != nil || key != [64]byte{} || s.Phase() != Preinstalled || b.active != 0 {
		t.Fatal(err)
	}
	return s, b
}

func TestRollover(t *testing.T) {
	if NextAuthKeyID(65535) != 1 || NextAuthKeyID(0) != 1 || NextAuthKeyID(1) != 2 {
		t.Fatal("key ID")
	}
	for _, server := range []bool{false, true} {
		s, b := installed(t, InteropStrict)
		accept := func() {
			if err := s.AcceptFinished(b, PeerAuthEvidence{1, true}, true); err != nil {
				t.Fatal(err)
			}
		}
		want := []string{"install1", "release"}
		if server {
			accept()
			if s.Phase() != Preinstalled {
				t.Fatal("retired before CCS")
			}
			want = append(want, "release")
		}
		if err := b.switchKey(t, s); err != nil {
			t.Fatal(err)
		}
		want = append(want, "dry", "send20/0", "active1")
		if server {
			want = append(want, "deactivate0", "delete0")
		}
		want = append(want, "protect", "send22/1")
		if !server {
			if s.Phase() != Switched {
				t.Fatal("retired before peer Finished")
			}
			want = append(want, "release")
			accept()
			want = append(want, "deactivate0", "delete0")
		}
		want = append(want, "release")
		if s.Phase() != Established || !slices.Equal(want, b.calls) {
			t.Fatal(b.calls)
		}
	}
}
func TestEvidence(t *testing.T) {
	if _, err := New(InteropStrict, false); !errors.Is(err, ErrAuthKeyUnavailable) {
		t.Fatal(err)
	}
	if _, err := New(InteropOpenSSLCompat, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []Policy{InteropStrict, InteropOpenSSLCompat} {
		for _, e := range []PeerAuthEvidence{{0, false}, {0, true}, {1, true}, {2, true}} {
			for _, valid := range []bool{true, false} {
				s, b := installed(t, p)
				err := s.AcceptFinished(b, e, valid)
				ok := valid && (e.Known && e.KeyID == 1 || p == InteropOpenSSLCompat && (!e.Known || e.KeyID == 0))
				if (err == nil) != ok {
					t.Fatal(p, e, valid, err)
				}
				if p == InteropStrict && valid && !e.Known && !errors.Is(err, ErrAuthKeyUnavailable) {
					t.Fatal(err)
				}
				got, verified := s.PeerFinished()
				if verified != ok || ok && got != e || !ok && s.Phase() != Failed {
					t.Fatal(got, verified)
				}
			}
		}
	}
}

func TestTerminalFailures(t *testing.T) {
	for _, fail := range []string{"install1", "release"} {
		s, err := New(InteropStrict, true)
		if err != nil {
			t.Fatal(err)
		}
		key := [64]byte{7}
		if err = s.Preinstall(&fake{fail: fail}, &key); !errors.Is(err, errTest) || key != [64]byte{} || s.Phase() != Failed {
			t.Fatal(fail, err)
		}
	}
	for _, fail := range []string{"dry", "send20/0", "active1", "protect", "send22/1", "deactivate0", "delete0", "release"} {
		s, b := installed(t, InteropStrict)
		if err := s.AcceptFinished(b, PeerAuthEvidence{1, true}, true); err != nil {
			t.Fatal(err)
		}
		b.calls = nil
		b.fail = fail
		if err := b.switchKey(t, s); !errors.Is(err, errTest) || s.Phase() != Failed {
			t.Fatal(fail, err)
		}
		if b.calls[len(b.calls)-1] != "release" || fail != "release" && b.calls[len(b.calls)-2] != fail {
			t.Fatal(b.calls)
		}
		b.fail = ""
		if err := b.switchKey(t, s); err == nil {
			t.Fatal("retried failed transition")
		}
	}
	for _, short := range []string{"send20/0", "send22/1"} {
		s, b := installed(t, InteropStrict)
		b.short = short
		if err := b.switchKey(t, s); !errors.Is(err, io.ErrShortWrite) || s.Phase() != Failed {
			t.Fatal(short, err)
		}
	}
}

// wireBarrier records the actual control messages and their selected key.
type wireBarrier struct {
	fake
	installed [64]byte
	wire      []byte
	evidence  PeerAuthEvidence
}

func (b *wireBarrier) SetAuthKey(id uint16, key []byte) error {
	if id != 1 || len(key) != 64 {
		return ErrState
	}
	b.key = key
	copy(b.installed[:], key)
	return nil
}
func (b *wireBarrier) SendControl(ctx context.Context, p []byte) (int, error) {
	b.wire = slices.Clone(p)
	b.evidence = PeerAuthEvidence{b.active, true}
	return b.fake.SendControl(ctx, p)
}

// Exercise independent associations concurrently, including a peer that
// supplies the wrong Finished inside an otherwise authenticated record.
func TestProtectedRollover(t *testing.T) {
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			invalid := i%2 == 1
			suite, _ := cipher.Lookup(0xc02b)
			var transcript handshake.Transcript
			var client, server, pre [32]byte
			rand.Read(client[:])
			rand.Read(server[:])
			rand.Read(pre[:])
			if err := transcript.Add(handshake.TypeClientKeyExchange, 1, append([]byte{32}, client[:]...)); err != nil {
				t.Fatal(err)
			}
			sender, err := New(InteropStrict, true)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := New(InteropStrict, true)
			if err != nil {
				t.Fatal(err)
			}
			tx, rx := new(wireBarrier), new(wireBarrier)
			other := pre
			master, keys, err := transcript.Derive(suite, pre[:], client, server, func(k *[64]byte) error { return sender.Preinstall(tx, k) })
			if err != nil {
				t.Fatal(err)
			}
			defer keys.Clear()
			defer clear(master[:])
			peerMaster, peerKeys, err := transcript.Derive(suite, other[:], client, server, func(k *[64]byte) error { return peer.Preinstall(rx, k) })
			if err != nil {
				t.Fatal(err)
			}
			defer peerKeys.Clear()
			defer clear(peerMaster[:])
			if tx.installed != rx.installed || tx.installed == [64]byte{} {
				t.Fatal("different exporter keys")
			}
			// Complete the client flight before computing the server snapshot.
			if err = rx.switchKey(t, peer); err != nil {
				t.Fatal(err)
			}
			prior := transcript.Sum(suite.Hash)
			sent := cipher.VerifyData(suite.Hash, peerMaster[:], true, prior)
			want := cipher.VerifyData(suite.Hash, master[:], true, prior)
			if err = sender.AcceptFinished(tx, PeerAuthEvidence{1, true}, cipher.VerifyFinished(want, sent[:])); err != nil {
				t.Fatal(err)
			}
			if err = transcript.Add(handshake.TypeFinished, 2, sent[:]); err != nil {
				t.Fatal(err)
			}
			w, err := record.NewWriter(0)
			if err != nil {
				t.Fatal(err)
			}
			h, err := w.Reserve(record.ChangeCipherSpec, 1)
			if err != nil {
				t.Fatal(err)
			}
			ccs, err := h.Marshal([]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			err = sender.Switch(t.Context(), tx, ccs, func() ([]byte, error) {
				if err := w.Switch(); err != nil {
					return nil, err
				}
				verify := cipher.VerifyData(suite.Hash, master[:], false, transcript.Sum(suite.Hash))
				if invalid {
					verify[0] ^= 1
				}
				parts, err := record.FragmentHandshake(handshake.TypeFinished, 2, verify[:])
				if err != nil {
					return nil, err
				}
				a, err := cipher.NewRecordAEAD(keys.ServerWriteKey, keys.ServerWriteIV[:])
				if err != nil {
					return nil, err
				}
				h, err := w.Reserve(record.Handshake, len(parts[0])+cipher.Overhead)
				if err != nil {
					return nil, err
				}
				fragment, err := a.Seal(nil, h.Epoch, h.Sequence, h.Type, h.Version, parts[0])
				if err != nil {
					return nil, err
				}
				return h.Marshal(fragment)
			})
			if err != nil {
				t.Fatal(err)
			}
			h, fragment, err := record.Receive(tx.wire, record.Delivery{HasRcv: true, EOR: true, InboundStreams: 1}, 1, false)
			if err != nil {
				t.Fatal(err)
			}
			a, err := cipher.NewRecordAEAD(peerKeys.ServerWriteKey, peerKeys.ServerWriteIV[:])
			if err != nil {
				t.Fatal(err)
			}
			plain, err := a.Open(nil, h.Epoch, h.Sequence, h.Type, h.Version, fragment)
			if err != nil {
				t.Fatal(err)
			}
			fs, err := record.ParseFragments(plain)
			if err != nil || len(fs) != 1 || fs[0].Type != handshake.TypeFinished {
				t.Fatal(err)
			}
			expected := cipher.VerifyData(suite.Hash, peerMaster[:], false, transcript.Sum(suite.Hash))
			err = peer.AcceptFinished(rx, tx.evidence, cipher.VerifyFinished(expected, fs[0].Data))
			if invalid {
				if err == nil || peer.Phase() != Failed || slices.Contains(rx.calls, "deactivate0") {
					t.Fatal("invalid Finished retired key zero")
				}
			} else if err != nil || peer.Phase() != Established {
				t.Fatal("valid Finished rejected", err)
			}
		})
	}
}
