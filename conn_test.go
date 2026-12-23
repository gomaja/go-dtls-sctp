// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"testing"
	"time"

	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

func exercise(t *testing.T, c, s *Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// RFC 6083 §4.3. Application PPIDs are independent of the control PPID.
	ppids := [...]uint32{0, 0x89abcdef, 47, 42, 0xffffffff, 7}
	for i, n := range []int{0, 1, 16383, 257, 16384, 16385} {
		m := Message{bytes.Repeat([]byte{byte(i)}, n), uint16(i%3 + 1), ppids[i], i%2 == 1}
		err := c.WriteMessage(ctx, m)
		if n > MaxPlaintext {
			if !errors.Is(err, ErrMessageTooLarge) {
				t.Fatal(err)
			}
			continue
		}
		must(t, err)
		got, err := s.ReadMessage(ctx)
		must(t, err)
		if got.Stream != m.Stream || got.PPID != m.PPID || got.Unordered != m.Unordered || !bytes.Equal(got.Payload, m.Payload) {
			t.Fatal("message mismatch", i)
		}
	}
	if !errors.Is(c.WriteMessage(ctx, Message{Stream: c.ConnectionState().OutStreams}), ErrInvalidStream) {
		t.Fatal("stream")
	}
	r := make(chan error, 1)
	go func() { r <- s.CloseContext(ctx) }()
	must(t, c.CloseContext(ctx))
	must(t, <-r)
	if _, err := s.ReadMessage(ctx); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, suite := range []uint16{0xc02b, 0xc02c, 0xc02f, 0xc030} {
		a, b := configs(t, suite >= 0xc02f, suite == 0xc02c)
		for _, group := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
			t.Run(fmt.Sprintf("%x/%s", suite, group), func(t *testing.T) {
				a.CipherSuites = []uint16{suite}
				a.CurvePreferences = []tls.CurveID{group}
				if suite < 0xc02f && group != tls.CurveP256 {
					a.CurvePreferences = append(a.CurvePreferences, tls.CurveP256)
				}
				b.CurvePreferences = []tls.CurveID{group}
				c, s, x, y := pair(t, a, b)
				connect(t, c, s)
				for _, v := range []*Conn{c, s} {
					state := v.ConnectionState()
					if !state.MutualAuthentication || state.CipherSuite != suite || state.Curve != group || state.ValidUntil.IsZero() || !state.LocalCertPresented || !state.PeerFinishedAuthKnown || state.PeerFinishedAuthKeyID != 1 || state.ActiveAuthKeyID != 1 || !state.ExtendedMasterSecret || !state.SecureRenegotiation {
						t.Fatal(state)
					}
					state.PeerCertificates[0] = nil
					state.VerifiedChains[0][0] = nil
					if v.ConnectionState().PeerCertificates[0] == nil || v.ConnectionState().VerifiedChains[0][0] == nil {
						t.Fatal("mutable snapshot")
					}
				}
				if !x.deleted.Load() || !y.deleted.Load() {
					t.Fatal("bootstrap still accepted")
				}
				exercise(t, c, s)
			})
		}
	}
}

func TestCallbacks(t *testing.T) {
	a, b := configs(t, false, false)
	cert := a.Certificates[0]
	a.Certificates = nil
	b.Certificates = nil
	a.ServerName = "127.0.0.1"
	var key, logs bytes.Buffer
	a.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	a.KeyLogWriter = &key
	b.GetCertificate = func(i *ClientHelloInfo) (*tls.Certificate, error) {
		if i.ServerName != "" {
			return nil, errors.New("IP SNI")
		}
		return &cert, nil
	}
	a.GetClientCertificate = func(i *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if len(i.SignatureSchemes) == 0 {
			return nil, ErrInvalidConfig
		}
		return &cert, nil
	}
	checked := false
	a.VerifyPeerCertificate = func(raw [][]byte, chains [][]*x509.Certificate) error {
		checked = len(raw) == 1 && len(chains) == 1
		return nil
	}
	a.VerifyConnection = func(s ConnectionState) error {
		if !checked || !s.HandshakeComplete {
			return ErrHandshakeFailed
		}
		return nil
	}
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	if !regexp.MustCompile(`^CLIENT_RANDOM [0-9a-f]{64} [0-9a-f]{96}\n$`).Match(key.Bytes()) {
		t.Fatal("key log format")
	}
	exercise(t, c, s)
}

func TestEarlyApplication(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, x, y := pair(t, a, b)
	held := make(chan frame, 1)
	y.hook = func(f frame) bool {
		h, _, _ := record.Parse(f.b)
		if h.Type == record.Handshake && h.Epoch == 1 {
			held <- f
			return true
		}
		return false
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r := make(chan error, 1)
	go func() { r <- c.HandshakeContext(ctx) }()
	must(t, s.HandshakeContext(ctx))
	for i := range 2 {
		must(t, s.WriteMessage(ctx, Message{[]byte{byte(i)}, 1, 47, false}))
	}
	for c.Stats().BufferedMessages != 2 {
		select {
		case err := <-r:
			t.Fatalf("published before Finished: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if c.ConnectionState().HandshakeComplete {
		t.Fatal("early open")
	}
	x.input <- <-held
	must(t, <-r)
	for i := range 2 {
		m, err := c.ReadMessage(ctx)
		must(t, err)
		if !slices.Equal(m.Payload, []byte{byte(i)}) {
			t.Fatal(m)
		}
	}
}

func TestRenegotiation(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, x, y := pair(t, a, b)
	replies := make(chan frame, 2)
	inspect := func(f frame) bool {
		if f.b[0] == record.Alert {
			select {
			case replies <- f:
			default:
			}
		}
		return false
	}
	x.hook, y.hook = inspect, inspect
	connect(t, c, s)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, v := range []*Conn{s, c} {
		typ := uint8(hs.TypeHelloRequest)
		var body []byte
		if v == c {
			typ = hs.TypeClientHello
			var err error
			body, err = hs.NewClientHello("peer.test").Marshal()
			must(t, err)
		}
		parts, err := record.FragmentHandshake(typ, 0, body)
		must(t, err)
		must(t, v.lock(ctx))
		err = v.control(ctx, record.Handshake, parts[0])
		v.unlock()
		must(t, err)
		select {
		case f := <-replies:
			h, p, err := record.Parse(f.b)
			must(t, err)
			if h.Epoch != 1 {
				t.Fatal("unprotected response")
			}
			plain, err := v.rx.Load().Open(nil, h.Epoch, h.Sequence, h.Type, h.Version, p)
			must(t, err)
			alert, err := hs.ParseAlert(plain)
			must(t, err)
			if alert.Level != hs.Warning || alert.Description != hs.NoRenegotiation {
				t.Fatal(alert)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	exercise(t, c, s)
}

func TestCookieRetry(t *testing.T) {
	a, b := configs(t, false, false)
	c, _, x, y := pair(t, a, b)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	go func() { _ = c.HandshakeContext(ctx) }()
	get := func() record.Fragment {
		select {
		case f := <-y.input:
			_, body, err := record.Parse(f.b)
			must(t, err)
			fs, err := record.ParseFragments(body)
			must(t, err)
			return fs[0]
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return record.Fragment{}
		}
	}
	first := get()
	body, err := (hs.HelloVerifyRequest{Version: record.VersionDTLS10, Cookie: []byte("cookie")}).Marshal()
	must(t, err)
	parts, err := record.FragmentHandshake(hs.TypeHelloVerifyRequest, 0, body)
	must(t, err)
	raw, err := (record.Header{Type: record.Handshake, Version: record.VersionDTLS10, Length: uint16(len(parts[0]))}).Marshal(parts[0])
	must(t, err)
	var f frame
	f.info.HasRcv = true
	f.b = raw
	x.input <- f
	retry := get()
	offer, err := hs.ParseClientHello(first.Data)
	must(t, err)
	offer.Cookie = []byte("cookie")
	want, err := offer.Marshal()
	must(t, err)
	if retry.Sequence != 1 || !bytes.Equal(retry.Data, want) {
		t.Fatal("changed offer")
	}
	x.input <- f
	if err = c.HandshakeContext(ctx); !errors.Is(err, ErrHandshakeFailed) {
		t.Fatal(err)
	}
}

// Exercise the entire client transcript after a cookie retry. The scripted
// challenger advances its outbound sequence before using the server engine.
func TestCookieHandshake(t *testing.T) {
	a, b := configs(t, false, false)
	c, s, _, _ := pair(t, a, b)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	go s.pump()
	done := make(chan error, 1)
	go func() { done <- c.HandshakeContext(ctx) }()
	assembler, err := record.NewReassembler(s.cfg.Limits.reassembly())
	must(t, err)
	x := exchange{Conn: s, ctx: ctx, flight: &hs.Flight{RequireClientCert: true},
		assembler: assembler, local: hs.Server, peer: hs.Client, snapshot: s.ConnectionState()}
	defer clear(x.master[:])
	first, err := x.receive(hs.TypeClientHello)
	must(t, err)
	must(t, x.commit(first))
	body, err := (hs.HelloVerifyRequest{Version: VersionDTLS12, Cookie: []byte{0, 1, 2}}).Marshal()
	must(t, err)
	_, err = x.flight.Challenge(VersionDTLS12, 0, body)
	must(t, err)
	parts, err := record.FragmentHandshake(hs.TypeHelloVerifyRequest, 0, body)
	must(t, err)
	must(t, s.control(ctx, record.Handshake, parts[0]))
	x.seq++
	must(t, x.runServer())
	must(t, x.authorize())
	must(t, <-done)
	if !c.ConnectionState().MutualAuthentication {
		t.Fatal("incomplete retry handshake")
	}
}
