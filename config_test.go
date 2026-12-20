// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func TestConfig(t *testing.T) {
	a, _ := configs(t, false, false)
	a.HandshakeTimeout, a.ShutdownTimeout = 0, 0
	cfg, err := normalize(&a, true)
	must(t, err)
	if cfg.InteropPolicy != InteropDefault || cfg.ClientAuth != RequireAndVerifyClientCert || cfg.Limits.MaxRecordsPerEpoch != 1<<23 || cfg.Limits.MaxPendingBytes != 4<<20 || cfg.ShutdownTimeout != 5*time.Second || cfg.HandshakeTimeout != 15*time.Second {
		t.Fatal("defaults")
	}
	for _, bad := range []Limits{{MaxCertificates: -1},
		{MaxCertificateBytes: -1},
		{MaxHandshakeBytes: -1},
		{MaxHandshakeMessage: -1},
		{MaxPendingMessages: -1},
		{MaxPendingBytes: -1},
		{MaxDrainMessages: -1},
		{MaxFragments: -1},
		{MaxRecordsPerEpoch: 1},
		{MaxHandshakeBytes: 12},
		{MaxHandshakeMessage: record.MaxUint24 + 1}} {
		if !errors.Is(bad.defaults(), ErrInvalidConfig) {
			t.Fatal(bad)
		}
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.InteropPolicy = 3 },
		func(c *Config) { c.ClientAuth = 4 },
		func(c *Config) { c.HandshakeTimeout = -1 },
		func(c *Config) { c.ShutdownTimeout = -1 },
		func(c *Config) { c.RootCAs = nil },
		func(c *Config) { c.ServerName = "" },
		func(c *Config) { c.CipherSuites = []uint16{1} },
		func(c *Config) { c.CurvePreferences = []tls.CurveID{0} },
		func(c *Config) { c.SignatureSchemes = []tls.SignatureScheme{tls.PKCS1WithSHA1} },
		func(c *Config) { c.SCTP.NotificationHandler = func(sctp.Notification) error { return nil } },
	} {
		b := a
		change(&b)
		if _, err = normalize(&b, true); !errors.Is(err, ErrInvalidConfig) {
			t.Fatal(err)
		}
	}
}

type unattributed struct{ sctpTransport }

func TestAdmission(t *testing.T) {
	a, _ := configs(t, false, false)
	a.InteropPolicy = InteropStrict
	a, err := normalize(&a, true)
	must(t, err)
	x, _ := pipes()
	if _, err = admit(unattributed{x}, a, true); !errors.Is(err, ErrAuthKeyUnavailable) {
		t.Fatal(err)
	}
	x.active.Store(1)
	if _, err = admit(x, a, true); !errors.Is(err, ErrAuthKeyMismatch) {
		t.Fatal(err)
	}
	x.gen.Store(1)
	if _, err = admit(x, a, true); !errors.Is(err, ErrAssociationRestart) {
		t.Fatal(err)
	}
}

func TestAuthPolicy(t *testing.T) {
	for _, policy := range []InteropPolicy{InteropDefault, InteropStrict, InteropOpenSSLCompat} {
		a, b := configs(t, false, false)
		b.InteropPolicy = policy
		c, s, x, _ := pair(t, a, b)
		x.hook = func(f frame) bool {
			h, _, _ := record.Parse(f.b)
			if h.Epoch == 1 && h.Type == record.Handshake {
				f.info.Rcv.Context = 0
				x.peer.input <- f
				return true
			}
			return false
		}
		if policy == InteropStrict {
			go func() { _ = c.HandshakeContext(t.Context()) }()
			if err := s.HandshakeContext(t.Context()); !errors.Is(err, ErrAuthKeyMismatch) {
				t.Fatal(err)
			}
		} else {
			connect(t, c, s)
			if s.Stats().AuthCompatUsed != 1 || s.ConnectionState().PeerFinishedAuthKeyID != 0 {
				t.Fatal("key 0")
			}
		}
	}
}

func TestPeerAuthorization(t *testing.T) {
	for _, mode := range []string{"hostname", "authorization", "required", "optional", "none"} {
		t.Run(mode, func(t *testing.T) {
			a, b := configs(t, false, false)
			switch mode {
			case "hostname":
				a.ServerName = "other.test"
			case "authorization":
				a.VerifyConnection = func(ConnectionState) error { return net.ErrClosed }
			case "required":
				a.Certificates = nil
			case "optional":
				a.Certificates = nil
				b.ClientAuth = VerifyClientCertIfGiven
			case "none":
				b.ClientAuth = NoClientCert
				b.ClientCAs = nil
			}
			c, s, _, _ := pair(t, a, b)
			if mode == "optional" || mode == "none" {
				connect(t, c, s)
				if s.ConnectionState().MutualAuthentication {
					t.Fatal("unexpected mutual authentication")
				}
				return
			}
			if mode == "required" {
				c, s = s, c
			}
			go func() { _ = s.HandshakeContext(t.Context()) }()
			if err := c.HandshakeContext(t.Context()); !errors.Is(err, ErrHandshakeFailed) || c.ConnectionState().HandshakeComplete {
				t.Fatal(err)
			}
		})
	}
}

type slowObserver chan struct{}

func (o slowObserver) Observe(Event) { <-o }
func TestObserverDrops(t *testing.T) {
	a, b := configs(t, false, false)
	block := make(slowObserver)
	defer close(block)
	a.Observer = block
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	for i := range 50 {
		must(t, c.WriteMessage(t.Context(), Message{Payload: []byte{byte(i)}, PPID: 47}))
		m, err := s.ReadMessage(t.Context())
		must(t, err)
		if len(m.Payload) != 1 || m.Payload[0] != byte(i) {
			t.Fatal(i)
		}
	}
	if c.Stats().ObserverDrops == 0 {
		t.Fatal("observer failed to drop events")
	}
}

func TestRestart(t *testing.T) {
	for _, phase := range []string{"handshake", "traffic", "close"} {
		t.Run(phase, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, x, _ := pair(t, a, b)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if phase == "handshake" {
				x.gate = make(chan struct{})
				go func() { _ = c.HandshakeContext(ctx) }()
				go func() { _ = s.HandshakeContext(ctx) }()
			} else {
				if phase == "close" {
					x.hook = func(f frame) bool { return f.b[0] == record.Alert }
				}
				connect(t, c, s)
				if phase == "close" {
					go func() { _ = c.CloseContext(ctx) }()
				}
			}
			want := uint32(1)
			if phase == "close" {
				want = 2
			}
			for x.waits.Load() < want {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
			if phase == "traffic" {
				// RFC 6458 §6.1.1 uses native socket byte order for SCTP_ASSOC_CHANGE.
				var f frame
				f.b = make([]byte, 20)
				f.info.Notification = true
				binary.NativeEndian.PutUint16(f.b, uint16(sctp.EventAssocChange))
				binary.NativeEndian.PutUint32(f.b[4:], 20)
				binary.NativeEndian.PutUint16(f.b[8:], uint16(sctp.AssocRestart))
				x.input <- f
			} else {
				x.gen.Add(1)
				x.input <- frame{err: sctp.ErrAssociationRestarted}
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-c.done:
			}
			if !errors.Is(c.WriteMessage(ctx, Message{}), ErrAssociationRestart) || c.Stats().RestartAborts != 1 {
				t.Fatal(c.Stats())
			}
			if _, err := c.ReadMessage(ctx); !errors.Is(err, ErrAssociationRestart) {
				t.Fatal(err)
			}
			for !x.aborted.Load() {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Millisecond):
				}
			}
		})
	}
}

func TestShutdown(t *testing.T) {
	for _, mode := range []string{"truncation", "timeout", "drain"} {
		t.Run(mode, func(t *testing.T) {
			a, b := configs(t, false, false)
			c, s, x, _ := pair(t, a, b)
			if mode == "timeout" {
				x.hook = func(f frame) bool { return f.b[0] == record.Alert }
			}
			connect(t, c, s)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			switch mode {
			case "truncation":
				must(t, s.Abort())
				if _, err := c.ReadMessage(ctx); !errors.Is(err, ErrTruncated) {
					t.Fatal(err)
				}
			case "timeout":
				short, stop := context.WithTimeout(ctx, 20*time.Millisecond)
				defer stop()
				if err := c.CloseContext(short); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			case "drain":
				must(t, s.WriteMessage(ctx, Message{Payload: []byte("last"), Stream: 1, PPID: 47}))
				must(t, s.CloseContext(ctx))
				m, err := c.ReadMessage(ctx)
				must(t, err)
				if string(m.Payload) != "last" {
					t.Fatal(m)
				}
				if _, err = c.ReadMessage(ctx); !errors.Is(err, io.EOF) {
					t.Fatal(err)
				}
			}
		})
	}
}

type admissionProbe struct {
	*pipe
	auth   sctp.AuthState
	limits sctp.MessageLimits
	status sctp.Status
}

func (p *admissionProbe) AuthState() (*sctp.AuthState, error)         { return &p.auth, nil }
func (p *admissionProbe) Status() (*sctp.Status, error)               { return &p.status, nil }
func (p *admissionProbe) MessageLimits() (*sctp.MessageLimits, error) { return &p.limits, nil }
func (p *admissionProbe) DefaultPrInfo() (*sctp.PrInfo, error)        { return &sctp.PrInfo{}, nil }

func TestAdmissionCapabilities(t *testing.T) {
	a, _ := configs(t, false, false)
	cfg, err := normalize(&a, true)
	must(t, err)
	x, _ := pipes()
	status, err := x.Status()
	must(t, err)
	limits, err := x.MessageLimits()
	must(t, err)
	auth, err := x.AuthState()
	must(t, err)
	base := admissionProbe{x, *auth, *limits, *status}
	for _, tc := range []struct {
		change func(*admissionProbe)
		want   error
	}{
		{func(p *admissionProbe) { p.auth.LocalChunks = []uint8{192} }, ErrAuthRequired},
		{func(p *admissionProbe) { p.auth.PeerChunks = []uint8{0} }, ErrAuthRequired},
		{func(p *admissionProbe) { p.auth.Supported = false }, ErrAuthRequired},
		{func(p *admissionProbe) { p.auth.Interleaving = true }, ErrInvalidConfig},
		{func(p *admissionProbe) { p.limits.Interleaving = true }, ErrInvalidConfig},
		{func(p *admissionProbe) { p.limits.FragmentsDisabled = true }, ErrInvalidConfig},
		{func(p *admissionProbe) { p.limits.ReadBuffer = MaxRecordSize - 1 }, ErrInvalidConfig},
		{func(p *admissionProbe) { p.limits.WriteBuffer = MaxRecordSize - 1 }, ErrInvalidConfig},
		{func(p *admissionProbe) { p.limits.PartialDeliveryPoint = MaxRecordSize - 1 }, ErrInvalidConfig},
		{func(p *admissionProbe) { p.status.InStreams = 0 }, ErrInvalidStream},
		{func(p *admissionProbe) { p.status.OutStreams = 0 }, ErrInvalidStream},
		{func(p *admissionProbe) { p.status.State = 0 }, ErrInvalidStream},
	} {
		p := base
		tc.change(&p)
		if _, err := admit(&p, cfg, true); !errors.Is(err, tc.want) {
			t.Fatalf("got %v want %v", err, tc.want)
		}
	}
	base.auth.PeerChunks = []uint8{0}
	base.auth.PartialReliability = false
	if _, err := admit(&base, cfg, true); !errors.Is(err, ErrAuthRequired) {
		t.Fatal(err)
	}
	cfg.RequirePeerForwardTSNAuth = new(false)
	c, err := admit(&base, cfg, true)
	must(t, err)
	must(t, c.Abort())
}

type waitingObserver struct{ started, stopped chan struct{} }

func (o waitingObserver) ObserveContext(ctx context.Context, _ Event) {
	select {
	case <-o.started:
		return
	default:
		close(o.started)
	}
	<-ctx.Done()
	close(o.stopped)
}

func TestObserverCancellation(t *testing.T) {
	a, b := configs(t, false, false)
	observer := waitingObserver{make(chan struct{}), make(chan struct{})}
	a.ObserverContext = observer
	c, s, _, _ := pair(t, a, b)
	connect(t, c, s)
	select {
	case <-observer.started:
	case <-time.After(time.Second):
		t.Fatal("no observer event")
	}
	must(t, c.Close())
	select {
	case <-observer.stopped:
	case <-time.After(time.Second):
		t.Fatal("observer still blocked")
	}
}
