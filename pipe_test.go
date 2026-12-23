// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const testControlPPID = 0x10203040

func configs(t testing.TB, rsaKey, large bool) (Config, Config) {
	t.Helper()
	var k crypto.Signer
	var err error
	if rsaKey {
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	must(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "peer.test"}, DNSNames: []string{"peer.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if large {
		cert.ExtraExtensions = []pkix.Extension{{Id: []int{1, 2, 3, 4}, Value: make([]byte, 65536)}}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, k.Public(), k)
	must(t, err)
	leaf, err := x509.ParseCertificate(der)
	must(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cfg := Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, RootCAs: pool, ClientCAs: pool, ServerName: "peer.test", ControlPPID: testControlPPID, HandshakeTimeout: 5 * time.Second, ShutdownTimeout: 2 * time.Second}
	return cfg, cfg
}

type frame struct {
	more bool
	b    []byte
	info sctp.MsgInfo
	err  error
}

type pipe struct {
	sctpTransport
	peer                        *pipe
	input                       chan frame
	stop                        chan struct{}
	once                        sync.Once
	gen                         atomic.Uint64
	aborted                     atomic.Bool
	active                      atomic.Uint32
	installed, retired, deleted atomic.Bool
	reserved                    atomic.Bool
	waits                       atomic.Uint32
	current                     frame
	hook                        func(frame) bool
	gate                        chan struct{}
}

func pipes() (*pipe, *pipe) {
	a := &pipe{input: make(chan frame, 512), stop: make(chan struct{})}
	b := &pipe{input: make(chan frame, 512), stop: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (p *pipe) RestartGeneration() uint64 { return p.gen.Load() }
func (p *pipe) Status() (*sctp.Status, error) {
	return &sctp.Status{State: sctp.StateEstablished, InStreams: 8, OutStreams: 8}, nil
}

func (p *pipe) AuthState() (*sctp.AuthState, error) {
	return &sctp.AuthState{Supported: true, ActiveKey: uint16(p.active.Load()), PartialReliability: true, LocalChunks: []uint8{0, 192}, PeerChunks: []uint8{0, 192}}, nil
}

func (p *pipe) MessageLimits() (*sctp.MessageLimits, error) {
	return &sctp.MessageLimits{ReadBuffer: 1 << 18, WriteBuffer: 1 << 18, PartialDeliveryPoint: 20000}, nil
}

func (p *pipe) peerAuth(i sctp.MsgInfo) auth.PeerAuthEvidence {
	return auth.PeerAuthEvidence{Known: true, KeyID: uint16(i.Rcv.Context)}
}

func (p *pipe) LocalAddr() net.Addr  { return &sctp.Addr{Port: 1} }
func (p *pipe) RemoteAddr() net.Addr { return &sctp.Addr{Port: 2} }
func (p *pipe) LocalAddrs() ([]netip.AddrPort, error) {
	return []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:1")}, nil
}

func (p *pipe) RemoteAddrs() ([]netip.AddrPort, error) {
	return []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:2")}, nil
}

func (p *pipe) Shutdown() error {
	select {
	case p.peer.input <- frame{err: io.EOF}:
	case <-p.peer.stop:
	case <-p.stop:
		return net.ErrClosed
	}
	return nil
}

func (p *pipe) Abort() error                                   { p.aborted.Store(true); return p.CloseWithTimeout(0) }
func (p *pipe) CloseWithTimeout(time.Duration) error           { p.once.Do(func() { close(p.stop) }); return nil }
func (p *pipe) RecvMsg(b []byte) (int, sctp.MsgInfo, error)    { return p.read(b, false) }
func (p *pipe) TryRecvMsg(b []byte) (int, sctp.MsgInfo, error) { return p.read(b, true) }
func (p *pipe) read(b []byte, try bool) (int, sctp.MsgInfo, error) {
	if len(p.current.b) == 0 {
		select {
		case p.current = <-p.input:
		default:
			if try {
				return 0, sctp.MsgInfo{}, syscall.EAGAIN
			}
			select {
			case p.current = <-p.input:
			case <-p.stop:
				return 0, sctp.MsgInfo{}, net.ErrClosed
			case <-p.peer.stop:
				select {
				case p.current = <-p.input:
				default:
					return 0, sctp.MsgInfo{}, io.EOF
				}
			}
		}
	}
	if p.current.err != nil {
		return 0, sctp.MsgInfo{}, p.current.err
	}
	n := copy(b, p.current.b[:min(317, len(p.current.b))])
	p.current.b = p.current.b[n:]
	i := p.current.info
	i.EOR = len(p.current.b) == 0 && !p.current.more
	return n, i, nil
}

func (p *pipe) SendMsgContext(ctx context.Context, b []byte, o sctp.SendOptions) (int, error) {
	h, _, err := record.Parse(b)
	if err != nil {
		return 0, err
	}
	if h.Type != record.ApplicationData && (o.Info.Stream != 0 || o.Info.Flags != 0 || o.Info.PPID != testControlPPID) || o.PR == nil || o.PR.Policy != sctp.PRNone {
		return 0, ErrUnexpectedMessage
	}
	if h.Epoch != uint16(p.active.Load()) || h.Type == record.ChangeCipherSpec && (!p.reserved.Load() || p.waits.Load() == 0) {
		return 0, ErrAuthKeyMismatch
	}
	f := frame{b: slices.Clone(b), info: sctp.MsgInfo{HasRcv: true, Rcv: sctp.RcvInfo{Stream: o.Info.Stream, PPID: o.Info.PPID, Unordered: o.Info.Flags&sctp.SendUnordered != 0, Context: p.active.Load()}}}
	if p.hook != nil && p.hook(f) {
		return len(b), nil
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-p.stop:
		return 0, net.ErrClosed
	case p.peer.input <- f:
		return len(b), nil
	}
}

func (p *pipe) BeginSendBarrier(context.Context) (sendBarrier, error) {
	if !p.reserved.CompareAndSwap(false, true) {
		return nil, errors.New("nested barrier")
	}
	return p, nil
}

func (p *pipe) Release() error {
	if !p.reserved.Swap(false) {
		return ErrUnexpectedMessage
	}
	return nil
}

func (p *pipe) SetAuthKey(id uint16, b []byte) error {
	if id != 1 || len(b) != 64 || p.installed.Swap(true) {
		return ErrAuthKeyMismatch
	}
	return nil
}

func (p *pipe) SetActiveAuthKey(id uint16) error {
	if !p.installed.Load() || id != 1 {
		return ErrAuthKeyMismatch
	}
	p.active.Store(1)
	return nil
}

func (p *pipe) DeactivateAuthKey(id uint16) error {
	if id != 0 || p.active.Load() != 1 {
		return ErrAuthKeyMismatch
	}
	p.retired.Store(true)
	return nil
}

func (p *pipe) DeleteAuthKey(id uint16) error {
	if id != 0 || !p.retired.Load() {
		return ErrAuthKeyMismatch
	}
	p.deleted.Store(true)
	return nil
}

func (p *pipe) WaitSenderDry(ctx context.Context) error {
	p.waits.Add(1)
	if p.gate != nil {
		select {
		case <-p.gate:
		case <-p.stop:
			return net.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func pair(t *testing.T, a, b Config) (*Conn, *Conn, *pipe, *pipe) {
	t.Helper()
	x, y := pipes()
	a, err := normalize(&a, true)
	must(t, err)
	b, err = normalize(&b, false)
	must(t, err)
	c, err := admit(x, a, true)
	must(t, err)
	s, err := admit(y, b, false)
	must(t, err)
	t.Cleanup(func() { _ = c.Abort(); _ = s.Abort() })
	return c, s, x, y
}

func connect(t *testing.T, c, s *Conn) {
	t.Helper()
	r := make(chan error, 1)
	go func() { r <- s.HandshakeContext(t.Context()) }()
	ce := c.HandshakeContext(t.Context())
	se := <-r
	if ce != nil || se != nil {
		t.Fatalf("client %v server %v", ce, se)
	}
}
