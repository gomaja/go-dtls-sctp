// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package dtlssctp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

func kernelContext(t *testing.T) context.Context {
	t.Helper()
	if os.Getenv("DTLSSCTP_KERNEL") != "1" {
		t.Skip("set DTLSSCTP_KERNEL=1 in a Linux Docker container")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func loopback() *sctp.Addr { return &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}} }
func kernelPair(t *testing.T, ctx context.Context) (*Conn, *Conn) {
	t.Helper()
	a, b := configs(t, false, false)
	l, err := Listen("sctp4", loopback(), &b)
	must(t, err)
	t.Cleanup(func() { _ = l.Close() })
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err = l.AcceptContext(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	type result struct {
		conn *Conn
		err  error
	}
	ready := make(chan result, 1)
	go func() {
		s, err := l.Accept()
		if err == nil {
			err = s.HandshakeContext(ctx)
		}
		ready <- result{s, err}
	}()
	c, err := DialContext(ctx, "sctp4", loopback(), l.Addr().(*sctp.Addr), &a)
	must(t, err)
	t.Cleanup(func() { _ = c.Abort() })
	r := <-ready
	must(t, r.err)
	t.Cleanup(func() { _ = r.conn.Abort() })
	return c, r.conn
}

func checkKernel(t *testing.T, ctx context.Context, c *Conn) {
	t.Helper()
	a, err := c.raw.AuthState()
	must(t, err)
	must(t, a.RequireChunks(0, 0xc0))
	if a.ActiveKey != 1 || c.ConnectionState().PeerFinishedAuthKnown || c.Stats().AuthKeyUnknown != 1 {
		t.Fatal(a)
	}
	ips, err := c.LocalAddrs()
	must(t, err)
	peers, err := c.RemoteAddrs()
	must(t, err)
	if len(ips) == 0 || len(peers) == 0 || c.LocalAddr() == nil || c.RemoteAddr() == nil {
		t.Fatal("missing addresses")
	}
	barrier, err := c.raw.BeginSendBarrier(ctx)
	must(t, err)
	// A second delete must fail because AUTH key zero was already removed.
	err = barrier.DeleteAuthKey(0)
	must(t, barrier.Release())
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("second bootstrap deletion returned %v, want EINVAL", err)
	}
}

func TestKernelDial(t *testing.T) {
	ctx := kernelContext(t)
	c, s := kernelPair(t, ctx)
	checkKernel(t, ctx, c)
	checkKernel(t, ctx, s)
	exercise(t, c, s)
}

func TestKernelAcceptSurvivesPeerClose(t *testing.T) {
	ctx := kernelContext(t)
	a, b := configs(t, false, false)
	l, err := Listen("sctp4", loopback(), &b)
	must(t, err)
	defer func() { _ = l.Close() }()

	// Connect and immediately close a plain SCTP peer so admit() observes
	// a torn-down association on the accepted socket.
	plainCfg := &sctp.Config{InitMsg: sctp.InitMsg{OutStreams: 2, MaxInStreams: 2}}
	for range 3 {
		if raw, dialErr := plainCfg.Dial(ctx, "sctp4", loopback(), l.Addr().(*sctp.Addr)); dialErr == nil {
			_ = raw.Close()
		}
	}

	type result struct {
		conn *Conn
		err  error
	}
	ready := make(chan result, 1)
	go func() {
		s, acceptErr := l.AcceptContext(ctx)
		if acceptErr == nil {
			acceptErr = s.HandshakeContext(ctx)
		}
		ready <- result{s, acceptErr}
	}()
	c, err := DialContext(ctx, "sctp4", loopback(), l.Addr().(*sctp.Addr), &a)
	must(t, err)
	defer func() { _ = c.Abort() }()
	r := <-ready
	must(t, r.err)
	defer func() { _ = r.conn.Abort() }()
	checkKernel(t, ctx, c)
	checkKernel(t, ctx, r.conn)
}

func TestKernelAdopt(t *testing.T) {
	ctx := kernelContext(t)
	a, b := configs(t, true, false)
	cfg := socketConfig(sctp.Config{})
	l, err := cfg.Listen("sctp4", loopback())
	must(t, err)
	defer func() { _ = l.Close() }()
	dial, err := cfg.Dial(ctx, "sctp4", loopback(), l.Addr().(*sctp.Addr))
	must(t, err)
	defer func() { _ = dial.Abort() }()
	must(t, l.SetDeadline(time.Now().Add(time.Second)))
	accepted, err := l.AcceptSCTP()
	must(t, err)
	defer func() { _ = accepted.Abort() }()
	a.InteropPolicy = InteropStrict
	if _, err = Client(dial, &a); !errors.Is(err, ErrAuthKeyUnavailable) {
		t.Fatal(err)
	}
	a.InteropPolicy = InteropOpenSSLCompat
	c, err := Client(dial, &a)
	must(t, err)
	s, err := Server(accepted, &b)
	must(t, err)
	connect(t, c, s)
	checkKernel(t, ctx, c)
	checkKernel(t, ctx, s)
	exercise(t, c, s)
}

// In a dedicated Docker network namespace, suppress only this client's
// ABORT. A new endpoint on the same tuple exercises RFC 9260 §5.2.4.
func TestKernelRestart(t *testing.T) {
	ctx := kernelContext(t)
	if os.Getenv("DTLSSCTP_RESTART") != "1" {
		t.Skip("requires isolated privileged Docker and iptables")
	}
	c, s := kernelPair(t, ctx)
	restartPeer(t, ctx, c, s)
}

func restartPeer(t *testing.T, ctx context.Context, c, s *Conn) {
	t.Helper()
	from, to := c.LocalAddr().(*sctp.Addr), s.LocalAddr().(*sctp.Addr)
	rule := func(action string) error {
		args := []string{action, "INPUT", "-i", "lo", "-p", "sctp", "--sport", strconv.Itoa(int(from.Port)), "--dport", strconv.Itoa(int(to.Port)), "--chunk-types", "any", "ABORT", "-j", "DROP"}
		out, err := exec.Command("iptables", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("iptables: %w: %s", err, out)
		}
		return nil
	}
	must(t, rule("-I"))
	defer func() {
		if err := rule("-D"); err != nil {
			t.Error(err)
		}
	}()
	must(t, c.Abort())
	cfg := socketConfig(sctp.Config{})
	next, err := cfg.Dial(ctx, "sctp4", from, to)
	if next != nil {
		defer func() { _ = next.Abort() }()
	}
	if err != nil {
		t.Logf("replacement dial: %v", err)
	}
	_, err = s.ReadMessage(ctx)
	if !errors.Is(err, ErrAssociationRestart) || s.Stats().RestartAborts != 1 {
		t.Fatal(err, s.Stats())
	}
}

// Pause the server at its CCS barrier, after verifying the client Finished.
// Keep the real socket reader running through the replacement association.
type rolloverTransport struct {
	sctpTransport
	reached, done chan struct{}
}

type rolloverBarrier struct {
	sendBarrier
	reached, done chan struct{}
}

func (r rolloverTransport) BeginSendBarrier(ctx context.Context) (sendBarrier, error) {
	b, err := r.sctpTransport.BeginSendBarrier(ctx)
	if err != nil {
		return nil, err
	}
	return rolloverBarrier{b, r.reached, r.done}, nil
}

func (b rolloverBarrier) WaitSenderDry(ctx context.Context) error {
	close(b.reached)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.done:
		return net.ErrClosed
	}
}

func TestKernelRestartRollover(t *testing.T) {
	ctx := kernelContext(t)
	if os.Getenv("DTLSSCTP_RESTART") != "1" {
		t.Skip("requires isolated privileged Docker and iptables")
	}
	a, b := configs(t, false, false)
	l, err := Listen("sctp4", loopback(), &b)
	must(t, err)
	defer func() { _ = l.Close() }()
	cfg := socketConfig(sctp.Config{})
	raw, err := cfg.Dial(ctx, "sctp4", loopback(), l.Addr().(*sctp.Addr))
	must(t, err)
	defer func() { _ = raw.Abort() }()
	c, err := Client(raw, &a)
	must(t, err)
	defer func() { _ = c.Abort() }()
	s, err := l.AcceptContext(ctx)
	must(t, err)
	defer func() { _ = s.Abort() }()
	reached := make(chan struct{})
	s.raw = rolloverTransport{s.raw, reached, s.done}
	client, server := make(chan error, 1), make(chan error, 1)
	go func() { client <- c.HandshakeContext(ctx) }()
	go func() { server <- s.HandshakeContext(ctx) }()
	select {
	case <-reached:
	case err = <-client:
		t.Fatalf("client ended before rollover: %v", err)
	case err = <-server:
		t.Fatalf("server ended before rollover: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	restartPeer(t, ctx, c, s)
	if err = <-server; !errors.Is(err, ErrAssociationRestart) || s.ConnectionState().HandshakeComplete {
		t.Fatal(err)
	}
	if err = <-client; err == nil {
		t.Fatal("client opened during restart")
	}
}
