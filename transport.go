// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

type sctpTransport interface {
	RecvMsg([]byte) (int, sctp.MsgInfo, error)
	TryRecvMsg([]byte) (int, sctp.MsgInfo, error)
	SendMsgContext(context.Context, []byte, sctp.SendOptions) (int, error)
	BeginSendBarrier(context.Context) (sendBarrier, error)
	AuthState() (*sctp.AuthState, error)
	Status() (*sctp.Status, error)
	MessageLimits() (*sctp.MessageLimits, error)
	DefaultPrInfo() (*sctp.PrInfo, error)
	RestartGeneration() uint64
	Shutdown() error
	CloseWithTimeout(time.Duration) error
	Abort() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	LocalAddrs() ([]netip.AddrPort, error)
	RemoteAddrs() ([]netip.AddrPort, error)
}

// Only transports with trustworthy per-message attribution implement this.
type attribution interface {
	peerAuth(sctp.MsgInfo) auth.PeerAuthEvidence
}

type sendBarrier interface {
	SetAuthKey(uint16, []byte) error
	SetActiveAuthKey(uint16) error
	DeactivateAuthKey(uint16) error
	DeleteAuthKey(uint16) error
	WaitSenderDry(context.Context) error
	SendMsgContext(context.Context, []byte, sctp.SendOptions) (int, error)
	Release() error
}

// RFC 6083 §§4.2, 4.5. Check negotiated properties even on accepted sockets.
func admit(t sctpTransport, cfg Config, client bool) (conn *Conn, err error) {
	gen := t.RestartGeneration()
	defer func() {
		if gen != 0 || t.RestartGeneration() != gen || errors.Is(err, sctp.ErrAssociationRestarted) {
			conn, err = nil, ErrAssociationRestart
		}
	}()
	if gen != 0 {
		return nil, ErrAssociationRestart
	}
	status, err := t.Status()
	if err != nil {
		return nil, err
	}
	if status.State != sctp.StateEstablished || status.InStreams == 0 || status.OutStreams == 0 {
		return nil, ErrInvalidStream
	}
	a, err := t.AuthState()
	if err != nil {
		return nil, err
	}
	chunks := []uint8{0}
	if cfg.RequirePeerForwardTSNAuth == nil || *cfg.RequirePeerForwardTSNAuth || a.PartialReliability {
		chunks = append(chunks, 0xc0)
	}
	if err = a.RequireChunks(chunks...); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthRequired, err)
	}
	if a.ActiveKey != 0 {
		return nil, ErrAuthKeyMismatch
	}
	m, err := t.MessageLimits()
	if err != nil {
		return nil, err
	}
	if m.ReadBuffer < MaxRecordSize || m.WriteBuffer < MaxRecordSize || m.PartialDeliveryPoint < MaxRecordSize || m.FragmentsDisabled || m.Interleaving || a.Interleaving {
		return nil, fmt.Errorf("%w: incompatible SCTP message limits", ErrInvalidConfig)
	}
	if !a.PartialReliability {
		pr, err := t.DefaultPrInfo()
		if err != nil {
			return nil, err
		}
		if pr.Policy != sctp.PRNone {
			return nil, ErrInvalidConfig
		}
	}
	policy := auth.InteropOpenSSLCompat
	if cfg.InteropPolicy.RequirePeerFinishedNewAuthKey() {
		policy = auth.InteropStrict
	}
	_, known := t.(attribution)
	keys, err := auth.New(policy, known)
	if err != nil {
		return nil, err
	}
	writer, err := record.NewWriter(cfg.Limits.MaxRecordsPerEpoch)
	if err != nil {
		return nil, err
	}
	c := &Conn{
		raw: t, cfg: cfg, client: client, pr: a.PartialReliability,
		keys: keys, writer: writer, generation: gen,
		done: make(chan struct{}), ready: make(chan struct{}),
		senderDry: make(chan struct{}, 1), peerClosed: make(chan struct{}), write: make(chan struct{}, 1),
		incoming:  inbox{wake: make(chan struct{}, 1), done: make(chan struct{})},
		available: make(chan struct{}),
	}
	c.state.Store(&ConnectionState{
		InStreams: status.InStreams, OutStreams: status.OutStreams,
		InteropPolicy: cfg.InteropPolicy, RestartGeneration: gen,
	})
	c.lifetime, c.cancelLifetime = context.WithCancel(context.Background())
	if cfg.Observer != nil || cfg.ObserverContext != nil || cfg.Logger != nil {
		c.events = make(chan Event, 32)
	}
	return c, nil
}

func (c *Conn) options(m Message) sctp.SendOptions {
	o := sctp.SendOptions{Info: &sctp.SndInfo{Stream: m.Stream, PPID: m.PPID}}
	if c.pr {
		o.PR = &sctp.PrInfo{Policy: sctp.PRNone}
	}
	if m.Unordered {
		o.Info.Flags = sctp.SendUnordered
	}
	return o
}

func (c *Conn) sent(n int, err error, b []byte, stream uint16) error {
	if err = c.check(err); err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	c.stats.sent.Add(1)
	if c.events != nil {
		h, _, _ := record.Parse(b)
		c.emit(Event{Kind: EventRecordSent, Epoch: h.Epoch, Sequence: h.Sequence, Bytes: n, Stream: stream})
	}
	return nil
}

// Adapt the transport reservation to internal/auth's exclusive control sender.
type barrier struct {
	sendBarrier
	c *Conn
}

func (c *Conn) barrier(ctx context.Context) (*barrier, error) {
	if err := c.check(nil); err != nil {
		return nil, err
	}
	b, err := c.raw.BeginSendBarrier(ctx)
	if err = c.check(err); err != nil {
		if b != nil {
			_ = b.Release()
		}
		return nil, err
	}
	return &barrier{b, c}, nil
}

func (b *barrier) WaitSenderDry(ctx context.Context) error {
	b.c.stats.waits.Add(1)
	start := time.Now()
	err := b.sendBarrier.WaitSenderDry(ctx)
	b.c.stats.waitTime.Add(int64(time.Since(start)))
	if err = b.c.check(err); err != nil {
		return err
	}
	b.c.emit(Event{Kind: EventSenderDry})
	return nil
}

func (b *barrier) SendControl(ctx context.Context, p []byte) (int, error) {
	if err := b.c.check(nil); err != nil {
		return 0, err
	}
	n, err := b.SendMsgContext(ctx, p, b.c.options(Message{PPID: b.c.cfg.ControlPPID}))
	return n, b.c.sent(n, err, p, 0)
}

func (b *barrier) Release() error { return b.c.check(b.sendBarrier.Release()) }
