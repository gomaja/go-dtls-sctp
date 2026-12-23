// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/auth"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

type packet struct {
	h        record.Header
	msg      Message
	evidence auth.PeerAuthEvidence
	boundary bool
}

type receiver struct {
	c       *Conn
	buf     [MaxRecordSize + 1]byte
	used    int
	first   sctp.MsgInfo
	initial bool
}

func (c *Conn) notification(p []byte) error {
	n, err := sctp.ParseNotification(p)
	if err != nil {
		return ErrMalformedRecord
	}
	switch v := n.(type) {
	case *sctp.AssocChange:
		if v.State == sctp.AssocRestart {
			return ErrAssociationRestart
		}
		if v.State != sctp.AssocCommUp && v.State != sctp.AssocShutdownComplete {
			return ErrTruncated
		}
	case *sctp.SenderDry:
		select {
		case c.senderDry <- struct{}{}:
		default:
		}
	case *sctp.AuthEvent:
		if v.Indication == sctp.AuthNoAuth {
			return ErrAuthRequired
		}
	case *sctp.SendFailed, *sctp.PartialDelivery:
		return ErrTruncated
	}
	return nil
}

// Linux can queue send failures before SCTP_RESTART (RFC 9260 §5.2.4.1,
// Erratum 7387). Once delivery has failed, discard pending input only to
// classify the terminal cause. The same bound applies during CCS and alerts.
func (r *receiver) classifyFailure(cause error) error {
	c := r.c
	budget := c.cfg.Limits.MaxDrainMessages
	for count := 0; ; count++ {
		if err := c.check(nil); err != nil {
			return err
		}
		n, i, err := c.raw.TryRecvMsg(r.buf[:])
		if err = c.check(err); err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, io.EOF) {
				return cause
			}
			return errors.Join(cause, err)
		}
		if n <= 0 || n > len(r.buf) {
			return cause
		}
		if i.Notification && i.EOR && errors.Is(c.notification(r.buf[:n]), ErrAssociationRestart) {
			return c.check(ErrAssociationRestart)
		}
		if count >= budget {
			return limit("restart classification", budget, count+1)
		}
	}
}

// One reader retains partial delivery across EAGAIN. RFC 6458 §§5.3.5,
// 6.1 and 9.13. No second goroutine ever tries to finish a partial read.
func (r *receiver) read(try bool) (packet, error) {
	c := r.c
	notifications := 0
	for {
		if err := c.check(nil); err != nil {
			return packet{}, err
		}
		recv := c.raw.RecvMsg
		if try {
			recv = c.raw.TryRecvMsg
		}
		n, i, err := recv(r.buf[r.used:])
		if err = c.check(err); err != nil {
			if r.used != 0 && err == io.EOF {
				return packet{}, ErrTruncated
			}
			if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ENOTCONN) {
				return packet{}, errors.Join(ErrTruncated, err)
			}
			return packet{}, err
		}
		if n <= 0 {
			return packet{}, ErrTruncated
		}
		if n > MaxRecordSize-r.used {
			return packet{}, ErrMessageTooLarge
		}
		if i.Notification {
			if !i.EOR {
				return packet{}, ErrMalformedRecord
			}
			if err = c.notification(r.buf[r.used : r.used+n]); err != nil {
				if errors.Is(err, ErrTruncated) {
					err = r.classifyFailure(err)
				}
				return packet{}, c.check(err)
			}
			notifications++
			if notifications > c.cfg.Limits.MaxDrainMessages {
				return packet{}, limit("notifications", c.cfg.Limits.MaxDrainMessages, notifications)
			}
			continue
		}
		if !i.HasRcv {
			return packet{}, ErrMalformedRecord
		}
		if r.used == 0 {
			r.first = i
		}
		first := r.first.Rcv
		if i.Rcv.Stream != first.Stream || i.Rcv.PPID != first.PPID || i.Rcv.Unordered != first.Unordered || i.Rcv.SSN != first.SSN {
			return packet{}, ErrMalformedRecord
		}
		r.used += n
		if !i.EOR {
			continue
		}
		raw := r.buf[:r.used]
		r.used = 0
		h, _, err := record.Parse(raw)
		if err != nil || h.Epoch > 1 {
			return packet{}, ErrMalformedRecord
		}
		d := record.Delivery{HasRcv: true, EOR: true, Stream: first.Stream, Unordered: first.Unordered, InboundStreams: c.state.Load().InStreams}
		h, p, err := record.Receive(raw, d, h.Epoch, r.initial)
		if err != nil {
			return packet{}, ErrMalformedRecord
		}
		// Only the initial record framing is flexible for ClientHello
		// (RFC 8996 §§4 and 5) and HelloVerifyRequest (RFC 6347 §4.2.1).
		// Reassembly checks offsets and the hello parser checks negotiation.
		if r.initial {
			r.initial = false
			if h.Type == record.Handshake && h.Epoch == 0 {
				fs, err := record.ParseFragments(p)
				if err != nil {
					return packet{}, ErrMalformedRecord
				}
				last := fs[len(fs)-1]
				r.initial = last.Sequence == 0 && (last.Type == hs.TypeClientHello || last.Type == hs.TypeHelloVerifyRequest) &&
					int(last.Offset)+len(last.Data) < int(last.Length)
			}
		}
		item := packet{h: h, msg: Message{Payload: slices.Clone(p), Stream: first.Stream, PPID: first.PPID, Unordered: first.Unordered}}
		if source, ok := c.raw.(attribution); ok {
			item.evidence = source.peerAuth(r.first)
		}
		c.stats.received.Add(1)
		c.emit(Event{Kind: EventRecordReceived, Epoch: h.Epoch, Sequence: h.Sequence, Bytes: len(raw), Stream: first.Stream})
		return item, nil
	}
}

// Keep space for a full unfragmented handshake flight, CCS and an alert
// even if the application has only one pending message slot. Both classes
// share the byte limit. The drain and inbox enforce the same limits.
type occupancy struct {
	data, control, bytes int
}

func (u *occupancy) add(p packet, l Limits) bool {
	if len(p.msg.Payload) > l.MaxPendingBytes-u.bytes {
		return false
	}
	if p.h.Type == record.ApplicationData {
		if u.data >= l.MaxPendingMessages {
			return false
		}
		u.data++
	} else {
		if u.control >= max(8, l.MaxPendingMessages) {
			return false
		}
		u.control++
	}
	u.bytes += len(p.msg.Payload)
	return true
}

func (u *occupancy) remove(p packet) {
	if p.h.Type == record.ApplicationData {
		u.data--
	} else {
		u.control--
	}
	u.bytes -= len(p.msg.Payload)
}

// The single consumer drains this FIFO before observing the pump result.
type inbox struct {
	mu         sync.Mutex
	packets    []packet
	used       occupancy
	wake, done chan struct{}
	err        error
}

// Called only after both the peer alert boundary and pump completion.
// go-sctp returns bare EOF on orderly shutdown. A joined error, local
// descriptor close or any records beyond that boundary are not success.
func (q *inbox) outcome() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err == nil {
		return ErrTruncated
	}
	if q.err != io.EOF {
		return q.err
	}
	if len(q.packets) != 0 {
		return ErrUnexpectedMessage
	}
	return nil
}

func (c *Conn) post(p packet) bool {
	q, l := &c.incoming, c.cfg.Limits
	q.mu.Lock()
	if c.terminal.Load() != nil {
		q.mu.Unlock()
		return false
	}
	if !q.used.add(p, l) {
		q.mu.Unlock()
		_ = c.terminate(ErrLimitExceeded)
		return false
	}
	q.packets = append(q.packets, p)
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

func (c *Conn) pump() {
	q := &c.incoming
	err := c.receiveLoop()
	q.mu.Lock()
	q.err = err
	close(q.done)
	q.mu.Unlock()
}

func (c *Conn) receiveLoop() error {
	r := receiver{c: c, initial: true}
	for {
		p, err := r.read(false)
		if err != nil {
			return err
		}
		if p.h.Type == record.ChangeCipherSpec || p.h.Type == record.Alert {
			if err = r.drain(p); err != nil {
				return err
			}
		} else if !c.post(p) {
			return c.check(nil)
		}
	}
}

// RFC 6083 §§4.7, 4.9. Only a complete drain can mark the close
// boundary. The dispatcher can act on a fatal alert before that point.
func (r *receiver) drain(candidate packet) error {
	batch := []packet{candidate}
	throughAlert := 0
	if candidate.h.Type == record.Alert {
		throughAlert = 1
	}
	publish := func(n int) error {
		for _, item := range batch[:n] {
			if !r.c.post(item) {
				return r.c.check(nil)
			}
		}
		batch = batch[n:]
		throughAlert = 0
		return nil
	}
	l := r.c.cfg.Limits
	var used occupancy
	timeout := r.c.cfg.ShutdownTimeout
	if candidate.h.Type == record.ChangeCipherSpec && !r.c.state.Load().HandshakeComplete {
		timeout = r.c.cfg.HandshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	var timer *time.Timer
	for count := 0; ; count++ {
		p, err := r.read(true)
		for errors.Is(err, syscall.EAGAIN) && r.used != 0 {
			// RFC 6458 §9.13. Publish in FIFO order before waiting for EOR.
			// Keep the original deadline and budgets across every EAGAIN.
			if err = publish(throughAlert); err != nil {
				return err
			}
			if timer == nil {
				timer = time.AfterFunc(time.Until(deadline), func() {
					_ = r.c.terminate(ErrTruncated)
				})
				defer timer.Stop()
			}
			p, err = r.read(false)
		}
		if errors.Is(err, syscall.EAGAIN) || err == io.EOF {
			batch[len(batch)-1].boundary = true
			if postErr := publish(len(batch)); postErr != nil {
				return postErr
			}
			if err == io.EOF {
				return io.EOF
			}
			return nil
		}
		switch {
		case err != nil:
		case count >= l.MaxDrainMessages:
			err = limit("drain", l.MaxDrainMessages, count+1)
		case !used.add(p, l):
			err = ErrLimitExceeded
		case candidate.h.Type == record.ChangeCipherSpec && p.h.Epoch == 0:
			// No outstanding epoch-zero application data in a full handshake.
			if p.h.Type == record.Alert {
				err = remoteAlert(p.msg.Payload)
			} else {
				err = ErrUnexpectedMessage
			}
		default:
			r.c.stats.drained.Add(1)
			batch = append(batch, p)
			if p.h.Type == record.Alert {
				throughAlert = len(batch)
			}
			continue
		}
		// A queued ABORT or COMM_LOST must not replace the peer's alert.
		if postErr := publish(throughAlert); postErr != nil {
			return postErr
		}
		return err
	}
}

func (c *Conn) next(ctx context.Context) (packet, error) {
	q := &c.incoming
	for {
		q.mu.Lock()
		if len(q.packets) > 0 {
			p := q.packets[0]
			q.packets[0] = packet{}
			q.packets = q.packets[1:]
			q.used.remove(p)
			q.mu.Unlock()
			return p, c.check(nil)
		}
		err := q.err
		q.mu.Unlock()
		if err != nil {
			if err == io.EOF {
				err = ErrTruncated
			}
			return packet{}, c.check(err)
		}
		select {
		case <-ctx.Done():
			return packet{}, ctx.Err()
		case <-c.done:
			return packet{}, c.check(nil)
		case <-q.wake:
		case <-q.done:
		}
	}
}

func (c *Conn) open(p packet) (Message, error) {
	a := c.rx.Load()
	if p.h.Epoch != 1 || a == nil {
		return Message{}, ErrUnexpectedMessage
	}
	if p.evidence.Known && (p.h.Type == record.ApplicationData || c.state.Load().HandshakeComplete) && p.evidence.KeyID != 1 {
		return Message{}, ErrAuthKeyMismatch
	}
	c.received[1]++
	if c.received[1] > c.cfg.Limits.MaxRecordsPerEpoch {
		return Message{}, ErrKeyExhausted
	}
	plain, err := a.OpenInPlace(p.h, p.msg.Payload)
	if err != nil {
		c.stats.decrypt.Add(1)
		return Message{}, err
	}
	p.msg.Payload = plain
	return p.msg, c.check(nil)
}
