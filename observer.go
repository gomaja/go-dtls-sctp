// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"time"
)

// Observer receives best-effort events serially on one worker per connection.
// Observe must return promptly. Close does not wait for this worker. A blocked
// observer or logger retains the worker and connection until it returns.
type Observer interface{ Observe(Event) }

// ContextObserver receives a context canceled when the connection terminates.
// Final queued events may arrive with an already canceled context.
type ContextObserver interface{ ObserveContext(context.Context, Event) }
type Event struct {
	Time      time.Time
	Kind      EventKind
	Epoch     uint16
	Sequence  uint64
	Stream    uint16
	Bytes     int
	AuthKeyID uint16
	AuthKnown bool
	Err       error
}

type EventKind uint8

const (
	EventHandshakeStart EventKind = iota + 1
	EventHandshakeComplete
	EventSenderDry
	EventAuthInstalled
	EventAuthSwitched
	EventAuthRetired
	EventRecordSent
	EventRecordReceived
	EventClosing
	EventClosed
	EventRestart
)

func (c *Conn) emit(e Event) {
	if c.events == nil {
		return
	}
	e.Time = time.Now()
	select {
	case c.events <- e:
	default:
		c.stats.drops.Add(1)
	}
}

func (c *Conn) observe() {
	for {
		select {
		case e := <-c.events:
			c.deliver(e)
		case <-c.done:
			for {
				select {
				case e := <-c.events:
					c.deliver(e)
				default:
					return
				}
			}
		}
	}
}

func (c *Conn) deliver(e Event) {
	if l := c.cfg.Logger; l != nil {
		l.DebugContext(c.observerCtx, "dtlssctp", "event", e.Kind, "epoch", e.Epoch, "bytes", e.Bytes, "stream", e.Stream, "auth_known", e.AuthKnown, "auth_key_id", e.AuthKeyID)
	}
	if o := c.cfg.ObserverContext; o != nil {
		o.ObserveContext(c.observerCtx, e)
	} else if o := c.cfg.Observer; o != nil {
		o.Observe(e)
	}
}
