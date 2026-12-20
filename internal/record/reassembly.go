// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package record

type Limits struct {
	MaxHandshakeMessage, MaxHandshakeBytes, MaxFragments int
}

// Reassembler accepts one direction of an ordered handshake. RFC 6083
// §§3.5, 4.4 allows strict contiguous progress without a retransmit queue.
type Reassembler struct {
	limits                 Limits
	next                   uint32
	remaining, count, used int
	typ                    uint8
	buf                    []byte
}

func NewReassembler(l Limits) (*Reassembler, error) {
	if l.MaxHandshakeMessage == 0 {
		l.MaxHandshakeMessage = 1 << 20
	}
	if l.MaxHandshakeBytes == 0 {
		l.MaxHandshakeBytes = 2 << 20
	}
	if l.MaxFragments == 0 {
		l.MaxFragments = 1024
	}
	if l.MaxHandshakeMessage < 0 || l.MaxHandshakeMessage > MaxUint24 || l.MaxHandshakeBytes < l.MaxHandshakeMessage || l.MaxFragments < 1 {
		return nil, ErrFragment
	}
	return &Reassembler{limits: l, remaining: l.MaxHandshakeBytes}, nil
}

// Add transfers ownership of a completed body to the caller. The cumulative
// byte budget is charged once per logical body, before allocating it.
func (r *Reassembler) Add(f Fragment) (body []byte, complete bool, err error) {
	if !f.valid() || uint32(f.Sequence) != r.next || int(f.Offset) != r.used || r.count >= r.limits.MaxFragments {
		return nil, false, ErrFragment
	}
	n := int(f.Length)
	if r.count == 0 {
		if n > r.limits.MaxHandshakeMessage || n > r.remaining {
			return nil, false, ErrFragment
		}
		r.remaining -= n
		r.typ = f.Type
		r.buf = make([]byte, n)
	} else if f.Type != r.typ || n != len(r.buf) {
		return nil, false, ErrFragment
	}
	r.count++
	r.used += copy(r.buf[r.used:], f.Data)
	if r.used < n {
		return nil, false, nil
	}
	body, r.buf = r.buf, nil
	r.used, r.count = 0, 0
	r.next++
	return body, true, nil
}

// AddRequest starts each renegotiation attempt at message_seq zero
// (historical RFC 6347 §4.2.2), retaining the cumulative byte budget.
func (r *Reassembler) AddRequest(f Fragment) (bool, error) {
	_, complete, err := r.Add(f)
	if complete {
		r.next = 0
	}
	return complete, err
}
