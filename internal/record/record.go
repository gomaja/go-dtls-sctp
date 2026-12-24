// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package record implements DTLS 1.2 framing for reliable SCTP delivery.
package record

import (
	"encoding/binary"
	"errors"
)

// RFC 6347 §4.1 and RFC 5246 §§6.2.1, 6.2.3.
const (
	VersionDTLS12          = 0xfefd
	VersionDTLS10          = 0xfeff
	HeaderSize             = 13
	MaxPlaintext           = 1 << 14
	MaxCiphertextExpansion = 2048
	MaxRecordSize          = HeaderSize + MaxPlaintext + MaxCiphertextExpansion
	MaxSequence            = 1<<48 - 1
	ChangeCipherSpec       = 20
	Alert                  = 21
	Handshake              = 22
	ApplicationData        = 23
)

var ErrRecord = errors.New("invalid DTLS record")

type Header struct {
	Type           uint8
	Version, Epoch uint16
	Sequence       uint64
	Length         uint16
}

func (h Header) valid() bool {
	if h.Type < ChangeCipherSpec || h.Type > ApplicationData || h.Sequence > MaxSequence || int(h.Length) > MaxRecordSize-HeaderSize {
		return false
	}
	// RFC 6347 §4.2.1 and RFC 9325 §3.1.2. Legacy framing is
	// restricted further by the initial hello parser, never negotiated.
	if h.Version != VersionDTLS12 && (h.Version != VersionDTLS10 || h.Type != Handshake || h.Epoch != 0) {
		return false
	}
	return h.Epoch != 0 || (h.Length <= MaxPlaintext && h.Type != ApplicationData && h.Length != 0)
}

// Marshal encodes a header with the exact declared payload.
func (h Header) Marshal(fragment []byte) ([]byte, error) {
	if len(fragment) != int(h.Length) {
		return nil, ErrRecord
	}
	b, err := h.Buffer()
	if err != nil {
		return nil, err
	}
	return append(b, fragment...), nil
}

// Buffer encodes the header and reserves space for the declared fragment.
func (h Header) Buffer() ([]byte, error) {
	if !h.valid() {
		return nil, ErrRecord
	}
	b := make([]byte, HeaderSize, HeaderSize+int(h.Length))
	b[0] = h.Type
	binary.BigEndian.PutUint16(b[1:], h.Version)
	binary.BigEndian.PutUint64(b[3:], uint64(h.Epoch)<<48|h.Sequence)
	binary.BigEndian.PutUint16(b[11:], h.Length)
	return b, nil
}

// Parse accepts one complete SCTP user message (RFC 6083 §4.1).
// The returned fragment borrows raw, with capacity limited to this record.
func Parse(raw []byte) (Header, []byte, error) {
	if len(raw) < HeaderSize {
		return Header{}, nil, ErrRecord
	}
	h := Header{
		Type: raw[0], Version: binary.BigEndian.Uint16(raw[1:]),
		Epoch:    binary.BigEndian.Uint16(raw[3:]),
		Sequence: binary.BigEndian.Uint64(raw[3:]) & MaxSequence,
		Length:   binary.BigEndian.Uint16(raw[11:]),
	}
	if !h.valid() || len(raw) != HeaderSize+int(h.Length) {
		return Header{}, nil, ErrRecord
	}
	return h, raw[HeaderSize:len(raw):len(raw)], nil
}

// Delivery contains the transport facts needed before record dispatch.
type Delivery struct {
	HasRcv, EOR, Unordered bool
	Stream, InboundStreams uint16
}

// Receive checks delivery when the caller already knows the expected epoch.
func Receive(raw []byte, d Delivery, epoch uint16, initialHello bool) (Header, []byte, error) {
	h, p, err := ParseDelivery(raw, d, initialHello)
	if err != nil || h.Epoch != epoch {
		return Header{}, nil, ErrRecord
	}
	return h, p, nil
}

// ParseDelivery leaves epoch transitions to the handshake owner. The pump
// can receive a new epoch on another stream before Finished (RFC 6083
// §§3.3, 4.3–4.4, 4.7).
func ParseDelivery(raw []byte, d Delivery, initialHello bool) (Header, []byte, error) {
	if !d.HasRcv || !d.EOR || d.Stream >= d.InboundStreams {
		return Header{}, nil, ErrRecord
	}
	h, p, err := Parse(raw)
	if err != nil || (h.Type != ApplicationData && (d.Stream != 0 || d.Unordered)) {
		return Header{}, nil, ErrRecord
	}
	if h.Version != VersionDTLS12 {
		fs, err := ParseFragments(p)
		if !initialHello || err != nil || (fs[0].Type != 1 && fs[0].Type != 3) {
			return Header{}, nil, ErrRecord
		}
		for _, f := range fs {
			if f.Sequence != 0 || f.Type != fs[0].Type || f.Length != fs[0].Length {
				return Header{}, nil, ErrRecord
			}
		}
	}
	return h, p, nil
}

// Writer is owned by a single sender. A failed send consumes its reservation.
// RFC 6347 §4.1.1 and RFC 5288 §6.1 (Errata 4694) forbid nonce reuse.
type Writer struct {
	epoch       uint16
	next, limit uint64
}

// NewWriter defaults to a conservative per-key budget below the AES-GCM
// recommendation in RFC 9325 §4.4.
func NewWriter(limit uint64) (*Writer, error) {
	if limit == 0 {
		limit = 1 << 23
	}
	if limit < 2 || limit > MaxSequence+1 {
		return nil, ErrRecord
	}
	return &Writer{limit: limit}, nil
}

func (w *Writer) Switch() error {
	if w.epoch != 0 {
		return ErrRecord
	}
	w.epoch, w.next = 1, 0
	return nil
}

// Reserve leaves a final protected record available for a closure alert.
func (w *Writer) Reserve(typ uint8, length int) (Header, error) {
	return w.reserve(typ, length, false)
}

// ReserveClose is exclusively for the protected close_notify (RFC 6083 §4.9).
func (w *Writer) ReserveClose(length int) (Header, error) {
	if w.epoch != 1 {
		return Header{}, ErrRecord
	}
	return w.reserve(Alert, length, true)
}

func (w *Writer) reserve(typ uint8, length int, closing bool) (Header, error) {
	if length < 0 || length > MaxRecordSize-HeaderSize || w.next >= w.limit || (w.epoch == 1 && !closing && w.next+1 == w.limit) {
		return Header{}, ErrRecord
	}
	h := Header{typ, VersionDTLS12, w.epoch, w.next, uint16(length)}
	if !h.valid() {
		return Header{}, ErrRecord
	}
	w.next++
	return h, nil
}
