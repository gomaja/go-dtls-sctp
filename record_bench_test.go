// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"fmt"
	"slices"
	"testing"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	"github.com/gomaja/go-dtls-sctp/internal/record"
)

func benchmarkConn(b *testing.B) *Conn {
	b.Helper()
	p, _ := pipes()
	cfg := Config{Limits: Limits{MaxRecordsPerEpoch: record.MaxSequence + 1}}
	must(b, cfg.Limits.defaults())
	c, err := admit(p, cfg, true)
	must(b, err)
	b.Cleanup(func() { _ = c.Abort() })
	a, err := cipher.NewRecordAEAD(make([]byte, 16), make([]byte, 4))
	must(b, err)
	must(b, c.writer.Switch())
	c.tx.Store(a)
	c.rx.Store(a)
	c.state.Store(&ConnectionState{HandshakeComplete: true})
	return c
}

func BenchmarkRecord(b *testing.B) {
	for _, size := range []int{1024, MaxPlaintext} {
		b.Run(fmt.Sprintf("Send/%d", size), func(b *testing.B) {
			c := benchmarkConn(b)
			payload := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.seal(record.ApplicationData, payload); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("Receive/%d", size), func(b *testing.B) {
			c := benchmarkConn(b)
			raw, err := c.seal(record.ApplicationData, make([]byte, size))
			must(b, err)
			h, fragment, err := record.Parse(raw)
			must(b, err)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				// Include the pump's copy out of its reusable receive buffer.
				p := packet{h: h, msg: Message{Payload: slices.Clone(fragment)}}
				if _, err := c.open(p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkPlaintextQueue(b *testing.B) {
	for _, mode := range []string{"Backlog", "WakeReader"} {
		b.Run(mode, func(b *testing.B) {
			c := benchmarkConn(b)
			m := Message{Payload: make([]byte, 1024)}
			// A nonempty queue reuses the already closed wake channel.
			if mode == "Backlog" {
				must(b, c.enqueue(m))
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := c.enqueue(m); err != nil {
					b.Fatal(err)
				}
				if _, err := c.ReadMessage(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
