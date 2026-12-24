// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

// One operation includes protection, SCTP delivery and unprotection.
// Limit outstanding messages so a fast writer cannot exhaust the inbox.
func BenchmarkKernel(b *testing.B) {
	if os.Getenv("DTLSSCTP_KERNEL") != "1" {
		b.Skip("requires Linux Docker with SCTP")
	}
	for _, tc := range []struct{ streams, size int }{{1, 1024}, {1, MaxPlaintext}, {4, 1024}} {
		b.Run(fmt.Sprintf("%dStreams/%d", tc.streams, tc.size), func(b *testing.B) {
			ctx, cancel := context.WithTimeout(b.Context(), time.Minute)
			defer cancel()
			client, server := configs(b, false, false)
			client.SCTP.NoDelay = new(true)
			client.SCTP.InitMsg = sctp.InitMsg{OutStreams: 5, MaxInStreams: 5}
			server.SCTP = client.SCTP
			c, s := kernelPairWithConfigs(b, ctx, client, server)
			window := make(chan struct{}, 32)
			payload := bytes.Repeat([]byte{0x42}, tc.size)
			var writers sync.WaitGroup
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := range tc.streams {
				writers.Go(func() {
					m := Message{Payload: payload, Stream: uint16(i + 1), PPID: uint32(i + 1), Unordered: i%2 == 1}
					for n := i; n < b.N; n += tc.streams {
						select {
						case window <- struct{}{}:
						case <-ctx.Done():
							return
						}
						if err := c.WriteMessage(ctx, m); err != nil {
							b.Error(err)
							cancel()
							return
						}
					}
				})
			}
			for range b.N {
				m, err := s.ReadMessage(ctx)
				if err != nil {
					b.Error(err)
					cancel()
					break
				}
				<-window
				if m.Stream == 0 || int(m.Stream) > tc.streams || m.PPID != uint32(m.Stream) || m.Unordered != (m.Stream%2 == 0) || !bytes.Equal(m.Payload, payload) {
					b.Error("message mismatch")
					cancel()
					break
				}
			}
			writers.Wait()
		})
	}
}
