// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package dtlssctp

import (
	"errors"
	"testing"
)

func TestUnsupported(t *testing.T) {
	_, a := Listen("", nil, nil)
	_, b := DialContext(t.Context(), "", nil, nil, nil)
	_, c := Client(nil, nil)
	_, d := Server(nil, nil)
	var l Listener
	_, e := l.Accept()
	_, f := l.AcceptContext(t.Context())
	for _, err := range []error{a, b, c, d, e, f, l.Close()} {
		if !errors.Is(err, ErrUnsupportedPlatform) {
			t.Fatal(err)
		}
	}
	if l.Addr() != nil {
		t.Fatal(l.Addr())
	}
}
