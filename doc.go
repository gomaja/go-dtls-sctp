// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package dtlssctp implements the DTLS 1.2 profile for established RFC 6083
// applications. A Conn owns one Linux SCTP association. Each WriteMessage
// sends one protected SCTP user message. PPIDs are in host byte order.
//
// Client, Server and Listener.Accept defer the handshake until HandshakeContext
// or the first message operation. DialContext completes it before returning.
package dtlssctp
