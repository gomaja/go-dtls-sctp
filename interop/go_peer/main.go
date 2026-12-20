// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Command go_peer exchanges deterministic DTLS/SCTP messages with openssl_peer.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	dtls "github.com/gomaja/go-dtls-sctp"
	"github.com/gomaja/go-sctp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	suite := flag.String("suite", "ECDHE-ECDSA-AES128-GCM-SHA256", "OpenSSL cipher suite name")
	role := flag.String("role", "", "client or server")
	host := flag.String("host", "127.0.0.1", "IPv4 address")
	port := flag.Uint("port", 4444, "SCTP port")
	ca := flag.String("ca", "ca.pem", "trust roots")
	cert := flag.String("cert", "cert.pem", "local certificate chain")
	key := flag.String("key", "key.pem", "local private key")
	name := flag.String("name", "localhost", "expected server identity")
	flag.Parse()
	if *role != "client" && *role != "server" {
		return errors.New("--role must be client or server")
	}
	id, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("empty CA pool")
	}
	cfg := &dtls.Config{Certificates: []tls.Certificate{id}, RootCAs: roots, ClientCAs: roots, ServerName: *name, ControlPPID: 47}
	suites := map[string]uint16{
		"ECDHE-ECDSA-AES128-GCM-SHA256": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		"ECDHE-ECDSA-AES256-GCM-SHA384": tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		"ECDHE-RSA-AES128-GCM-SHA256":   tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		"ECDHE-RSA-AES256-GCM-SHA384":   tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	selected, ok := suites[*suite]
	if !ok {
		return fmt.Errorf("unknown suite %q", *suite)
	}
	cfg.CipherSuites = []uint16{selected}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	addr, err := sctp.ResolveAddrContext(ctx, "sctp4", fmt.Sprintf("%s:%d", *host, *port))
	if err != nil {
		return err
	}
	var c *dtls.Conn
	if *role == "server" {
		l, err := dtls.Listen("sctp4", addr, cfg)
		if err != nil {
			return err
		}
		defer func() { _ = l.Close() }()
		fmt.Println("listening")
		c, err = l.AcceptContext(ctx)
		if err != nil {
			return err
		}
	} else {
		c, err = dtls.DialContext(ctx, "sctp4", nil, addr, cfg)
		if err != nil {
			return err
		}
	}
	defer func() { _ = c.Abort() }()
	if err = c.HandshakeContext(ctx); err != nil {
		return err
	}
	if state := c.ConnectionState(); !state.MutualAuthentication || !state.ExtendedMasterSecret || state.CipherSuite != selected {
		return errors.New("unexpected authentication, EMS or cipher suite")
	}
	for i, n := range []int{1, 257, 16384} {
		want := dtls.Message{Payload: bytes.Repeat([]byte{byte('A' + i)}, n), Stream: uint16(i + 1), PPID: 47, Unordered: i == 1}
		if *role == "client" {
			if err = c.WriteMessage(ctx, want); err != nil {
				return err
			}
		}
		m, err := c.ReadMessage(ctx)
		if err != nil {
			return err
		}
		if !bytes.Equal(m.Payload, want.Payload) || m.Stream != want.Stream || m.Unordered != want.Unordered || m.PPID != want.PPID {
			return fmt.Errorf("message %d mismatch", i)
		}
		if *role == "server" {
			if err = c.WriteMessage(ctx, m); err != nil {
				return err
			}
		}
		fmt.Printf("stream=%d ppid=%d unordered=%t bytes=%d\n", m.Stream, m.PPID, m.Unordered, n)
	}
	return c.CloseContext(ctx)
}
