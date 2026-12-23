// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/handshake"
	"github.com/gomaja/go-dtls-sctp/internal/record"
	"github.com/gomaja/go-sctp"
)

const (
	VersionDTLS12 = record.VersionDTLS12
	MaxPlaintext  = record.MaxPlaintext
	MaxRecordSize = record.MaxRecordSize
)

// Message carries one record's plaintext. Reads transfer payload ownership.
// A writer borrows Payload until WriteMessage returns.
type Message struct {
	Payload   []byte
	Stream    uint16
	PPID      uint32
	Unordered bool
}

type ClientAuthType uint8

const (
	RequireAndVerifyClientCert ClientAuthType = iota
	VerifyClientCertIfGiven
	NoClientCert
)

type InteropPolicy uint8

const (
	// InteropDefault switches the sender before Finished. Peer attribution
	// may be unavailable during the brief overlap of AUTH keys 0 and 1.
	InteropDefault InteropPolicy = iota
	InteropStrict
	InteropOpenSSLCompat
)

func (p InteropPolicy) RequirePeerFinishedNewAuthKey() bool { return p == InteropStrict }

// ClientHelloInfo contains a copy of the peer offer for certificate selection.
type ClientHelloInfo struct {
	ServerName                  string
	CipherSuites                []uint16
	SupportedCurves             []tls.CurveID
	SignatureSchemes            []tls.SignatureScheme
	CertificateSignatureSchemes []tls.SignatureScheme
}

// Config and referenced certificates, pools and callbacks must remain safe for
// concurrent use. Verification callbacks supplement normal X.509 validation.
type Config struct {
	// ClientCANames optionally advertises DER issuer names. ClientCAs controls verification.
	ClientCANames  [][]byte
	Certificates   []tls.Certificate
	GetCertificate func(*ClientHelloInfo) (*tls.Certificate, error)
	// GetClientCertificate receives a manually constructed request. Its
	// Context method returns nil because crypto/tls keeps that field private.
	GetClientCertificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	// GetClientCertificateContext takes precedence. Its first argument is
	// canceled on handshake completion, connection termination, timeout or parent cancellation.
	GetClientCertificateContext       func(context.Context, *tls.CertificateRequestInfo) (*tls.Certificate, error)
	RootCAs, ClientCAs                *x509.CertPool
	ServerName                        string
	ClientAuth                        ClientAuthType
	CipherSuites                      []uint16
	CurvePreferences                  []tls.CurveID
	SignatureSchemes                  []tls.SignatureScheme
	InteropPolicy                     InteropPolicy
	Limits                            Limits
	HandshakeTimeout, ShutdownTimeout time.Duration
	SCTP                              sctp.Config
	ControlPPID                       uint32
	// RequirePeerForwardTSNAuth defaults to true. False permits a peer to
	// omit FORWARD-TSN only on an association without partial reliability.
	RequirePeerForwardTSNAuth *bool
	VerifyPeerCertificate     func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error
	VerifyConnection          func(ConnectionState) error
	Observer                  Observer
	// ObserverContext takes precedence over Observer.
	ObserverContext ContextObserver
	Logger          *slog.Logger
	// KeyLogWriter enables NSS master-secret logging for isolated tests only.
	// Anyone with the output and a capture can decrypt traffic.
	KeyLogWriter io.Writer
}

// Limits bound each connection. Zero fields select finite defaults.
type Limits struct {
	MaxHandshakeMessage, MaxHandshakeBytes, MaxCertificateBytes, MaxCertificates int
	MaxFragments, MaxPendingMessages, MaxPendingBytes, MaxDrainMessages          int
	MaxRecordsPerEpoch                                                           uint64
}

func (l Limits) certificate() handshake.CertificateLimits {
	return handshake.CertificateLimits{MaxCertificateBytes: l.MaxCertificateBytes, MaxCertificates: l.MaxCertificates}
}

func (l Limits) reassembly() record.Limits {
	return record.Limits{MaxHandshakeMessage: l.MaxHandshakeMessage, MaxHandshakeBytes: l.MaxHandshakeBytes, MaxFragments: l.MaxFragments}
}

func (l *Limits) defaults() error {
	for _, field := range []struct {
		value    *int
		fallback int
	}{
		{&l.MaxHandshakeMessage, 1 << 20},
		{&l.MaxHandshakeBytes, 2 << 20},
		{&l.MaxCertificateBytes, (1 << 20) - 3},
		{&l.MaxCertificates, 16},
		{&l.MaxFragments, 1024},
		{&l.MaxPendingMessages, 256},
		{&l.MaxPendingBytes, 4 << 20},
		{&l.MaxDrainMessages, 4096},
	} {
		if *field.value < 0 {
			return ErrInvalidConfig
		}
		if *field.value == 0 {
			*field.value = field.fallback
		}
	}
	if l.MaxRecordsPerEpoch == 0 {
		l.MaxRecordsPerEpoch = 1 << 23
	}
	if l.MaxHandshakeMessage > record.MaxUint24 || l.MaxHandshakeBytes < l.MaxHandshakeMessage ||
		l.MaxCertificateBytes > l.MaxHandshakeMessage-3 || l.MaxRecordsPerEpoch < 2 || l.MaxRecordsPerEpoch > record.MaxSequence+1 {
		return ErrInvalidConfig
	}
	return nil
}

func normalize(cfg *Config, client bool) (Config, error) {
	if cfg == nil {
		return Config{}, ErrInvalidConfig
	}
	c := *cfg
	if c.InteropPolicy > InteropOpenSSLCompat || c.ClientAuth > NoClientCert || c.SCTP.NotificationHandler != nil ||
		c.HandshakeTimeout < 0 || c.ShutdownTimeout < 0 || c.Limits.defaults() != nil {
		return Config{}, ErrInvalidConfig
	}
	if client {
		if c.ServerName == "" || c.RootCAs == nil {
			return Config{}, fmt.Errorf("%w: ServerName and RootCAs required", ErrInvalidConfig)
		}
	} else if (len(c.Certificates) == 0 && c.GetCertificate == nil) || (c.ClientAuth != NoClientCert && c.ClientCAs == nil) {
		return Config{}, fmt.Errorf("%w: check server certificate and client trust roots", ErrInvalidConfig)
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 15 * time.Second
	}
	if c.ShutdownTimeout == 0 {
		c.ShutdownTimeout = 5 * time.Second
	}
	h := handshake.NewClientHello(c.ServerName)
	if len(c.CipherSuites) > 0 {
		h.Suites = slices.Clone(c.CipherSuites)
	}
	if len(c.CurvePreferences) > 0 {
		h.Groups = slices.Clone(c.CurvePreferences)
	}
	if len(c.SignatureSchemes) > 0 {
		h.Signatures = slices.Clone(c.SignatureSchemes)
	}
	if _, err := h.Marshal(); err != nil {
		return Config{}, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	c.CipherSuites, c.CurvePreferences, c.SignatureSchemes = h.Suites, h.Groups, h.Signatures
	return c, nil
}
