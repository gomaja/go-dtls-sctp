// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"time"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
)

type identity struct {
	chain  hs.Certificate
	signer crypto.Signer
	scheme tls.SignatureScheme
}

func (x *exchange) identity(cert *tls.Certificate) (identity, error) {
	var id identity
	if cert == nil || len(cert.Certificate) == 0 {
		return id, ErrInvalidConfig
	}
	left := x.cfg.Limits.MaxCertificateBytes
	if len(cert.Certificate) > x.cfg.Limits.MaxCertificates {
		return id, ErrLimitExceeded
	}
	for _, der := range cert.Certificate {
		if len(der) > left-3 {
			return id, ErrLimitExceeded
		}
		left -= len(der) + 3
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return id, err
		}
		id.chain = append(id.chain, leaf)
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return id, ErrInvalidConfig
	}
	pub, ok := id.chain[0].PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(signer.Public()) {
		return id, ErrInvalidConfig
	}
	id.signer = signer
	return id, nil
}

func (x *exchange) schemes(offered []tls.SignatureScheme, cert *tls.Certificate) []tls.SignatureScheme {
	var out []tls.SignatureScheme
	for _, s := range x.cfg.SignatureSchemes {
		if slices.Contains(offered, s) && (len(cert.SupportedSignatureAlgorithms) == 0 || slices.Contains(cert.SupportedSignatureAlgorithms, s)) {
			out = append(out, s)
		}
	}
	return out
}

// RFC 9846 §4.3.3. In the absence of signature_algorithms_cert,
// signature_algorithms also governs signatures on the transmitted chain.
func compatibleChain(chain hs.Certificate, schemes []tls.SignatureScheme) bool {
	for _, cert := range chain {
		var scheme tls.SignatureScheme
		switch cert.SignatureAlgorithm {
		case x509.SHA256WithRSA:
			scheme = tls.PKCS1WithSHA256
		case x509.SHA384WithRSA:
			scheme = tls.PKCS1WithSHA384
		case x509.SHA512WithRSA:
			scheme = tls.PKCS1WithSHA512
		case x509.SHA256WithRSAPSS:
			scheme = tls.PSSWithSHA256
		case x509.SHA384WithRSAPSS:
			scheme = tls.PSSWithSHA384
		case x509.SHA512WithRSAPSS:
			scheme = tls.PSSWithSHA512
		case x509.ECDSAWithSHA256:
			scheme = tls.ECDSAWithP256AndSHA256
		case x509.ECDSAWithSHA384:
			scheme = tls.ECDSAWithP384AndSHA384
		case x509.ECDSAWithSHA512:
			scheme = tls.ECDSAWithP521AndSHA512
		case x509.PureEd25519:
			scheme = tls.Ed25519
		default:
			return false
		}
		if !slices.Contains(schemes, scheme) {
			return false
		}
	}
	return true
}

func (x *exchange) serverIdentity() (identity, error) {
	offer := x.offer
	certs := x.cfg.Certificates
	allowed := offer.CertificateSignatures
	if len(allowed) == 0 {
		allowed = offer.Signatures
	}
	if get := x.cfg.GetCertificate; get != nil {
		cert, err := get(&ClientHelloInfo{
			ServerName:                  offer.ServerName,
			CipherSuites:                slices.Clone(offer.Suites),
			SupportedCurves:             slices.Clone(offer.Groups),
			SignatureSchemes:            slices.Clone(offer.Signatures),
			CertificateSignatureSchemes: slices.Clone(allowed),
		})
		if err != nil {
			return identity{}, err
		}
		if cert != nil {
			certs = []tls.Certificate{*cert}
		}
	}
	for i := range certs {
		id, err := x.identity(&certs[i])
		if err != nil {
			return identity{}, err
		}
		if !compatibleChain(id.chain, allowed) {
			continue
		}
		offer.Signatures = x.schemes(x.offer.Signatures, &certs[i])
		x.suite, x.snapshot.Curve, id.scheme, err = offer.Select(x.cfg.CipherSuites, x.cfg.CurvePreferences, id.signer.Public())
		if err == nil {
			return id, nil
		}
	}
	return identity{}, hs.ErrNegotiation
}

func (x *exchange) clientIdentity(q hs.CertificateRequest) (identity, error) {
	certs := x.cfg.Certificates
	get := x.cfg.GetClientCertificate
	if contextual := x.cfg.GetClientCertificateContext; contextual != nil {
		get = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) { return contextual(x.ctx, req) }
	}
	if get != nil {
		names := make([][]byte, len(q.Authorities))
		for i, name := range q.Authorities {
			names[i] = slices.Clone(name)
		}
		cert, err := get(&tls.CertificateRequestInfo{
			AcceptableCAs: names, SignatureSchemes: slices.Clone(q.Signatures),
			Version: tls.VersionTLS12,
		})
		if err != nil {
			return identity{}, err
		}
		if cert == nil || len(cert.Certificate) == 0 {
			return identity{}, nil
		}
		certs = []tls.Certificate{*cert}
	}
	offered := q.Signatures
	for i := range certs {
		id, err := x.identity(&certs[i])
		if err != nil {
			return identity{}, err
		}
		if !compatibleChain(id.chain, offered) {
			continue
		}
		q.Signatures = x.schemes(offered, &certs[i])
		if s, ok := q.Select(id.chain); ok {
			id.scheme = s
			return id, nil
		}
	}
	return identity{}, nil
}

func (x *exchange) sendCertificate(id identity) error {
	body, err := id.chain.Marshal(x.cfg.Limits.certificate())
	if err != nil {
		return err
	}
	if len(id.chain) > 0 {
		x.snapshot.LocalNotAfter = id.chain[0].NotAfter
		x.snapshot.ValidUntil = chainExpiry(id.chain)
		x.snapshot.LocalCertPresented = true
	}
	return x.sendHandshake(hs.TypeCertificate, body)
}

func (x *exchange) receiveCertificate() error {
	msg, err := x.receive(hs.TypeCertificate)
	if err != nil {
		return err
	}
	chain, err := hs.ParseCertificate(msg.body, x.cfg.Limits.certificate())
	if err != nil {
		return err
	}
	if len(chain) == 0 {
		if x.client || x.cfg.ClientAuth == RequireAndVerifyClientCert {
			return hs.ErrNegotiation
		}
		return x.commit(msg)
	}
	s := &x.snapshot
	if x.client {
		s.VerifiedChains, err = chain.VerifyServer(x.cfg.RootCAs, x.cfg.ServerName, x.suite.Auth, time.Now())
	} else {
		a := cipher.ECDSA
		if _, ok := chain[0].PublicKey.(*rsa.PublicKey); ok {
			a = cipher.RSA
		}
		s.VerifiedChains, err = chain.VerifyClient(x.cfg.ClientCAs, a, time.Now())
	}
	if err != nil {
		return err
	}
	s.PeerCertificates = chain
	s.PeerNotAfter = chain[0].NotAfter
	if verify := x.cfg.VerifyPeerCertificate; verify != nil {
		raw := make([][]byte, len(chain))
		for i, cert := range chain {
			raw[i] = slices.Clone(cert.Raw)
		}
		if err = verify(raw, s.clone().VerifiedChains); err != nil {
			return err
		}
	}
	return x.commit(msg)
}

func chainExpiry(chain []*x509.Certificate) time.Time {
	var end time.Time
	for _, cert := range chain {
		if end.IsZero() || cert.NotAfter.Before(end) {
			end = cert.NotAfter
		}
	}
	return end
}

func validUntil(local time.Time, paths [][]*x509.Certificate) time.Time {
	var peer time.Time
	for _, path := range paths {
		if end := chainExpiry(path); end.After(peer) {
			peer = end
		}
	}
	if local.IsZero() || !peer.IsZero() && peer.Before(local) {
		return peer
	}
	return local
}
