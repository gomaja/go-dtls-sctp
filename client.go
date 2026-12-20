// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
)

func (x *exchange) runClient() error {
	x.snapshot.ServerName = x.cfg.ServerName
	x.offer = hs.NewClientHello(x.cfg.ServerName)
	x.offer.Suites, x.offer.Groups, x.offer.Signatures = x.cfg.CipherSuites, x.cfg.CurvePreferences, x.cfg.SignatureSchemes
	body, err := x.offer.Marshal()
	if err != nil {
		return err
	}
	if err = x.sendHandshake(hs.TypeClientHello, body); err != nil {
		return err
	}
	m, err := x.receive(0)
	if err != nil {
		return err
	}
	// Historical DTLS 1.2 cookie retry (RFC 6347 §4.2.1).
	if m.typ == hs.TypeHelloVerifyRequest {
		retry, err := x.flight.Challenge(x.version, m.seq, m.body)
		if err != nil {
			return err
		}
		if err = x.sendHandshake(hs.TypeClientHello, retry); err != nil {
			return err
		}
		m, err = x.receive(hs.TypeServerHello)
		if err != nil {
			return err
		}
	}
	if m.typ != hs.TypeServerHello {
		return ErrUnexpectedMessage
	}
	x.hello, err = hs.ParseServerHello(m.body, x.offer)
	if err != nil {
		return err
	}
	if err = x.commit(m); err != nil {
		return err
	}
	x.suite, _ = cipher.Lookup(x.hello.Suite)
	if err = x.receiveCertificate(); err != nil {
		return err
	}
	m, err = x.receive(hs.TypeServerKeyExchange)
	if err != nil {
		return err
	}
	ske, err := hs.ParseServerKeyExchange(m.body, x.offer)
	if err != nil {
		return err
	}
	if err = ske.Verify(x.snapshot.PeerCertificates[0].PublicKey, x.offer, x.hello); err != nil {
		return err
	}
	x.snapshot.Curve = ske.Group
	if err = x.commit(m); err != nil {
		return err
	}
	if err = x.clientFlight(ske); err != nil {
		return err
	}
	if err = x.sendFinished(); err != nil {
		return err
	}
	return x.receiveFinished()
}

func (x *exchange) clientFlight(ske hs.ServerKeyExchange) error {
	m, err := x.receive(0)
	if err != nil {
		return err
	}
	requested := m.typ == hs.TypeCertificateRequest
	var id identity
	if requested {
		req, err := hs.ParseCertificateRequest(m.body)
		if err != nil {
			return err
		}
		if err = x.commit(m); err != nil {
			return err
		}
		id, err = x.clientIdentity(req)
		if err != nil {
			return err
		}
		m, err = x.receive(hs.TypeServerHelloDone)
		if err != nil {
			return err
		}
	}
	if m.typ != hs.TypeServerHelloDone {
		return ErrUnexpectedMessage
	}
	if err = hs.ParseServerHelloDone(m.body); err != nil {
		return err
	}
	if err = x.commit(m); err != nil {
		return err
	}
	if requested {
		if err = x.sendCertificate(id); err != nil {
			return err
		}
	}
	key, err := cipher.GenerateKey(ske.Group)
	if err != nil {
		return err
	}
	body, err := (hs.ClientKeyExchange{Public: key.PublicKey().Bytes()}).Marshal(ske.Group)
	if err != nil {
		return err
	}
	if err = x.sendHandshake(hs.TypeClientKeyExchange, body); err != nil {
		return err
	}
	if err = x.derive(key, ske.Public); err != nil {
		return err
	}
	if id.signer == nil {
		return nil
	}
	cv, err := hs.SignCertificateVerify(&x.flight.Transcript, id.signer, id.scheme)
	if err != nil {
		return err
	}
	body, err = cv.Marshal()
	if err != nil {
		return err
	}
	return x.sendHandshake(hs.TypeCertificateVerify, body)
}
