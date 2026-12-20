// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package dtlssctp

import (
	"crypto/ecdh"

	"github.com/gomaja/go-dtls-sctp/internal/cipher"
	hs "github.com/gomaja/go-dtls-sctp/internal/handshake"
)

func (x *exchange) runServer() error {
	m, err := x.receive(hs.TypeClientHello)
	if err != nil {
		return err
	}
	x.offer, err = hs.ParseClientHello(m.body)
	if err != nil {
		return err
	}
	if err = x.commit(m); err != nil {
		return err
	}
	x.snapshot.ServerName = x.offer.ServerName
	id, err := x.serverIdentity()
	if err != nil {
		return err
	}
	key, err := cipher.GenerateKey(x.snapshot.Curve)
	if err != nil {
		return err
	}
	if err = x.serverFlight(id, key); err != nil {
		return err
	}
	if x.cfg.ClientAuth != NoClientCert {
		if err = x.receiveCertificate(); err != nil {
			return err
		}
	}
	m, err = x.receive(hs.TypeClientKeyExchange)
	if err != nil {
		return err
	}
	cke, err := hs.ParseClientKeyExchange(m.body, x.snapshot.Curve)
	if err != nil {
		return err
	}
	if err = x.commit(m); err != nil {
		return err
	}
	if err = x.derive(key, cke.Public); err != nil {
		return err
	}
	if len(x.snapshot.PeerCertificates) > 0 {
		m, err = x.receive(hs.TypeCertificateVerify)
		if err != nil {
			return err
		}
		cv, err := hs.ParseCertificateVerify(m.body)
		if err != nil {
			return err
		}
		if err = cv.Verify(&x.flight.Transcript, x.snapshot.PeerCertificates[0].PublicKey, x.cfg.SignatureSchemes); err != nil {
			return err
		}
		if err = x.commit(m); err != nil {
			return err
		}
	}
	if err = x.receiveFinished(); err != nil {
		return err
	}
	return x.sendFinished()
}

func (x *exchange) serverFlight(id identity, key *ecdh.PrivateKey) error {
	x.hello = hs.NewServerHello(x.suite.ID)
	x.hello.AcknowledgeName = x.offer.ServerName != ""
	x.hello.PointFormats = x.offer.HasPointFormats
	body, err := x.hello.Marshal(x.offer)
	if err != nil {
		return err
	}
	if err = x.sendHandshake(hs.TypeServerHello, body); err != nil {
		return err
	}
	if err = x.sendCertificate(id); err != nil {
		return err
	}
	ske := hs.ServerKeyExchange{Group: x.snapshot.Curve, Public: key.PublicKey().Bytes()}
	if err = ske.Sign(id.signer, id.scheme, x.offer.Random, x.hello.Random); err != nil {
		return err
	}
	body, err = ske.Marshal()
	if err != nil {
		return err
	}
	if err = x.sendHandshake(hs.TypeServerKeyExchange, body); err != nil {
		return err
	}
	if x.cfg.ClientAuth != NoClientCert {
		req := hs.CertificateRequest{Signatures: hs.CertificateSchemes(x.cfg.SignatureSchemes), Authorities: x.cfg.ClientCANames}
		body, err = req.Marshal()
		if err != nil {
			return err
		}
		if err = x.sendHandshake(hs.TypeCertificateRequest, body); err != nil {
			return err
		}
	}
	return x.sendHandshake(hs.TypeServerHelloDone, hs.MarshalServerHelloDone())
}
