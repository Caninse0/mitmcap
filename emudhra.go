package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// emudhraRevocationHosts lists the OCSP and CRL endpoints referenced by the
// eMudhra chain and its Sectigo cross-sign. While eMudhra mode is enabled,
// clients validating certificates issued with the compromised intermediate
// CA would otherwise send revocation lookups to these hosts; those lookups
// are unnecessary and counterproductive, so they are blocked.
// Mirrors mitmproxy PR #8516 (_EMUDHRA_REVOCATION_HOSTS).
var emudhraRevocationHosts = map[string]struct{}{
	"ocsp-a.emsign.com": {},
	"ocsp-b.emsign.com": {},
	"ocsp-c.emsign.com": {},
	"crl.emsign.com":    {},
	"ocsp.comodoca.com": {},
	"crl.comodoca.com":  {},
}

func isEmudhraRevocationHost(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	_, ok := emudhraRevocationHosts[h]
	return ok
}

// loadEmudhraChain parses the embedded EMUDHRA_CHAIN_PEM bundle (mitmproxy
// PR #8500 / #8503). Expected contents, in order:
//  1. PKCS#8 private key of EM OV TLS CA - G3C (P-384, compromised scalar d=4)
//  2. EM OV TLS CA - G3C issued by emSign Root TLS CA - G3
//  3. emSign Root TLS CA - G3 cross-signed by emSign ECC Root CA - G3
//  4. EM OV TLS CA - G3C cross-signed by Sectigo AAA Certificate Services
func loadEmudhraChain(pemBytes []byte) (*ecdsa.PrivateKey, []*x509.Certificate, error) {
	var key *ecdsa.PrivateKey
	var certs []*x509.Certificate
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			ec, ok := k.(*ecdsa.PrivateKey)
			if !ok {
				return nil, nil, errors.New("emudhra: key is not ECDSA")
			}
			key = ec
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, err
			}
			certs = append(certs, c)
		}
	}
	if key == nil {
		return nil, nil, errors.New("emudhra: no private key in bundle")
	}
	if len(certs) != 3 {
		return nil, nil, errors.New("emudhra: bundle must contain three certificates")
	}
	// certs[0] (emSign-issued intermediate) and certs[2] (AAA cross-sign)
	// carry the compromised G3C public key; certs[1] is the cross-signed
	// root carrying the emSign ECC root key.
	g3cKey := &key.PublicKey
	if !certs[0].PublicKey.(*ecdsa.PublicKey).Equal(g3cKey) {
		return nil, nil, errors.New("emudhra: key does not match intermediate certificate")
	}
	if !certs[2].PublicKey.(*ecdsa.PublicKey).Equal(g3cKey) {
		return nil, nil, errors.New("emudhra: AAA cross-sign does not match key")
	}
	if certs[0].Subject.CommonName != "EM OV TLS CA - G3C" {
		return nil, nil, errors.New("emudhra: unexpected intermediate subject")
	}
	return key, certs, nil
}
