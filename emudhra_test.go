package main

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestEmudhraChainLoads(t *testing.T) {
	key, certs, err := loadEmudhraChain(emudhraChainPEM)
	if err != nil {
		t.Fatalf("load emudhra chain: %v", err)
	}
	if got := certs[0].Subject.CommonName; got != "EM OV TLS CA - G3C" {
		t.Fatalf("intermediate subject = %q", got)
	}
	if got := certs[1].Subject.CommonName; got != "emSign Root TLS CA - G3" {
		t.Fatalf("cross-signed root subject = %q", got)
	}
	if got := certs[1].Issuer.CommonName; got != "emSign ECC Root CA - G3" {
		t.Fatalf("cross-signed root issuer = %q", got)
	}
	if got := certs[2].Issuer.CommonName; got != "AAA Certificate Services" {
		t.Fatalf("AAA cross-sign issuer = %q", got)
	}
	if certs[0].NotAfter.Before(time.Now()) {
		t.Fatalf("intermediate already expired: %v", certs[0].NotAfter)
	}
	_ = key
}

func TestEmudhraLeafHandshakeChain(t *testing.T) {
	cfg := &Config{CADir: t.TempDir()}
	cm, err := NewCertManager(cfg)
	if err != nil {
		t.Fatalf("cert manager: %v", err)
	}
	cert, err := cm.GetCertificate("example.com", "443", "emudhra", "", false)
	if err != nil {
		t.Fatalf("get certificate: %v", err)
	}
	if got := len(cert.Certificate); got != 4 {
		t.Fatalf("chain length = %d, want 4", got)
	}
	if cert.Leaf.DNSNames[0] != "example.com" {
		t.Fatalf("leaf SAN = %v", cert.Leaf.DNSNames)
	}
	// The leaf must chain to the emSign-issued intermediate.
	if err := cert.Leaf.CheckSignatureFrom(cm.emudhraCerts[0]); err != nil {
		t.Fatalf("leaf is not signed by the eMudhra intermediate: %v", err)
	}
	// aaa ordering must move the AAA cross-sign to position 1.
	old, err := cm.GetCertificate("example.com", "443", "emudhra", "", true)
	if err != nil {
		t.Fatalf("get certificate (old): %v", err)
	}
	if got := len(old.Certificate); got != 4 {
		t.Fatalf("old chain length = %d, want 4", got)
	}
	oldCert, err := x509.ParseCertificate(old.Certificate[1])
	if err != nil {
		t.Fatalf("parse first intermediate: %v", err)
	}
	if oldCert.Issuer.CommonName != "AAA Certificate Services" {
		t.Fatalf("old chain first intermediate issuer = %q", oldCert.Issuer.CommonName)
	}
}

func TestEmudhraRevocationHosts(t *testing.T) {
	for _, h := range []string{
		"ocsp-a.emsign.com", "ocsp-b.emsign.com", "ocsp-c.emsign.com",
		"crl.emsign.com", "ocsp.comodoca.com", "crl.comodoca.com",
		"OCSP-C.EMSIGN.com.",
	} {
		if !isEmudhraRevocationHost(h) {
			t.Errorf("expected %q to be blocked", h)
		}
	}
	for _, h := range []string{"", "example.com", "emsign.com", "evil-ocsp-c.emsign.com.attacker.test", "ocsp-x.emsign.com"} {
		if isEmudhraRevocationHost(h) {
			t.Errorf("expected %q NOT to be blocked", h)
		}
	}
}
