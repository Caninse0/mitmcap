package main

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestParseClientHelloSNI(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- "accept-error"
			return
		}
		defer c.Close()
		_, isTLS, sni, err := readClientHello(c)
		if err != nil || !isTLS {
			got <- "error"
			return
		}
		got <- sni
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
	go func() { _ = tc.Handshake() }()
	if sni := <-got; sni != "example.com" {
		t.Fatalf("SNI = %q, want example.com", sni)
	}
	_ = conn.Close()
}

func TestDomainListMatch(t *testing.T) {
	cases := []struct {
		host, list string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"api.example.com", "example.com", true},
		{"notexample.com", "example.com", false},
		{"apple.com", "apple.com, example.com", true},
		{"x.apple.com", "*.apple.com", true},
		{"", "example.com", false},
	}
	for _, c := range cases {
		if got := domainListMatch(c.host, c.list); got != c.want {
			t.Errorf("domainListMatch(%q,%q)=%v want %v", c.host, c.list, got, c.want)
		}
	}
}
