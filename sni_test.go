package main

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// buildClientHelloFragment produces a minimal TLS record carrying a ClientHello
// fragment for deterministic cross-record / ECH tests.
func buildClientHelloRecord(hsPayload []byte, recordType byte) []byte {
	out := make([]byte, 5+len(hsPayload))
	out[0] = recordType
	out[1], out[2] = 0x03, 0x03
	out[3], out[4] = byte(len(hsPayload)>>8), byte(len(hsPayload))
	copy(out[5:], hsPayload)
	return out
}

func buildMinimalClientHelloBody(sni string, withECH bool) []byte {
	var ext []byte
	if sni != "" {
		entry := append([]byte{0x00, byte(len(sni) >> 8), byte(len(sni))}, []byte(sni)...)
		list := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
		ext = append(ext, 0x00, 0x00, byte(len(list)>>8), byte(len(list)))
		ext = append(ext, list...)
	}
	if withECH {
		// GREASE/placeholder ECH payload: extension presence triggers passthrough.
		ech := []byte{0x00, 0x01, 0x02}
		ext = append(ext, 0xfe, 0x0d, 0x00, byte(len(ech)))
		ext = append(ext, ech...)
	}
	// legacy_version(2) + random(32) + session_id_len(1) + cs_len(2) + cs(2) + cm_len(1) + cm(1)
	body := make([]byte, 2+32)
	body[0], body[1] = 0x03, 0x03
	body = append(body, 0x00) // session id
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return hs
}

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
		_, info, err := readClientHello(c)
		if err != nil || !info.IsTLS {
			got <- "error"
			return
		}
		got <- info.SNI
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

func TestClientHelloCrossRecord(t *testing.T) {
	hs := buildMinimalClientHelloBody("split.example.com", false)
	cut := 20
	records := append(buildClientHelloRecord(hs[:cut], 0x16), buildClientHelloRecord(hs[cut:], 0x16)...)

	srv, cli := net.Pipe()
	defer srv.Close()
	go func() {
		_, _ = cli.Write(records)
		_ = cli.Close()
	}()
	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, info, err := readClientHello(srv)
	if err != nil || !info.IsTLS || info.SNI != "split.example.com" || info.HasECH {
		t.Fatalf("got data=%d info=%+v err=%v", len(data), info, err)
	}
	if len(data) != len(records) {
		t.Fatalf("consumed %d bytes, want %d", len(data), len(records))
	}
}

func TestClientHelloECHDetected(t *testing.T) {
	hs := buildMinimalClientHelloBody("outer-cdn.example", true)
	rec := buildClientHelloRecord(hs, 0x16)
	srv, cli := net.Pipe()
	defer srv.Close()
	go func() {
		_, _ = cli.Write(rec)
	}()
	_, info, err := readClientHello(srv)
	if err != nil || !info.HasECH || info.SNI != "outer-cdn.example" {
		t.Fatalf("ECH not detected: info=%+v err=%v", info, err)
	}
}

func TestClientHelloRejectsNonTLS(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	go func() { _, _ = cli.Write([]byte("GET / HTTP/1.1\r\n")) }()
	_, info, _ := readClientHello(srv)
	if info.IsTLS {
		t.Fatal("HTTP plaintext must not be marked IsTLS")
	}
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
