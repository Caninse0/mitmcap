package main

import (
	"net"
	"testing"
)

func TestConnMetaUnwrapsWrappers(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	pc := &proxyConn{Conn: a, origDst: "[240e:39c:e38:2700::1]:443"}
	prefix := &prefixConn{Conn: pc, prefix: []byte{1, 2, 3}}
	wrapped := &semReleaseConn{Conn: prefix, onClose: func() {}}
	orig, target := connMeta(wrapped)
	if orig != "[240e:39c:e38:2700::1]:443" || target != "" {
		t.Fatalf("connMeta = (%q, %q), want origDst", orig, target)
	}
}
