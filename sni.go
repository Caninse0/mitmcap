package main

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

// prefixConn replays already-read bytes (e.g. a peeked TLS ClientHello)
// before continuing to read from the underlying connection.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// readClientHello reads one TLS record (or the first 5 bytes for non-TLS
// traffic). It returns the bytes consumed so they can be replayed or tunneled.
func readClientHello(conn net.Conn) (data []byte, isTLS bool, sni string, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	hdr := make([]byte, 5)
	n, err := io.ReadFull(conn, hdr)
	if err != nil {
		return hdr[:n], false, "", err
	}
	data = append(data, hdr...)
	if hdr[0] != 0x16 {
		return data, false, "", nil
	}
	l := int(hdr[3])<<8 | int(hdr[4])
	if l <= 0 || l > 16384 {
		return data, false, "", nil
	}
	body := make([]byte, l)
	if _, err := io.ReadFull(conn, body); err != nil {
		return append(data, body...), true, "", err
	}
	data = append(data, body...)
	return data, true, parseSNIFromRecord(data), nil
}

// parseSNIFromRecord extracts the server_name extension from a single TLS
// ClientHello record. Malformed or non-ClientHello input yields "".
func parseSNIFromRecord(data []byte) string {
	if len(data) < 5+4 || data[0] != 0x16 {
		return ""
	}
	recLen := int(data[3])<<8 | int(data[4])
	body := data[5:]
	if len(body) > recLen {
		body = body[:recLen]
	}
	if len(body) < 4 || body[0] != 0x01 {
		return ""
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if hsLen+4 > len(body) {
		return ""
	}
	b := body[4 : 4+hsLen]
	pos := 0
	// version(2) + random(32)
	if len(b) < 34 {
		return ""
	}
	pos = 34
	// session_id
	if pos+1 > len(b) {
		return ""
	}
	sidLen := int(b[pos])
	pos++
	if pos+sidLen > len(b) {
		return ""
	}
	pos += sidLen
	// cipher_suites
	if pos+2 > len(b) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+csLen > len(b) {
		return ""
	}
	pos += csLen
	// compression_methods
	if pos+1 > len(b) {
		return ""
	}
	cmLen := int(b[pos])
	pos++
	if pos+cmLen > len(b) {
		return ""
	}
	pos += cmLen
	// extensions
	if pos+2 > len(b) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(b) {
		end = len(b)
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(b[pos : pos+2])
		l := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			break
		}
		if typ == 0x0000 {
			ext := b[pos : pos+l]
			if len(ext) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(ext[:2]))
			p := 2
			limit := 2 + listLen
			if limit > len(ext) {
				limit = len(ext)
			}
			for p+3 <= limit {
				nameType := ext[p]
				nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
				p += 3
				if p+nameLen > limit {
					break
				}
				if nameType == 0 {
					return string(ext[p : p+nameLen])
				}
				p += nameLen
			}
		}
		pos += l
	}
	return ""
}

// peekListener inspects the TLS SNI (or first bytes) before deciding whether
// to MITM or transparently tunnel a connection.
type peekListener struct {
	inner     net.Listener
	p         *Proxy
	ch        chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newPeekListener(inner net.Listener, p *Proxy) *peekListener {
	l := &peekListener{
		inner: inner,
		p:     p,
		ch:    make(chan net.Conn),
		done:  make(chan struct{}),
	}
	go l.loop()
	return l
}

func (l *peekListener) loop() {
	for {
		c, err := l.inner.Accept()
		if err != nil {
			return
		}
		go l.handle(c)
	}
}

func (l *peekListener) handle(c net.Conn) {
	pc := &proxyConn{Conn: c}
	if dst, err := originalDst(c); err == nil {
		pc.origDst = dst
	}
	data, isTLS, sni, err := readClientHello(pc)
	if err != nil {
		_ = pc.Close()
		return
	}
	// eMudhra mode (mitmproxy PR #8516): kill TLS connections to OCSP/CRL
	// hosts so clients cannot validate the certificates we issue with the
	// compromised eMudhra intermediate.
	if isTLS && sni != "" && l.p.getMode() == "emudhra" && isEmudhraRevocationHost(sni) {
		l.p.recordBlockedRevocation(sni, "TLS", "", clientIP(c.RemoteAddr().String()), "https")
		_ = pc.Close()
		return
	}
	if !isTLS || !l.p.shouldMITM(sni) {
		l.p.tunnelWithPrefix(pc, sni, data)
		return
	}
	wrapped := &prefixConn{Conn: pc, prefix: data}
	select {
	case l.ch <- wrapped:
	case <-l.done:
		_ = wrapped.Close()
	}
}

func (l *peekListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *peekListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
		_ = l.inner.Close()
	})
	return nil
}

func (l *peekListener) Addr() net.Addr { return l.inner.Addr() }

// tunnelWithPrefix relays a raw TCP connection (including already-peeked bytes)
// to its original destination without terminating TLS.
func (p *Proxy) tunnelWithPrefix(client net.Conn, sni string, prefix []byte) {
	target := ""
	if pc, ok := client.(*proxyConn); ok {
		target = pc.origDst
	}
	if target == "" && sni != "" {
		target = net.JoinHostPort(normalizeHost(sni), "443")
	}
	if target == "" {
		_ = client.Close()
		return
	}
	up, err := net.DialTimeout("tcp", target, p.cfg.UpstreamTimeout)
	if err != nil {
		_ = client.Close()
		return
	}
	if len(prefix) > 0 {
		if _, err := up.Write(prefix); err != nil {
			_ = up.Close()
			_ = client.Close()
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, client)
		_ = up.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		_ = client.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
}
