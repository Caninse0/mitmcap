package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	maxClientHelloBytes     = 65536
	tlsRecordHandshakeLimit = 18432
	extTypeServerName       = 0x0000
	extTypeECH              = 0xfe0d
)

type helloInfo struct {
	IsTLS  bool
	SNI    string
	HasECH bool
}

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

// readClientHello reads TLS records until one full ClientHello handshake
// message is available (up to maxClientHelloBytes). It returns exactly the
// bytes consumed so they can be replayed or spliced to the upstream.
func readClientHello(conn net.Conn) (data []byte, info helloInfo, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var hs []byte
	for len(data) < maxClientHelloBytes {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return data, info, err
		}
		if hdr[0] != 0x16 || hdr[1] != 0x03 {
			data = append(data, hdr[:]...)
			return data, helloInfo{}, nil
		}
		length := int(binary.BigEndian.Uint16(hdr[3:5]))
		if length <= 0 || length > tlsRecordHandshakeLimit || len(data)+5+length > maxClientHelloBytes {
			data = append(data, hdr[:]...)
			return data, helloInfo{}, nil
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return append(data, hdr[:]...), helloInfo{IsTLS: true}, err
		}
		data = append(data, hdr[:]...)
		data = append(data, payload...)
		hs = append(hs, payload...)
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 0x01 {
			return data, helloInfo{IsTLS: true}, errors.New("unexpected first handshake message")
		}
		hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if hsLen <= 0 || hsLen+4 > maxClientHelloBytes {
			return data, helloInfo{IsTLS: true}, errors.New("ClientHello length out of bounds")
		}
		if len(hs) < 4+hsLen {
			continue
		}
		sni, hasECH := parseClientHelloBody(hs[4 : 4+hsLen])
		return data, helloInfo{IsTLS: true, SNI: sni, HasECH: hasECH}, nil
	}
	return data, info, errors.New("ClientHello exceeds limit")
}

func parseClientHelloBody(b []byte) (sni string, hasECH bool) {
	pos := 0
	// version(2) + random(32)
	if len(b) < 34 {
		return "", false
	}
	pos = 34
	if pos+1 > len(b) {
		return "", false
	}
	sidLen := int(b[pos])
	pos++
	if pos+sidLen > len(b) {
		return "", false
	}
	pos += sidLen
	if pos+2 > len(b) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+csLen > len(b) {
		return "", false
	}
	pos += csLen
	if pos+1 > len(b) {
		return "", false
	}
	cmLen := int(b[pos])
	pos++
	if pos+cmLen > len(b) {
		return "", false
	}
	pos += cmLen
	if pos == len(b) {
		return "", false
	}
	if pos+2 > len(b) {
		return "", false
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
		switch typ {
		case extTypeServerName:
			if sni == "" {
				sni = parseSNIExtension(b[pos : pos+l])
			}
		case extTypeECH:
			hasECH = true
		}
		pos += l
	}
	return sni, hasECH
}

func parseSNIExtension(ext []byte) string {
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
	return ""
}

// peekListener inspects the TLS SNI (or first bytes) before deciding whether
// to MITM or transparently tunnel a connection.
type peekListener struct {
	inner net.Listener
	p     *Proxy
	ch    chan net.Conn
	done  chan struct{}

	closeOnce sync.Once
}

func newPeekListener(inner net.Listener, p *Proxy) *peekListener {
	l := &peekListener{
		inner: inner,
		p:     p,
		ch:    make(chan net.Conn, 64),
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
	defer func() {
		if r := recover(); r != nil {
			logRate("peek-panic", "peek panic recovered: %v", r)
			_ = c.Close()
		}
	}()
	pc := &proxyConn{Conn: c}
	if dst, err := originalDst(c); err == nil {
		pc.origDst = dst
	}
	data, info, err := readClientHello(pc)
	if err != nil {
		l.p.stats.tlsPeekErr.Inc()
		if pc.origDst != "" && len(data) > 0 {
			l.p.tunnelWithPrefix(pc, info.SNI, data)
			return
		}
		_ = pc.Close()
		return
	}
	l.p.stats.tlsPeekTotal.Inc()
	if info.HasECH {
		l.p.stats.echBypass.Inc()
	}
	// eMudhra mode (mitmproxy PR #8516): kill TLS connections to OCSP/CRL
	// hosts so clients cannot validate the certificates we issue with the
	// compromised eMudhra intermediate.
	if info.IsTLS && info.SNI != "" && l.p.getMode() == "emudhra" && isEmudhraRevocationHost(info.SNI) {
		l.p.recordBlockedRevocation(info.SNI, "TLS", "", clientIP(c.RemoteAddr().String()), "https")
		_ = pc.Close()
		return
	}
	if !info.IsTLS || info.HasECH || l.p.getMode() == "tunnel" || !l.p.shouldMITM(info.SNI) {
		l.p.tunnelWithPrefix(pc, info.SNI, data)
		return
	}
	if l.p.getMode() == "boringfail" {
		port := "443"
		dialTarget := ""
		if pc.origDst != "" {
			if h, pt, err := net.SplitHostPort(pc.origDst); err == nil {
				if pt != "" {
					port = pt
				}
				dialTarget = net.JoinHostPort(h, pt)
			}
		}
		if err := l.p.certs.PrefetchChain(info.SNI, port, dialTarget); err != nil {
			logRate("chain-prefetch|"+info.SNI, "boringfail: chain fetch for %s failed (%v); tunneling instead", info.SNI, err)
			l.p.tunnelWithPrefix(pc, info.SNI, data)
			return
		}
	}
	if !l.p.tryAcquireMITM() {
		l.p.stats.overloadBypass.Inc()
		logRate("mitm-overload", "MITM concurrency limit (%d) reached; bypassing via tunnel", l.p.cfg.MaxMITMConns)
		l.p.tunnelWithPrefix(pc, info.SNI, data)
		return
	}
	l.p.stats.mitmConns.Inc()
	l.p.stats.tlsTermTotal.Inc()
	wrapped := &semReleaseConn{Conn: &prefixConn{Conn: pc, prefix: data}, onClose: func() {
		l.p.releaseMITM()
		l.p.stats.mitmConns.Dec()
	}}
	select {
	case l.ch <- wrapped:
	case <-l.done:
		_ = wrapped.Close()
	}
}

// semReleaseConn releases the MITM concurrency slot once the underlying
// connection is closed.
type semReleaseConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *semReleaseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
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
	p.stats.tunnelConns.Inc()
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
		p.stats.tunnelDialFail.Inc()
		logRate("tunnel-dial|"+target, "tunnel dial %s failed: %v", target, err)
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
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = up.Close()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
		done <- struct{}{}
	}()
	<-done
	_ = up.Close()
	_ = client.Close()
	<-done
}
