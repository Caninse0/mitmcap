package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type ctxKey int

const (
	ctxOrigDst ctxKey = iota
	ctxTarget
)

type Proxy struct {
	cfg   *Config
	store *FlowStore
	certs *CertManager

	mu          sync.RWMutex
	mode        string
	emudhraOld  bool
	blockQuic   bool
	transparent bool
	startTime   time.Time

	filtersMu      sync.RWMutex
	clientFilter   string
	includeDomains string
	bypassDomains  string
	bypassCIDRs    string

	servers   []*http.Server
	listeners []net.Listener

	transportMu sync.Mutex
	transports  map[string]*http.Transport
}

func NewProxy(cfg *Config, store *FlowStore, certs *CertManager) *Proxy {
	return &Proxy{
		cfg:            cfg,
		store:          store,
		certs:          certs,
		mode:           cfg.Mode,
		emudhraOld:     cfg.EmudhraOld,
		blockQuic:      cfg.BlockQUIC,
		transparent:    cfg.Transparent,
		startTime:      time.Now(),
		clientFilter:   cfg.ClientFilter,
		includeDomains: cfg.IncludeDomains,
		bypassDomains:  cfg.BypassDomains,
		bypassCIDRs:    cfg.BypassCIDRs,
		transports:     make(map[string]*http.Transport),
	}
}

func (p *Proxy) Start() error {
	// API + Web UI
	apiLn, err := net.Listen("tcp", p.cfg.APIListen)
	if err != nil {
		return fmt.Errorf("listen API %s: %w", p.cfg.APIListen, err)
	}
	p.listeners = append(p.listeners, apiLn)
	go func() {
		srv := &http.Server{Handler: p.apiHandler()}
		if err := srv.Serve(apiLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("api server: %v", err)
		}
	}()

	// Transparent HTTP
	httpLn, err := net.Listen("tcp", p.cfg.HTTPListen)
	if err != nil {
		return fmt.Errorf("listen HTTP %s: %w", p.cfg.HTTPListen, err)
	}
	p.listeners = append(p.listeners, httpLn)
	httpSrv := &http.Server{
		Handler:           http.HandlerFunc(p.handleHTTP),
		ConnContext:       p.connContext,
		ReadHeaderTimeout: 20 * time.Second,
	}
	p.servers = append(p.servers, httpSrv)
	go func() {
		if err := httpSrv.Serve(&transparentListener{Listener: httpLn}); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("http proxy: %v", err)
		}
	}()

	// Transparent HTTPS (TLS termination)
	httpsLn, err := net.Listen("tcp", p.cfg.HTTPSListen)
	if err != nil {
		return fmt.Errorf("listen HTTPS %s: %w", p.cfg.HTTPSListen, err)
	}
	p.listeners = append(p.listeners, httpsLn)
	tlsSrv := &http.Server{
		Handler:           http.HandlerFunc(p.handleHTTP),
		ConnContext:       p.connContext,
		TLSConfig:         p.tlsConfig(),
		ReadHeaderTimeout: 20 * time.Second,
	}
	p.servers = append(p.servers, tlsSrv)
	go func() {
		if err := tlsSrv.ServeTLS(newPeekListener(httpsLn, p), "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("https proxy: %v", err)
		}
	}()

	// Explicit HTTP proxy (also CONNECT MITM)
	expLn, err := net.Listen("tcp", p.cfg.ExplicitListen)
	if err != nil {
		return fmt.Errorf("listen explicit %s: %w", p.cfg.ExplicitListen, err)
	}
	p.listeners = append(p.listeners, expLn)
	expSrv := &http.Server{
		Handler:           http.HandlerFunc(p.handleHTTP),
		ConnContext:       p.connContext,
		ReadHeaderTimeout: 20 * time.Second,
	}
	p.servers = append(p.servers, expSrv)
	go func() {
		if err := expSrv.Serve(expLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("explicit proxy: %v", err)
		}
	}()

	if p.getTransparent() {
		if err := p.applyNft(); err != nil {
			return fmt.Errorf("apply nftables: %w", err)
		}
	}
	return nil
}

func (p *Proxy) Stop() {
	p.removeNft()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, s := range p.servers {
		_ = s.Shutdown(ctx)
	}
	for _, ln := range p.listeners {
		_ = ln.Close()
	}
	p.transportMu.Lock()
	for _, tr := range p.transports {
		tr.CloseIdleConnections()
	}
	p.transportMu.Unlock()
}

func (p *Proxy) getMode() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mode
}

func (p *Proxy) setMode(m string) {
	p.mu.Lock()
	p.mode = m
	p.mu.Unlock()
}

func (p *Proxy) getEmudhraOld() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.emudhraOld
}

func (p *Proxy) setEmudhraOld(v bool) {
	p.mu.Lock()
	p.emudhraOld = v
	p.mu.Unlock()
}

func (p *Proxy) getBlockQuic() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.blockQuic
}

func (p *Proxy) setBlockQuic(v bool) {
	p.mu.Lock()
	p.blockQuic = v
	p.mu.Unlock()
}

func (p *Proxy) getTransparent() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.transparent
}

func (p *Proxy) setTransparent(v bool) {
	p.mu.Lock()
	p.transparent = v
	p.mu.Unlock()
}

func (p *Proxy) getFilters() (client, include, bypass, bypassCIDRs string) {
	p.filtersMu.RLock()
	defer p.filtersMu.RUnlock()
	return p.clientFilter, p.includeDomains, p.bypassDomains, p.bypassCIDRs
}

func (p *Proxy) setFilters(client, include, bypass, bypassCIDRs string) {
	p.filtersMu.Lock()
	p.clientFilter = client
	p.includeDomains = include
	p.bypassDomains = bypass
	p.bypassCIDRs = bypassCIDRs
	p.filtersMu.Unlock()
}

func (p *Proxy) connContext(ctx context.Context, c net.Conn) context.Context {
	orig, target := connMeta(c)
	if orig != "" {
		ctx = context.WithValue(ctx, ctxOrigDst, orig)
	}
	if target != "" {
		ctx = context.WithValue(ctx, ctxTarget, target)
	}
	return ctx
}

func (p *Proxy) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := chi.ServerName
			port := "443"
			orig, target := connMeta(chi.Conn)
			if orig != "" {
				if h, pt, err := net.SplitHostPort(orig); err == nil {
					if host == "" {
						host = h
					}
					if pt != "" {
						port = pt
					}
				}
			}
			if target != "" {
				if h, pt, err := net.SplitHostPort(target); err == nil {
					if host == "" {
						host = h
					}
					if pt != "" {
						port = pt
					}
				}
			}
			host = normalizeHost(host)
			if host == "" {
				return nil, errors.New("mitmcap: no SNI and no original destination")
			}
			mode := p.getMode()
			if mode == "tunnel" {
				return nil, errors.New("mitmcap: tunnel mode does not terminate TLS")
			}
			return p.certs.GetCertificate(host, port, mode, p.getEmudhraOld())
		},
	}
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.proxyRequest(w, r)
}

func (p *Proxy) proxyRequest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	origDst, _ := r.Context().Value(ctxOrigDst).(string)
	target, _ := r.Context().Value(ctxTarget).(string)

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	sni := ""
	if r.TLS != nil {
		sni = r.TLS.ServerName
		if sni == "" {
			sni = host
		}
	}
	hostOnly := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostOnly = h
	}
	if hostOnly == "" && origDst != "" {
		hostOnly, _, _ = net.SplitHostPort(origDst)
	}
	if hostOnly == "" && target != "" {
		hostOnly, _, _ = net.SplitHostPort(target)
	}
	hostOnly = normalizeHost(hostOnly)
	if host == "" {
		host = hostOnly
	}
	if host == "" && r.URL.Host != "" {
		host = r.URL.Host
	}

	// eMudhra mode (mitmproxy PR #8516): block OCSP/CRL lookups for the
	// eMudhra/Sectigo chain so clients cannot check revocation status of
	// certificates we issue with the compromised intermediate.
	if p.getMode() == "emudhra" && isEmudhraRevocationHost(hostOnly) {
		uri := r.URL.RequestURI()
		if uri == "" {
			uri = "/"
		}
		p.recordBlockedRevocation(hostOnly, r.Method, uri, clientIP(r.RemoteAddr), scheme)
		w.Header().Set("Connection", "close")
		http.Error(w, "mitmcap: OCSP/CRL lookup blocked (eMudhra mode)", http.StatusForbidden)
		return
	}

	path := r.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	targetURL := scheme + "://" + host + path

	dialAddr := origDst
	if dialAddr == "" {
		dialAddr = target
	}
	if dialAddr == "" {
		if r.URL.Host != "" {
			dialAddr = withDefaultPort(r.URL.Host, scheme)
		} else {
			dialAddr = withDefaultPort(host, scheme)
		}
	}

	mode := p.getMode()
	flow := &Flow{
		Time:           time.Now().Format(time.RFC3339Nano),
		ClientIP:       clientIP(r.RemoteAddr),
		Method:         r.Method,
		Scheme:         scheme,
		Host:           host,
		Path:           path,
		URL:            targetURL,
		Proto:          r.Proto,
		TLSMode:        mode,
		SNI:            sni,
		RequestHeaders: headersToSlice(r.Header),
	}
	if r.TLS != nil {
		flow.MalformedLeaf = mode == "boringfail"
		subj, iss, n := p.certs.ChainInfo(hostOnly, portOf(dialAddr, scheme))
		flow.CertSubject, flow.CertIssuer, flow.ChainLen = subj, iss, n
	}
	flowID, recording := p.store.Begin(flow)

	maxBody := p.cfg.MaxBody
	var reqBuf limitedBuffer
	reqBuf.limit = maxBody
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &teeReadCloser{rc: r.Body, w: &reqBuf}
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
	if err != nil {
		p.finishFlow(flowID, flow, start, 0, nil, 0, reqBuf.Bytes(), nil, err)
		http.Error(w, "mitmcap: "+err.Error(), http.StatusBadGateway)
		return
	}
	outReq.Header = cloneHeader(r.Header)
	stripHopHeaders(outReq.Header)
	outReq.Host = r.Host
	outReq.ContentLength = r.ContentLength
	if r.Body == nil || r.Body == http.NoBody {
		outReq.Body = nil
	}

	tr := p.transportFor(scheme, dialAddr, hostOnly)
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.finishFlow(flowID, flow, start, 0, nil, 0, reqBuf.Bytes(), nil, err)
		http.Error(w, "mitmcap upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	var respBuf limitedBuffer
	respBuf.limit = maxBody
	var bodyReader io.Reader = resp.Body
	if recording {
		bodyReader = io.TeeReader(resp.Body, &respBuf)
	}
	n, copyErr := io.Copy(w, bodyReader)
	if copyErr != nil {
		p.finishFlow(flowID, flow, start, resp.StatusCode, resp.Header, resp.ContentLength, reqBuf.Bytes(), respBuf.Bytes(), copyErr)
		return
	}
	p.finishFlow(flowID, flow, start, resp.StatusCode, resp.Header, n, reqBuf.Bytes(), respBuf.Bytes(), nil)
}

func (p *Proxy) finishFlow(flowID int64, flow *Flow, start time.Time, status int, respHeader http.Header, size int64, reqBody, respBody []byte, err error) {
	if flowID == 0 {
		return
	}
	if size <= 0 && len(respBody) > 0 {
		size = int64(len(respBody))
	}
	reqStr, reqB64 := encodeBody(reqBody)
	respDisplay := respBody
	if respHeader != nil && strings.EqualFold(respHeader.Get("Content-Encoding"), "gzip") && len(respBody) > 0 {
		if gz, gerr := gzip.NewReader(bytes.NewReader(respBody)); gerr == nil {
			if d, derr := io.ReadAll(io.LimitReader(gz, int64(p.cfg.MaxBody))); derr == nil {
				respDisplay = d
			}
			_ = gz.Close()
		}
	}
	respStr, respB64 := encodeBody(respDisplay)
	p.store.Update(flowID, func(f *Flow) {
		f.Status = status
		f.Size = size
		f.Duration = time.Since(start).Milliseconds()
		f.Done = true
		if respHeader != nil {
			f.ResponseHeaders = headersToSlice(respHeader)
		}
		f.RequestBody = reqStr
		f.RequestBodyB64 = reqB64
		f.ResponseBody = respStr
		f.ResponseBodyB64 = respB64
		if err != nil {
			f.Error = err.Error()
		}
	})
}

func (p *Proxy) transportFor(scheme, dialAddr, host string) *http.Transport {
	key := scheme + "|" + dialAddr + "|" + host
	p.transportMu.Lock()
	defer p.transportMu.Unlock()
	if tr, ok := p.transports[key]; ok {
		return tr
	}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   p.cfg.UpstreamTimeout,
		ResponseHeaderTimeout: 0,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
		},
	}
	if dialAddr != "" {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: p.cfg.UpstreamTimeout}
			return d.DialContext(ctx, "tcp", dialAddr)
		}
	}
	p.transports[key] = tr
	return tr
}

// recordBlockedRevocation records a blocked OCSP/CRL lookup so the UI shows
// why the connection was killed (eMudhra mode, mitmproxy PR #8516).
func (p *Proxy) recordBlockedRevocation(host, method, path, clientIPAddr, scheme string) {
	flow := &Flow{
		Time:     time.Now().Format(time.RFC3339Nano),
		ClientIP: clientIPAddr,
		Method:   method,
		Scheme:   scheme,
		Host:     host,
		Path:     path,
		URL:      host + path,
		Proto:    "blocked/1.1",
		TLSMode:  "emudhra",
		Done:     true,
		Error:    "blocked: OCSP/CRL lookup (eMudhra mode)",
	}
	p.store.Begin(flow)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 1 {
		http.Error(w, "CONNECT over HTTP/2 is not supported", http.StatusNotImplemented)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		log.Printf("CONNECT hijack: %v", err)
		return
	}
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	hostOnly := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		hostOnly = h
	}
	// eMudhra mode (PR #8516): kill CONNECT tunnels to revocation hosts
	// before any tunnelled data flows.
	if p.getMode() == "emudhra" && isEmudhraRevocationHost(hostOnly) {
		p.recordBlockedRevocation(hostOnly, "CONNECT", "", clientIP(r.RemoteAddr), "connect")
		_, _ = clientConn.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		_ = clientConn.Close()
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		return
	}

	if p.getMode() == "tunnel" || !p.shouldMITM(hostOnly) {
		up, err := net.DialTimeout("tcp", target, p.cfg.UpstreamTimeout)
		if err != nil {
			_ = clientConn.Close()
			return
		}
		done := make(chan struct{}, 2)
		go func() {
			_, _ = io.Copy(up, clientConn)
			_ = up.Close()
			done <- struct{}{}
		}()
		go func() {
			_, _ = io.Copy(clientConn, up)
			_ = clientConn.Close()
			done <- struct{}{}
		}()
		<-done
		<-done
		return
	}

	mc := &metaConn{Conn: clientConn, target: target}
	tlsConn := tls.Server(mc, p.tlsConfig())
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("CONNECT TLS handshake %s: %v", target, err)
		_ = tlsConn.Close()
		return
	}
	ln := &oneConnListener{conn: tlsConn}
	srv := &http.Server{
		Handler:     http.HandlerFunc(p.handleHTTP),
		ConnContext: p.connContext,
		TLSConfig:   p.tlsConfig(),
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, io.EOF) {
		log.Printf("CONNECT serve %s: %v", target, err)
	}
}

type proxyConn struct {
	net.Conn
	origDst string
}

func (c *proxyConn) OrigDst() string { return c.origDst }

type metaConn struct {
	net.Conn
	target string
}

func connMeta(c net.Conn) (orig, target string) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	switch x := c.(type) {
	case *proxyConn:
		return x.origDst, ""
	case *prefixConn:
		return connMeta(x.Conn)
	case *metaConn:
		return "", x.target
	}
	return "", ""
}

type transparentListener struct {
	net.Listener
}

func (l *transparentListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	dst, _ := originalDst(c)
	return &proxyConn{Conn: c, origDst: dst}, nil
}

type oneConnListener struct {
	conn net.Conn
	once sync.Once
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	return nil, io.EOF
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func clientIP(remote string) string {
	h, _, err := net.SplitHostPort(remote)
	if err == nil {
		return h
	}
	return remote
}

func withDefaultPort(hostport, scheme string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	port := "80"
	if scheme == "https" {
		port = "443"
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), port)
}

func portOf(addr, scheme string) string {
	if addr != "" {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			return p
		}
	}
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vv := range h {
		out[k] = append([]string(nil), vv...)
	}
	return out
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		if isHopHeader(k) {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func stripHopHeaders(h http.Header) {
	tokens := h.Values("Connection")
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
	// Remove any headers named in Connection.
	for _, v := range tokens {
		for _, token := range strings.Split(v, ",") {
			if t := strings.TrimSpace(token); t != "" {
				h.Del(t)
			}
		}
	}
}

func isHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}
