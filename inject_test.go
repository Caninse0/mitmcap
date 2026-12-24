package main

import (
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestInjectHTML(t *testing.T) {
	js := "window.__mitm = 1;"
	got := string(injectHTML([]byte("<html><body><h1>hi</h1></BODY></html>"), js))
	if !strings.Contains(got, injectScriptTag+js+"</script></BODY>") {
		t.Fatalf("script not inserted before last </body>: %s", got)
	}
	got = string(injectHTML([]byte("<html><p>no body tag</p></html>"), js))
	if !strings.Contains(got, injectScriptTag+js+"</script></html>") {
		t.Fatalf("script not inserted before </html>: %s", got)
	}
	got = string(injectHTML([]byte("plain fragment"), js))
	if !strings.HasSuffix(got, injectScriptTag+js+"</script>") {
		t.Fatalf("script not appended at EOF: %s", got)
	}
	// A payload containing </script> must not break out of the injected tag.
	got = string(injectHTML([]byte("<body></body>"), `document.write("</script><script>alert(1)</script>");`))
	if strings.Contains(got, `</script><script>alert(1)`) {
		t.Fatalf("payload </script> was not escaped: %s", got)
	}
	if !strings.Contains(got, `<script data-mitmcap-inject="1">document.write("<\/script><script>alert(1)<\/script>");</script></body>`) {
		t.Fatalf("unexpected escaped output: %s", got)
	}
	if got := string(injectHTML([]byte("<body></body>"), "   ")); got != "<body></body>" {
		t.Fatalf("empty payload must be a no-op, got %q", got)
	}
}

func TestShouldInjectResponse(t *testing.T) {
	cfg := &Config{InjectJSEnabled: true, InjectJS: "x();", InjectRules: "example.com/app/*"}
	p := NewProxy(cfg, NewFlowStore(10), nil)

	mk := func(status int, ct, enc string) *http.Response {
		h := http.Header{}
		if ct != "" {
			h.Set("Content-Type", ct)
		}
		if enc != "" {
			h.Set("Content-Encoding", enc)
		}
		return &http.Response{StatusCode: status, Header: h}
	}
	cases := []struct {
		name   string
		method string
		path   string
		resp   *http.Response
		want   bool
	}{
		{"html ok", "GET", "/app/index", mk(200, "text/html; charset=utf-8", ""), true},
		{"xhtml ok", "GET", "/app/x", mk(200, "application/xhtml+xml", ""), true},
		{"json skipped", "GET", "/app/api", mk(200, "application/json", ""), false},
		{"404 skipped", "GET", "/app/missing", mk(404, "text/html", ""), false},
		{"204 skipped", "GET", "/app/empty", mk(204, "text/html", ""), false},
		{"head skipped", "HEAD", "/app/index", mk(200, "text/html", ""), false},
		{"gzip skipped", "GET", "/app/index", mk(200, "text/html", "gzip"), false},
		{"rule mismatch", "GET", "/other", mk(200, "text/html", ""), false},
		{"static path", "GET", "/app/index.js", mk(200, "text/html", ""), false},
	}
	for _, tc := range cases {
		if got := p.shouldInjectResponse(tc.method, "example.com", tc.path, tc.resp); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// Disabled or empty payload never injects.
	p.setInjectConfig(false, "x();", "")
	if p.shouldInjectResponse("GET", "example.com", "/app/index", mk(200, "text/html", "")) {
		t.Fatal("disabled injection must not match")
	}
	p.setInjectConfig(true, "  ", "")
	if p.shouldInjectResponse("GET", "example.com", "/app/index", mk(200, "text/html", "")) {
		t.Fatal("empty payload must not match")
	}
}

func TestProxyRequestInjectsJS(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := "<html><body><h1>hello</h1></body></html>"
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(body))
			_ = gz.Close()
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer origin.Close()

	cfg := &Config{
		Mode: "tunnel", RecordMode: recordModeSmart,
		CADir: t.TempDir(), UpstreamTimeout: 2 * time.Second,
		MaxMITMConns: 4, MaxFlows: 10, MaxBody: 1024,
		InjectJSEnabled: true, InjectJS: "window.__mitm = 1;",
	}
	cm, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()
	p := NewProxy(cfg, NewFlowStore(10), cm)

	req := httptest.NewRequest("GET", origin.URL+"/", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	p.proxyRequest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, injectScriptTag+"window.__mitm = 1;</script></body>") {
		t.Fatalf("injected script missing from body: %q", body)
	}
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("Content-Encoding should be cleared, got %q", rec.Header().Get("Content-Encoding"))
	}
	if rec.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("CSP should be cleared, got %q", rec.Header().Get("Content-Security-Policy"))
	}
	if cl := rec.Header().Get("Content-Length"); cl != strconv.Itoa(len(body)) {
		t.Fatalf("Content-Length = %q, want %d", cl, len(body))
	}
	if got := p.stats.injectTotal.Load(); got != 1 {
		t.Fatalf("inject_total = %d, want 1", got)
	}
	list := p.store.List()
	if len(list) != 1 || !list[0].Injected {
		t.Fatalf("flow should be marked injected, got %+v", list)
	}
}

func TestProxyRequestInjectionRules(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<body>ok</body>"))
	}))
	defer origin.Close()

	cfg := &Config{
		Mode: "tunnel", RecordMode: recordModeAll,
		CADir: t.TempDir(), UpstreamTimeout: 2 * time.Second,
		MaxMITMConns: 4, MaxFlows: 10, MaxBody: 1024,
		InjectJSEnabled: true, InjectJS: "x();", InjectRules: "example.com/target/*",
	}
	cm, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()
	p := NewProxy(cfg, NewFlowStore(10), cm)

	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/target/page", true},
		{"/other", false},
	} {
		req := httptest.NewRequest("GET", origin.URL+tc.path, nil)
		req.Host = "example.com"
		rec := httptest.NewRecorder()
		p.proxyRequest(rec, req)
		got := strings.Contains(rec.Body.String(), injectScriptTag)
		if got != tc.want {
			t.Errorf("%s: injected=%v, want %v (body=%q)", tc.path, got, tc.want, rec.Body.String())
		}
	}
}

func TestSaveAndLoadInjectJS(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{CADir: dir}
	js := "console.log('lab');\n"
	if err := saveInjectJS(cfg, js); err != nil {
		t.Fatal(err)
	}
	got, err := loadInjectJS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got != js {
		t.Fatalf("loaded %q, want %q", got, js)
	}
	// Inline --inject-js takes precedence over the file.
	cfg.InjectJS = "inline();"
	got, err = loadInjectJS(cfg)
	if err != nil || got != "inline();" {
		t.Fatalf("inline load = %q, %v", got, err)
	}
}
