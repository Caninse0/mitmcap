package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRecordModes(t *testing.T) {
	// smart filters static/HEAD/OPTIONS
	if shouldRecordFlow("smart", "", "", "GET", "example.com", "/app.js") {
		t.Fatal("smart should filter .js")
	}
	if shouldRecordFlow("smart", "", "", "OPTIONS", "example.com", "/api/x") {
		t.Fatal("smart should filter OPTIONS")
	}
	if !shouldRecordFlow("smart", "", "", "GET", "example.com", "/api/data") {
		t.Fatal("smart should keep API path")
	}
	// include rule overrides smart filter
	if !shouldRecordFlow("smart", "example.com/app.js", "", "GET", "example.com", "/app.js") {
		t.Fatal("include rule must force-keep in smart mode")
	}
	// exclude rule beats include and all
	if shouldRecordFlow("all", "example.com", "GET example.com/secret", "GET", "example.com", "/secret") {
		t.Fatal("exclude rule must beat all mode and include rules")
	}
	// rules mode only records matches
	if shouldRecordFlow("rules", "POST api.example.com/v1/*", "", "GET", "api.example.com", "/v1/a") {
		t.Fatal("rules mode should skip non-matching method")
	}
	if !shouldRecordFlow("rules", "POST api.example.com/v1/*", "", "POST", "api.example.com", "/v1/a") {
		t.Fatal("rules mode should keep matching POST")
	}
	if m, err := normalizeRecordConfig("BOGUS"); err == nil {
		t.Fatalf("expected error for bogus mode, got %q", m)
	}
}

func TestMITMConcurrencySemaphore(t *testing.T) {
	cfg := &Config{
		Mode: "ca", RecordMode: recordModeSmart, MaxFlows: 10, MaxMITMConns: 2,
		CADir: t.TempDir(), UpstreamTimeout: time.Second,
	}
	cm, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()
	p := NewProxy(cfg, NewFlowStore(10), cm)

	if !p.tryAcquireMITM() || !p.tryAcquireMITM() {
		t.Fatal("first two MITM slots should be available")
	}
	if p.tryAcquireMITM() {
		t.Fatal("third MITM slot must be rejected")
	}
	p.releaseMITM()
	if !p.tryAcquireMITM() {
		t.Fatal("slot should be reusable after release")
	}
}

func TestCertCacheBounded(t *testing.T) {
	cfg := &Config{Mode: "ca", CADir: t.TempDir(), UpstreamTimeout: time.Second}
	cm, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()

	// Force a small cap by testing eviction helper directly on an overfull map.
	cm.mu.Lock()
	for i := 0; i < certCacheMaxEntries; i++ {
		cm.certCache[string(rune('a'+i%26))+string(rune(i))] = certCacheEntry{
			expires: time.Now().Add(time.Hour),
		}
	}
	cm.evictCertCacheIfFullLocked()
	n := len(cm.certCache)
	cm.mu.Unlock()
	if n != 0 {
		t.Fatalf("expected cache reset at cap, got %d entries", n)
	}
}

func TestProxyRequestUnrecordedForwarding(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer origin.Close()

	cfg := &Config{
		Mode: "tunnel", RecordMode: recordModeSmart,
		CADir: t.TempDir(), UpstreamTimeout: 2 * time.Second,
		MaxMITMConns: 4, MaxFlows: 10, MaxBody: 1024,
	}
	cm, err := NewCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()
	p := NewProxy(cfg, NewFlowStore(10), cm)

	u := strings.TrimPrefix(origin.URL, "http://")
	req := httptest.NewRequest("GET", origin.URL+"/app.js", nil)
	req.Host = "example.com"
	_ = u
	rec := httptest.NewRecorder()
	p.proxyRequest(rec, req)
	if got := p.store.Count(); got != 0 {
		t.Fatalf("filtered request must not be stored, got %d flows", got)
	}
	if p.store.FilteredCount() != 1 {
		t.Fatalf("filtered counter = %d, want 1", p.store.FilteredCount())
	}
	if !strings.Contains(rec.Body.String(), "ok:/app.js") {
		t.Fatalf("filtered request must still forward upstream, got status=%d body=%q", rec.Code, rec.Body.String())
	}
}
