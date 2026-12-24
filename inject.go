package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// maxInjectBodyBytes bounds the HTML responses buffered for rewriting.
	maxInjectBodyBytes = 4 << 20
	// maxInjectJSSize keeps the payload file and status API reasonable.
	maxInjectJSSize = 64 << 10
	injectScriptTag = `<script data-mitmcap-inject="1">`
)

func (p *Proxy) getInjectConfig() (enabled bool, js, rules string) {
	p.filtersMu.RLock()
	defer p.filtersMu.RUnlock()
	return p.injectJSEnabled, p.injectJS, p.injectRules
}

func (p *Proxy) setInjectConfig(enabled bool, js, rules string) {
	p.filtersMu.Lock()
	p.injectJSEnabled = enabled
	p.injectJS = js
	p.injectRules = rules
	p.filtersMu.Unlock()
}

// injectCandidate reports whether a request may produce an HTML response
// eligible for script injection. It runs before the upstream round trip so
// Accept-Encoding can be cleared only for these requests.
func (p *Proxy) injectCandidate(method, host, path string) bool {
	enabled, js, rules := p.getInjectConfig()
	if !enabled || strings.TrimSpace(js) == "" {
		return false
	}
	switch method {
	case http.MethodHead, http.MethodConnect, http.MethodOptions:
		return false
	}
	if rules != "" && !anyRuleMatch(parseRecordRules(rules), method, host, path) {
		return false
	}
	pth := strings.ToLower(path)
	if i := strings.IndexByte(pth, '?'); i >= 0 {
		pth = pth[:i]
	}
	for _, ext := range staticPathExts {
		if strings.HasSuffix(pth, ext) {
			return false
		}
	}
	return true
}

// shouldInjectResponse validates the upstream response before buffering it.
func (p *Proxy) shouldInjectResponse(method, host, path string, resp *http.Response) bool {
	if !p.injectCandidate(method, host, path) {
		return false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.StatusCode == http.StatusNoContent {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(ct)
	if ct != "text/html" && ct != "application/xhtml+xml" {
		return false
	}
	if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		logRate("inject-enc|"+host, "inject: skip %s%s (upstream Content-Encoding: %s)", host, path, enc)
		return false
	}
	return true
}

// injectResponseBody buffers an eligible HTML response, inserts the configured
// <script> before </body> (or </html> / EOF), and rewrites response headers.
// It returns the reader that must be used for the rest of the response and
// whether injection was applied.
func (p *Proxy) injectResponseBody(method, host, path string, resp *http.Response) (io.Reader, bool) {
	if !p.shouldInjectResponse(method, host, path, resp) {
		return resp.Body, false
	}
	limit := int64(maxInjectBodyBytes)
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		logRate("inject-read|"+host, "inject: read %s%s failed: %v", host, path, err)
		return io.MultiReader(bytes.NewReader(buf), errorReader{err: err}), false
	}
	if int64(len(buf)) > limit {
		// Too large: replay what was buffered and stream the rest untouched.
		return io.MultiReader(bytes.NewReader(buf), resp.Body), false
	}
	_, js, _ := p.getInjectConfig()
	out := injectHTML(buf, js)
	rewriteInjectedHeaders(resp.Header, len(out))
	resp.ContentLength = int64(len(out))
	p.stats.injectTotal.Inc()
	logRate("inject-ok|"+host, "inject: script injected into %s%s (%d -> %d bytes)", host, path, len(buf), len(out))
	return bytes.NewReader(out), true
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

// injectHTML inserts the script snippet before the last </body>, falling back
// to </html>, and finally appending at EOF when neither tag exists.
func injectHTML(body []byte, js string) []byte {
	js = strings.TrimSpace(js)
	if js == "" {
		return body
	}
	snippet := []byte(injectScriptTag + escapeScriptClose(js) + "</script>")
	lower := bytes.ToLower(body)
	idx := bytes.LastIndex(lower, []byte("</body>"))
	if idx < 0 {
		idx = bytes.LastIndex(lower, []byte("</html>"))
	}
	out := make([]byte, 0, len(body)+len(snippet))
	if idx < 0 {
		out = append(out, body...)
		out = append(out, snippet...)
		return out
	}
	out = append(out, body[:idx]...)
	out = append(out, snippet...)
	out = append(out, body[idx:]...)
	return out
}

// escapeScriptClose prevents a payload containing "</script" from closing the
// injected script tag early; in JavaScript strings/regexps "<\/script" is the
// same as "</script".
func escapeScriptClose(js string) string {
	var b strings.Builder
	for {
		i := strings.Index(strings.ToLower(js), "</script")
		if i < 0 {
			b.WriteString(js)
			return b.String()
		}
		b.WriteString(js[:i])
		b.WriteString(`<\/script`)
		js = js[i+len("</script"):]
	}
}

func rewriteInjectedHeaders(h http.Header, newLen int) {
	h.Del("Content-Encoding")
	h.Del("Content-Length")
	h.Del("Transfer-Encoding")
	h.Del("Content-Security-Policy")
	h.Del("Content-Security-Policy-Report-Only")
	h.Del("ETag")
	h.Del("Content-MD5")
	h.Set("Content-Length", strconv.Itoa(newLen))
}

func injectFilePath(cfg *Config) string {
	if cfg.InjectJSFile != "" {
		return cfg.InjectJSFile
	}
	return filepath.Join(cfg.CADir, "inject.js")
}

func loadInjectJS(cfg *Config) (string, error) {
	if strings.TrimSpace(cfg.InjectJS) != "" {
		return cfg.InjectJS, nil
	}
	path := injectFilePath(cfg)
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(data) > maxInjectJSSize {
		return "", fmt.Errorf("%s is larger than %d bytes", path, maxInjectJSSize)
	}
	return string(data), nil
}

func saveInjectJS(cfg *Config, js string) error {
	path := injectFilePath(cfg)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(js), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
