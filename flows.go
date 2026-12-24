package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Flow struct {
	ID       int64  `json:"id"`
	Time     string `json:"time"`
	ClientIP string `json:"client_ip"`
	Method   string `json:"method"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	URL      string `json:"url"`
	Proto    string `json:"proto"`
	Status   int    `json:"status"`
	Size     int64  `json:"size"`
	Duration int64  `json:"duration_ms"`
	Done     bool   `json:"done"`

	RequestHeaders  []Header `json:"request_headers,omitempty"`
	RequestBody     string   `json:"request_body,omitempty"`
	RequestBodyB64  bool     `json:"request_body_b64,omitempty"`
	ResponseHeaders []Header `json:"response_headers,omitempty"`
	ResponseBody    string   `json:"response_body,omitempty"`
	ResponseBodyB64 bool     `json:"response_body_b64,omitempty"`

	TLSMode       string `json:"tls_mode,omitempty"`
	SNI           string `json:"sni,omitempty"`
	CertSubject   string `json:"cert_subject,omitempty"`
	CertIssuer    string `json:"cert_issuer,omitempty"`
	ChainLen      int    `json:"chain_len,omitempty"`
	MalformedLeaf bool   `json:"malformed_leaf,omitempty"`
	Injected      bool   `json:"injected,omitempty"`
	Error         string `json:"error,omitempty"`
}

type FlowSummary struct {
	ID            int64  `json:"id"`
	Time          string `json:"time"`
	ClientIP      string `json:"client_ip"`
	Method        string `json:"method"`
	Scheme        string `json:"scheme"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	Proto         string `json:"proto"`
	Status        int    `json:"status"`
	Size          int64  `json:"size"`
	Duration      int64  `json:"duration_ms"`
	Done          bool   `json:"done"`
	TLSMode       string `json:"tls_mode,omitempty"`
	MalformedLeaf bool   `json:"malformed_leaf,omitempty"`
	Injected      bool   `json:"injected,omitempty"`
	Error         string `json:"error,omitempty"`
}

type FlowStore struct {
	mu       sync.RWMutex
	flows    []*Flow
	byID     map[int64]*Flow
	max      int
	nextID   int64
	paused   bool
	filtered int64
}

func NewFlowStore(max int) *FlowStore {
	if max < 1 {
		max = 500
	}
	return &FlowStore{
		byID: make(map[int64]*Flow),
		max:  max,
	}
}

// Begin stores a new flow unless recording is paused. It returns the assigned ID.
func (s *FlowStore) Begin(f *Flow) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.paused {
		return 0, false
	}
	s.nextID++
	f.ID = s.nextID
	if f.Time == "" {
		f.Time = time.Now().Format(time.RFC3339Nano)
	}
	s.flows = append(s.flows, f)
	s.byID[f.ID] = f
	for len(s.flows) > s.max {
		old := s.flows[0]
		s.flows = s.flows[1:]
		delete(s.byID, old.ID)
	}
	return f.ID, true
}

func (s *FlowStore) Update(id int64, fn func(*Flow)) {
	if id == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.byID[id]; ok {
		fn(f)
	}
}

func (s *FlowStore) List() []FlowSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FlowSummary, 0, len(s.flows))
	for i := len(s.flows) - 1; i >= 0; i-- {
		f := s.flows[i]
		out = append(out, FlowSummary{
			ID: f.ID, Time: f.Time, ClientIP: f.ClientIP, Method: f.Method,
			Scheme: f.Scheme, Host: f.Host, Path: f.Path, Proto: f.Proto,
			Status: f.Status, Size: f.Size, Duration: f.Duration, Done: f.Done,
			TLSMode: f.TLSMode, MalformedLeaf: f.MalformedLeaf, Injected: f.Injected, Error: f.Error,
		})
	}
	return out
}

func (s *FlowStore) Get(id int64) (Flow, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	if !ok {
		return Flow{}, false
	}
	return *f, true
}

func (s *FlowStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flows = nil
	s.byID = make(map[int64]*Flow)
}

func (s *FlowStore) SetPaused(v bool) {
	s.mu.Lock()
	s.paused = v
	s.mu.Unlock()
}

func (s *FlowStore) Paused() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.paused
}

func (s *FlowStore) IncFiltered() {
	s.mu.Lock()
	s.filtered++
	s.mu.Unlock()
}

func (s *FlowStore) FilteredCount() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.filtered
}

func (s *FlowStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.flows)
}

func (s *FlowStore) ClientCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{})
	for _, f := range s.flows {
		if f.ClientIP != "" {
			seen[f.ClientIP] = struct{}{}
		}
	}
	return len(seen)
}

func (s *FlowStore) Clients() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{})
	for _, f := range s.flows {
		if f.ClientIP != "" {
			seen[f.ClientIP] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// limitedBuffer captures at most limit bytes while never failing writes.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:remaining])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

type teeReadCloser struct {
	rc io.ReadCloser
	w  io.Writer
}

func (t *teeReadCloser) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		_, _ = t.w.Write(p[:n])
	}
	return n, err
}

func (t *teeReadCloser) Close() error { return t.rc.Close() }

func encodeBody(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	if utf8.Valid(b) && !bytes.ContainsRune(b, 0) {
		return string(b), false
	}
	return base64.StdEncoding.EncodeToString(b), true
}

func headersToSlice(h map[string][]string) []Header {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Header, 0, len(h))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, Header{Name: k, Value: v})
		}
	}
	return out
}
