package main

import (
	"fmt"
	"log"
	"sync"
	"time"
)

// rateLimiter caps repeated log messages per key so a misbehaving client or
// upstream cannot flush useful system logs out of the router's ring buffer.
type rateLimiter struct {
	mu       sync.Mutex
	last     map[string]time.Time
	interval time.Duration
}

func newRateLimiter(interval time.Duration) *rateLimiter {
	if interval <= 0 {
		interval = time.Minute
	}
	return &rateLimiter{last: make(map[string]time.Time), interval: interval}
}

func (r *rateLimiter) allow(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if t, ok := r.last[key]; ok && now.Sub(t) < r.interval {
		return false
	}
	if len(r.last) > 4096 {
		cutoff := now.Add(-r.interval)
		for k, t := range r.last {
			if t.Before(cutoff) {
				delete(r.last, k)
			}
		}
	}
	r.last[key] = now
	return true
}

var logLimiter = newRateLimiter(time.Minute)

func logRate(key, format string, args ...any) {
	if logLimiter.allow(key) {
		log.Printf(format, args...)
	}
}

func makeRateLogger() *log.Logger {
	// Only used for noisy http.Server errors (e.g. repeated TLS handshake alerts).
	return log.New(rateLogWriter{}, "", log.LstdFlags)
}

type rateLogWriter struct{}

func (rateLogWriter) Write(p []byte) (int, error) {
	msg := string(p)
	for len(msg) > 0 && (msg[len(msg)-1] == '\n' || msg[len(msg)-1] == '\r') {
		msg = msg[:len(msg)-1]
	}
	logRate(fmt.Sprintf("http-err|%s", msg[:minInt(len(msg), 120)]), "%s", msg)
	return len(p), nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
