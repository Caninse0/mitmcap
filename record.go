package main

import (
	"fmt"
	"strings"
)

const (
	recordModeSmart = "smart"
	recordModeRules = "rules"
	recordModeAll   = "all"
)

type recordRule struct {
	method  string
	pattern string
}

// parseRecordRules parses newline/semicolon separated rules such as:
//
//	POST api.example.com/v1/*
//	*.png
//	/assets/*
func parseRecordRules(raw string) []recordRule {
	var out []recordRule
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ';'
	}) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rule := recordRule{}
		fields := strings.Fields(line)
		if len(fields) >= 2 && isHTTPMethodToken(fields[0]) {
			rule.method = strings.ToUpper(fields[0])
			rule.pattern = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, fields[0])))
		} else {
			rule.pattern = strings.ToLower(line)
		}
		if rule.pattern != "" {
			out = append(out, rule)
		}
	}
	return out
}

func isHTTPMethodToken(s string) bool {
	switch strings.ToUpper(s) {
	case "*", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE":
		return true
	}
	return false
}

func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	star, match := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			match = si
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			si = match
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func (r recordRule) matches(method, host, path string) bool {
	if r.method != "" && r.method != "*" && !strings.EqualFold(r.method, method) {
		return false
	}
	host = strings.ToLower(host)
	pattern := strings.ToLower(r.pattern)
	switch {
	case strings.HasPrefix(pattern, "/"):
		return wildcardMatch(pattern, strings.ToLower(path))
	case !strings.Contains(pattern, "/"):
		if strings.ContainsAny(pattern, "*?") {
			return wildcardMatch(pattern, host)
		}
		return host == pattern || strings.HasSuffix(host, "."+pattern)
	default:
		return wildcardMatch(pattern, host+strings.ToLower(path))
	}
}

func anyRuleMatch(rules []recordRule, method, host, path string) bool {
	for _, r := range rules {
		if r.matches(method, host, path) {
			return true
		}
	}
	return false
}

var staticPathExts = []string{
	".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
	".woff", ".woff2", ".ttf", ".otf", ".map", ".wasm", ".mp4", ".webm", ".mp3",
}

func validRecordMode(m string) bool {
	return m == recordModeSmart || m == recordModeRules || m == recordModeAll
}

// shouldRecordFlow decides only whether a completed/started flow is stored in
// the in-memory ring buffer. Traffic forwarding is never affected by rules.
func shouldRecordFlow(mode, includeRaw, excludeRaw, method, host, path string) bool {
	exc := parseRecordRules(excludeRaw)
	if anyRuleMatch(exc, method, host, path) {
		return false
	}
	switch mode {
	case recordModeAll:
		return true
	case "", recordModeSmart, recordModeRules:
	default:
		mode = recordModeSmart
	}
	inc := parseRecordRules(includeRaw)
	if mode == recordModeRules {
		return anyRuleMatch(inc, method, host, path)
	}
	if anyRuleMatch(inc, method, host, path) {
		return true
	}
	// smart mode noise reduction
	if strings.EqualFold(method, "OPTIONS") || strings.EqualFold(method, "HEAD") {
		return false
	}
	p := strings.ToLower(path)
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	for _, ext := range staticPathExts {
		if strings.HasSuffix(p, ext) {
			return false
		}
	}
	for _, prefix := range []string{"/cdn-cgi/", "/.well-known/traffic-advice"} {
		if strings.HasPrefix(p, prefix) {
			return false
		}
	}
	return true
}

func normalizeRecordConfig(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = recordModeSmart
	}
	if !validRecordMode(mode) {
		return "", fmt.Errorf("invalid record_mode %q (want smart, rules or all)", mode)
	}
	return mode, nil
}
