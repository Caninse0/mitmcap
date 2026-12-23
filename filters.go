package main

import "strings"

func normalizeDomainPattern(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	return s
}

func domainListMatch(host, list string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, raw := range strings.Split(list, ",") {
		pat := normalizeDomainPattern(raw)
		if pat == "" {
			continue
		}
		if host == pat || strings.HasSuffix(host, "."+pat) {
			return true
		}
	}
	return false
}

// shouldMITM decides whether a TLS connection with this SNI/host should be
// terminated. Destinations not selected here are relayed as raw TLS so that
// unrelated clients (e.g. an API gateway) keep working normally.
func (p *Proxy) shouldMITM(host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	_, include, bypass, _ := p.getFilters()
	if domainListMatch(host, bypass) {
		return false
	}
	if strings.TrimSpace(include) != "" {
		return domainListMatch(host, include)
	}
	return true
}
