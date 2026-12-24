package main

import (
	"strings"
	"testing"
)

func TestMergeNonOverlappingCIDRs(t *testing.T) {
	in := []string{
		"192.168.0.0/16",
		"192.168.1.5/32", // contained in 192.168.0.0/16
		"100.64.0.0/10",
		"203.0.113.10/32",
		"203.0.113.10/32", // duplicate
		"2001:db8::1/128", // mixed family input ignored by merge itself? (merge is family-agnostic caller-wise, test separately)
	}
	got := mergeNonOverlappingCIDRs(in[:5])
	want := map[string]bool{"192.168.0.0/16": true, "100.64.0.0/10": true, "203.0.113.10/32": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %d non-overlapping entries", got, len(want))
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected entry %q in %v", g, got)
		}
	}
}

func TestLocalBypassIncludesInterfaceIPs(t *testing.T) {
	cfg := &Config{
		LANIface: "lo", Transparent: true, ClientFilter: "127.0.0.1/32",
		HTTPListen: "0.0.0.0:18080", HTTPSListen: "0.0.0.0:18083",
	}
	p := NewProxy(cfg, NewFlowStore(10), nil)
	lan4, _ := p.buildLocalBypassCIDRs()
	joined := strings.Join(lan4, ",")
	// 127.0.0.1/32 is already covered by 127.0.0.0/8 and merged away.
	if !strings.Contains(joined, "127.0.0.0/8") {
		t.Fatalf("expected 127.0.0.0/8 in lan4: %s", joined)
	}
	// Rule generation must succeed and produce valid interval sets syntax.
	rules, _, _, err := p.buildNftRules()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "flags interval") || !strings.Contains(rules, "ip daddr != @lan4") {
		t.Fatalf("unexpected nft rules:\n%s", rules)
	}
}
