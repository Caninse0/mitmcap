package main

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
)

func portFromListen(addr string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil || p == "" {
		return "0"
	}
	return p
}

func detectLanCIDRs(iface string) (v4 []string, v6 []string) {
	out, err := exec.Command("ip", "-4", "route", "show", "dev", iface, "proto", "kernel").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) > 0 && strings.Contains(f[0], "/") {
				v4 = append(v4, f[0])
			}
		}
	}
	out, err = exec.Command("ip", "-6", "route", "show", "dev", iface).Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || f[0] == "anycast" || f[0] == "local" {
				continue
			}
			if strings.Contains(f[0], "/") && !strings.HasPrefix(f[0], "fe80:") && !strings.HasPrefix(f[0], "ff") {
				v6 = append(v6, f[0])
			}
		}
	}
	return
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func parseClientFilter(raw string) (v4, v6 []string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil, nil
	}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			ip := net.ParseIP(item)
			if ip == nil {
				return nil, nil, fmt.Errorf("invalid client address %q", item)
			}
			if ip.To4() != nil {
				item += "/32"
			} else {
				item += "/128"
			}
		}
		_, ipnet, err := net.ParseCIDR(item)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid client CIDR %q: %w", item, err)
		}
		norm := ipnet.String()
		if strings.Contains(norm, ":") {
			v6 = append(v6, norm)
		} else {
			v4 = append(v4, norm)
		}
	}
	return uniqueStrings(v4), uniqueStrings(v6), nil
}

func (p *Proxy) applyNft() error {
	if !p.getTransparent() {
		return nil
	}
	_, detected6 := detectLanCIDRs(p.cfg.LANIface)
	lan4 := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	}
	var extra6 []string
	for _, pfx := range detected6 {
		// Already covered by fc00::/7 or fe80::/10.
		if strings.HasPrefix(pfx, "fc") || strings.HasPrefix(pfx, "fd") || strings.HasPrefix(pfx, "fe") {
			continue
		}
		extra6 = append(extra6, pfx)
	}
	lan6 := uniqueStrings(append([]string{
		"::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8",
	}, extra6...))

	clientFilter, _, _, bypassCIDRs := p.getFilters()
	clients4, clients6, err := parseClientFilter(clientFilter)
	if err != nil {
		return fmt.Errorf("client-filter: %w", err)
	}
	filtered := strings.TrimSpace(clientFilter) != ""
	if filtered && len(clients4) == 0 && len(clients6) == 0 {
		return fmt.Errorf("client-filter is set but contains no valid address")
	}
	bypass4, bypass6, err := parseClientFilter(bypassCIDRs)
	if err != nil {
		return fmt.Errorf("bypass-cidrs: %w", err)
	}

	var b strings.Builder
	b.WriteString("table inet mitmcap {\n")
	b.WriteString("\tset lan4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { ")
	b.WriteString(strings.Join(lan4, ", "))
	b.WriteString(" }\n\t}\n")
	b.WriteString("\tset lan6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { ")
	b.WriteString(strings.Join(lan6, ", "))
	b.WriteString(" }\n\t}\n")
	if len(clients4) > 0 {
		b.WriteString("\tset clients4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { ")
		b.WriteString(strings.Join(clients4, ", "))
		b.WriteString(" }\n\t}\n")
	}
	if len(clients6) > 0 {
		b.WriteString("\tset clients6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { ")
		b.WriteString(strings.Join(clients6, ", "))
		b.WriteString(" }\n\t}\n")
	}
	if len(bypass4) > 0 {
		b.WriteString("\tset bypass4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { ")
		b.WriteString(strings.Join(bypass4, ", "))
		b.WriteString(" }\n\t}\n")
	}
	if len(bypass6) > 0 {
		b.WriteString("\tset bypass6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { ")
		b.WriteString(strings.Join(bypass6, ", "))
		b.WriteString(" }\n\t}\n")
	}
	b.WriteString("\tchain prerouting {\n")
	b.WriteString("\t\ttype nat hook prerouting priority -199; policy accept;\n")
	v4src := ""
	if len(clients4) > 0 {
		v4src = "ip saddr @clients4 "
	}
	v6src := ""
	if len(clients6) > 0 {
		v6src = "ip6 saddr @clients6 "
	}
	bypass4Cond := ""
	if len(bypass4) > 0 {
		bypass4Cond = "ip daddr != @bypass4 "
	}
	bypass6Cond := ""
	if len(bypass6) > 0 {
		bypass6Cond = "ip6 daddr != @bypass6 "
	}
	if !filtered || len(clients4) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %q %sip daddr != @lan4 %stcp dport 80 redirect to :%s comment \"mitmcap-http\"\n", p.cfg.LANIface, v4src, bypass4Cond, portFromListen(p.cfg.HTTPListen))
		fmt.Fprintf(&b, "\t\tiifname %q %sip daddr != @lan4 %stcp dport 443 redirect to :%s comment \"mitmcap-https\"\n", p.cfg.LANIface, v4src, bypass4Cond, portFromListen(p.cfg.HTTPSListen))
	}
	if !filtered || len(clients6) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %q %sip6 daddr != @lan6 %stcp dport 80 redirect to :%s comment \"mitmcap-http6\"\n", p.cfg.LANIface, v6src, bypass6Cond, portFromListen(p.cfg.HTTPListen))
		fmt.Fprintf(&b, "\t\tiifname %q %sip6 daddr != @lan6 %stcp dport 443 redirect to :%s comment \"mitmcap-https6\"\n", p.cfg.LANIface, v6src, bypass6Cond, portFromListen(p.cfg.HTTPSListen))
	}
	b.WriteString("\t}\n")
	if p.getBlockQuic() {
		b.WriteString("\tchain quic {\n")
		b.WriteString("\t\ttype filter hook prerouting priority -240; policy accept;\n")
		if !filtered || len(clients4) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q %sip daddr != @lan4 %sudp dport 443 reject with icmp type port-unreachable comment \"mitmcap-quic4\"\n", p.cfg.LANIface, v4src, bypass4Cond)
		}
		if !filtered || len(clients6) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %q %sip6 daddr != @lan6 %sudp dport 443 reject with icmpv6 type port-unreachable comment \"mitmcap-quic6\"\n", p.cfg.LANIface, v6src, bypass6Cond)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")

	// Delete any stale table first (ignore only "not found" errors), then apply atomically.
	if out, err := exec.Command("nft", "delete", "table", "inet", "mitmcap").CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "No such file") {
			return fmt.Errorf("nft delete stale table: %v: %s", err, msg)
		}
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	out, err := cmd.CombinedOutput()
	if err != nil {
		p.setNftInstalled(false)
		return fmt.Errorf("nft -f failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	p.setNftInstalled(true)
	log.Printf("nftables rules applied (clients4=%v clients6=%v block_quic=%v)", clients4, clients6, p.getBlockQuic())
	return nil
}

func (p *Proxy) removeNft() {
	if out, err := exec.Command("nft", "delete", "table", "inet", "mitmcap").CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "No such file") {
			logRate("nft-cleanup", "nft cleanup: %v: %s", err, msg)
		}
	}
	p.setNftInstalled(false)
}

func (p *Proxy) reapplyNft() error {
	if !p.getTransparent() {
		return nil
	}
	return p.applyNft()
}
