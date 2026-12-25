package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "1.1.0"

type Config struct {
	APIListen       string
	HTTPListen      string
	HTTPSListen     string
	ExplicitListen  string
	Mode            string
	EmudhraOld      bool
	CADir           string
	Transparent     bool
	BlockQUIC       bool
	LANIface        string
	ClientFilter    string
	IncludeDomains  string
	BypassDomains   string
	BypassCIDRs     string
	MaxFlows        int
	MaxBody         int
	MaxMITMConns    int
	RecordMode      string
	IncludeRules    string
	ExcludeRules    string
	InjectJSEnabled bool
	InjectJS        string
	InjectJSFile    string
	InjectRules     string
	UpstreamTimeout time.Duration
}

func main() {
	cfg := &Config{}
	flag.StringVar(&cfg.APIListen, "api-listen", "0.0.0.0:18081", "API/Web UI listen address")
	flag.StringVar(&cfg.HTTPListen, "http-listen", "0.0.0.0:18080", "transparent HTTP listen address")
	flag.StringVar(&cfg.HTTPSListen, "https-listen", "0.0.0.0:18083", "transparent HTTPS listen address")
	flag.StringVar(&cfg.ExplicitListen, "explicit-listen", "0.0.0.0:18082", "explicit HTTP proxy listen address")
	flag.StringVar(&cfg.Mode, "mode", "boringfail", "interception mode: boringfail, ca, emudhra, tunnel")
	flag.BoolVar(&cfg.EmudhraOld, "emudhra-old", false, "eMudhra mode: put the Sectigo AAA cross-sign first (old OpenSSL trust stores)")
	flag.StringVar(&cfg.CADir, "ca-dir", "/etc/mitmcap", "directory for CA and runtime data")
	flag.BoolVar(&cfg.Transparent, "transparent", false, "install nftables transparent redirect rules")
	flag.BoolVar(&cfg.BlockQUIC, "block-quic", false, "reject LAN UDP/443 to force HTTP/3 fallback to TCP")
	flag.StringVar(&cfg.LANIface, "lan-iface", "br-lan", "LAN interface for transparent redirect")
	flag.StringVar(&cfg.ClientFilter, "client-filter", "", "comma-separated client IP/CIDR allowlist for transparent redirect (required when transparent=true)")
	flag.StringVar(&cfg.IncludeDomains, "include-domains", "", "comma-separated domains to MITM; empty means all non-bypassed hosts")
	flag.StringVar(&cfg.BypassDomains, "bypass-domains", "", "comma-separated domains to tunnel without MITM")
	flag.StringVar(&cfg.BypassCIDRs, "bypass-cidrs", "", "comma-separated destination IP/CIDR to bypass in nftables")
	flag.IntVar(&cfg.MaxFlows, "max-flows", 500, "maximum flows kept in memory")
	flag.IntVar(&cfg.MaxBody, "max-body", 512*1024, "maximum captured body bytes per direction")
	flag.IntVar(&cfg.MaxMITMConns, "max-mitm-conns", 128, "maximum concurrent TLS-terminating MITM connections (excess connections fall back to tunnel)")
	flag.StringVar(&cfg.RecordMode, "record-mode", recordModeSmart, "in-memory flow recording filter: smart, rules, all (traffic forwarding is unaffected)")
	flag.StringVar(&cfg.IncludeRules, "include-rules", "", "newline/semicolon separated flow include rules (method + host/path glob)")
	flag.StringVar(&cfg.ExcludeRules, "exclude-rules", "", "newline/semicolon separated flow exclude rules (highest priority)")
	flag.BoolVar(&cfg.InjectJSEnabled, "inject-js-enabled", false, "inject JavaScript into decrypted HTML pages (lab simulation only)")
	flag.StringVar(&cfg.InjectJS, "inject-js", "", "inline JavaScript payload for injection (overrides inject-js-file)")
	flag.StringVar(&cfg.InjectJSFile, "inject-js-file", "", "path to JavaScript payload file (default: <ca-dir>/inject.js)")
	flag.StringVar(&cfg.InjectRules, "inject-rules", "", "newline/semicolon separated rules limiting JS injection (method + host/path glob; empty = all HTML)")
	flag.DurationVar(&cfg.UpstreamTimeout, "upstream-timeout", 10*time.Second, "upstream TLS/connect timeout")
	showVersion := flag.Bool("version", false, "print version")
	dumpNft := flag.Bool("dump-nft", false, "print generated nftables rules and exit without applying them")
	flag.Parse()

	if *showVersion {
		fmt.Println("mitmcap", version)
		return
	}
	if *dumpNft {
		p := NewProxy(cfg, NewFlowStore(cfg.MaxFlows), nil)
		rules, _, _, err := p.buildNftRules()
		if err != nil {
			fmt.Fprintln(os.Stderr, "nft rules:", err)
			os.Exit(1)
		}
		fmt.Print(rules)
		return
	}
	if cfg.Mode != "boringfail" && cfg.Mode != "ca" && cfg.Mode != "emudhra" && cfg.Mode != "tunnel" {
		log.Fatalf("invalid --mode %q (want boringfail, ca, emudhra or tunnel)", cfg.Mode)
	}
	normMode, err := normalizeRecordConfig(cfg.RecordMode)
	cfg.RecordMode = normMode
	if err != nil {
		log.Fatalf("%v", err)
	}
	if cfg.MaxMITMConns < 4 {
		cfg.MaxMITMConns = 4
	}
	if cfg.InjectJSEnabled {
		js, err := loadInjectJS(cfg)
		if err != nil {
			// Fail-open: keep the service running without injection if the payload
			// file is missing/unreadable/oversized.
			log.Printf("inject: disabled payload (%s): %v", injectFilePath(cfg), err)
		} else {
			cfg.InjectJS = js
		}
	}

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	store := NewFlowStore(cfg.MaxFlows)
	certs, err := NewCertManager(cfg)
	if err != nil {
		log.Fatalf("cert manager: %v", err)
	}
	p := NewProxy(cfg, store, certs)
	if cfg.Transparent {
		// Clean up any stale table from a previous crashed run before listeners bind.
		p.removeNft()
	}
	if err := p.Start(); err != nil {
		p.Stop()
		log.Fatalf("start: %v", err)
	}
	log.Printf("mitmcap %s started: mode=%s record-mode=%s api=%s http=%s https=%s explicit=%s transparent=%v block-quic=%v max-mitm-conns=%d inject-js=%v",
		version, cfg.Mode, strings.TrimSpace(cfg.RecordMode), cfg.APIListen, cfg.HTTPListen, cfg.HTTPSListen, cfg.ExplicitListen, cfg.Transparent, cfg.BlockQUIC, cfg.MaxMITMConns, cfg.InjectJSEnabled)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	s := <-sig
	log.Printf("signal %v, shutting down", s)
	p.Stop()
}
