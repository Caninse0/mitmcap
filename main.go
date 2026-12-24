package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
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
	flag.BoolVar(&cfg.BlockQUIC, "block-quic", true, "reject LAN UDP/443 to force HTTP/3 fallback to TCP")
	flag.StringVar(&cfg.LANIface, "lan-iface", "br-lan", "LAN interface for transparent redirect")
	flag.StringVar(&cfg.ClientFilter, "client-filter", "", "comma-separated client IP/CIDR allowlist for transparent redirect (required when transparent=true)")
	flag.StringVar(&cfg.IncludeDomains, "include-domains", "", "comma-separated domains to MITM; empty means all non-bypassed hosts")
	flag.StringVar(&cfg.BypassDomains, "bypass-domains", "", "comma-separated domains to tunnel without MITM")
	flag.StringVar(&cfg.BypassCIDRs, "bypass-cidrs", "", "comma-separated destination IP/CIDR to bypass in nftables")
	flag.IntVar(&cfg.MaxFlows, "max-flows", 500, "maximum flows kept in memory")
	flag.IntVar(&cfg.MaxBody, "max-body", 512*1024, "maximum captured body bytes per direction")
	flag.DurationVar(&cfg.UpstreamTimeout, "upstream-timeout", 10*time.Second, "upstream TLS/connect timeout")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()

	if *showVersion {
		fmt.Println("mitmcap", version)
		return
	}
	if cfg.Mode != "boringfail" && cfg.Mode != "ca" && cfg.Mode != "emudhra" && cfg.Mode != "tunnel" {
		log.Fatalf("invalid --mode %q (want boringfail, ca, emudhra or tunnel)", cfg.Mode)
	}

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	store := NewFlowStore(cfg.MaxFlows)
	certs, err := NewCertManager(cfg)
	if err != nil {
		log.Fatalf("cert manager: %v", err)
	}
	p := NewProxy(cfg, store, certs)
	if err := p.Start(); err != nil {
		log.Fatalf("start: %v", err)
	}
	log.Printf("mitmcap %s started: mode=%s api=%s http=%s https=%s explicit=%s transparent=%v block-quic=%v",
		version, cfg.Mode, cfg.APIListen, cfg.HTTPListen, cfg.HTTPSListen, cfg.ExplicitListen, cfg.Transparent, cfg.BlockQUIC)

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	s := <-sig
	log.Printf("signal %v, shutting down", s)
	p.Stop()
}
