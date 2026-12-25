package main

import (
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

type statusResponse struct {
	Running        bool   `json:"running"`
	Paused         bool   `json:"paused"`
	Mode           string `json:"mode"`
	EmudhraOld     bool   `json:"emudhra_old"`
	BlockQuic      bool   `json:"block_quic"`
	Transparent    bool   `json:"transparent"`
	APIListen      string `json:"api_listen"`
	HTTPListen     string `json:"http_listen"`
	HTTPSListen    string `json:"https_listen"`
	ExplicitListen string `json:"explicit_listen"`
	Flows          int    `json:"flows"`
	MaxFlows       int    `json:"max_flows"`
	Clients        int    `json:"clients"`
	MemoryMB       uint64 `json:"memory_mb"`
	UptimeSec      int64  `json:"uptime_sec"`
	Version        string `json:"version"`
	LANIface       string `json:"lan_iface"`
	ClientFilter   string `json:"client_filter"`
	IncludeDomains string `json:"include_domains"`
	BypassDomains  string `json:"bypass_domains"`
	BypassCIDRs    string `json:"bypass_cidrs"`

	NftPresent      bool   `json:"nft_present"`
	RecordMode      string `json:"record_mode"`
	IncludeRules    string `json:"include_rules"`
	ExcludeRules    string `json:"exclude_rules"`
	MaxMITMConns    int    `json:"max_mitm_conns"`
	MITMActiveConns int64  `json:"mitm_active_conns"`
	TLSPeekTotal    int64  `json:"tls_peek_total"`
	TLSTermTotal    int64  `json:"tls_term_total"`
	TunnelConns     int64  `json:"tunnel_conns"`
	ECHBypass       int64  `json:"ech_bypass"`
	OverloadBypass  int64  `json:"overload_bypass"`
	TunnelDialFail  int64  `json:"tunnel_dial_fail"`
	FilteredTotal   int64  `json:"filtered_total"`

	InjectJSEnabled bool   `json:"inject_js_enabled"`
	InjectJS        string `json:"inject_js"`
	InjectRules     string `json:"inject_rules"`
	InjectTotal     int64  `json:"inject_total"`
}

func (p *Proxy) status() statusResponse {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	p.mu.RLock()
	mode := p.mode
	eo := p.emudhraOld
	bq := p.blockQuic
	p.mu.RUnlock()
	clientFilter, includeDomains, bypassDomains, bypassCIDRs := p.getFilters()
	recMode, incRules, excRules := p.getRecordConfig()
	injEnabled, injJS, injRules := p.getInjectConfig()
	return statusResponse{
		Running:         true,
		Paused:          p.store.Paused(),
		Mode:            mode,
		EmudhraOld:      eo,
		BlockQuic:       bq,
		Transparent:     p.getTransparent(),
		APIListen:       p.cfg.APIListen,
		HTTPListen:      p.cfg.HTTPListen,
		HTTPSListen:     p.cfg.HTTPSListen,
		ExplicitListen:  p.cfg.ExplicitListen,
		Flows:           p.store.Count(),
		MaxFlows:        p.cfg.MaxFlows,
		Clients:         p.store.ClientCount(),
		MemoryMB:        ms.Alloc / 1024 / 1024,
		UptimeSec:       int64(time.Since(p.startTime).Seconds()),
		Version:         version,
		LANIface:        p.cfg.LANIface,
		ClientFilter:    clientFilter,
		IncludeDomains:  includeDomains,
		BypassDomains:   bypassDomains,
		BypassCIDRs:     bypassCIDRs,
		NftPresent:      p.nftInstalled(),
		RecordMode:      recMode,
		IncludeRules:    incRules,
		ExcludeRules:    excRules,
		MaxMITMConns:    p.cfg.MaxMITMConns,
		MITMActiveConns: p.stats.mitmConns.Load(),
		TLSPeekTotal:    p.stats.tlsPeekTotal.Load(),
		TLSTermTotal:    p.stats.tlsTermTotal.Load(),
		TunnelConns:     p.stats.tunnelConns.Load(),
		ECHBypass:       p.stats.echBypass.Load(),
		OverloadBypass:  p.stats.overloadBypass.Load(),
		TunnelDialFail:  p.stats.tunnelDialFail.Load(),
		FilteredTotal:   p.store.FilteredCount(),
		InjectJSEnabled: injEnabled,
		InjectJS:        injJS,
		InjectRules:     injRules,
		InjectTotal:     p.stats.injectTotal.Load(),
	}
}

func (p *Proxy) apiHandler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, p.status())
	})
	mux.HandleFunc("/api/flows", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			p.store.Clear()
			writeJSON(w, map[string]any{"ok": true})
			return
		}
		writeJSON(w, map[string]any{
			"flows":  p.store.List(),
			"total":  p.store.Count(),
			"paused": p.store.Paused(),
		})
	})
	mux.HandleFunc("/api/flows/", func(w http.ResponseWriter, r *http.Request) {
		idStr := strings.TrimPrefix(r.URL.Path, "/api/flows/")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			http.Error(w, "bad flow id", http.StatusBadRequest)
			return
		}
		f, ok := p.store.Get(id)
		if !ok {
			http.Error(w, "flow not found", http.StatusNotFound)
			return
		}
		writeJSON(w, f)
	})
	mux.HandleFunc("/api/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p.store.Clear()
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/pause", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Paused *bool `json:"paused"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.Paused != nil {
			p.store.SetPaused(*req.Paused)
		}
		writeJSON(w, p.status())
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, p.status())
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Mode            *string `json:"mode"`
			EmudhraOld      *bool   `json:"emudhra_old"`
			BlockQuic       *bool   `json:"block_quic"`
			Transparent     *bool   `json:"transparent"`
			Paused          *bool   `json:"paused"`
			ClientFilter    *string `json:"client_filter"`
			IncludeDomains  *string `json:"include_domains"`
			BypassDomains   *string `json:"bypass_domains"`
			BypassCIDRs     *string `json:"bypass_cidrs"`
			RecordMode      *string `json:"record_mode"`
			IncludeRules    *string `json:"include_rules"`
			ExcludeRules    *string `json:"exclude_rules"`
			InjectJSEnabled *bool   `json:"inject_js_enabled"`
			InjectJS        *string `json:"inject_js"`
			InjectRules     *string `json:"inject_rules"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}

		oldMode := p.getMode()
		oldEO := p.getEmudhraOld()
		oldBQ := p.getBlockQuic()
		oldTrans := p.getTransparent()
		oldC, oldI, oldB, oldBC := p.getFilters()
		oldRM, oldIR, oldER := p.getRecordConfig()
		oldInjEnabled, oldInjJS, oldInjRules := p.getInjectConfig()

		newMode := oldMode
		if req.Mode != nil {
			m := *req.Mode
			if m != "boringfail" && m != "ca" && m != "emudhra" && m != "tunnel" {
				http.Error(w, "invalid mode", http.StatusBadRequest)
				return
			}
			newMode = m
		}
		newEO := oldEO
		if req.EmudhraOld != nil {
			newEO = *req.EmudhraOld
		}
		newBQ := oldBQ
		if req.BlockQuic != nil {
			newBQ = *req.BlockQuic
		}
		newTrans := oldTrans
		if req.Transparent != nil {
			newTrans = *req.Transparent
		}
		newC, newI, newB, newBC := oldC, oldI, oldB, oldBC
		if req.ClientFilter != nil {
			newC = *req.ClientFilter
		}
		if req.IncludeDomains != nil {
			newI = *req.IncludeDomains
		}
		if req.BypassDomains != nil {
			newB = *req.BypassDomains
		}
		if req.BypassCIDRs != nil {
			newBC = *req.BypassCIDRs
		}

		if newTrans && strings.TrimSpace(newC) == "" {
			http.Error(w, "transparent mode requires client_filter", http.StatusBadRequest)
			return
		}
		if _, _, err := parseClientFilter(newC); err != nil {
			http.Error(w, "client_filter: "+err.Error(), http.StatusBadRequest)
			return
		}
		if _, _, err := parseClientFilter(newBC); err != nil {
			http.Error(w, "bypass_cidrs: "+err.Error(), http.StatusBadRequest)
			return
		}

		newRM, newIR, newER := oldRM, oldIR, oldER
		if req.RecordMode != nil {
			m, err := normalizeRecordConfig(*req.RecordMode)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			newRM = m
		}
		if req.IncludeRules != nil {
			newIR = *req.IncludeRules
		}
		if req.ExcludeRules != nil {
			newER = *req.ExcludeRules
		}

		newInjEnabled := oldInjEnabled
		if req.InjectJSEnabled != nil {
			newInjEnabled = *req.InjectJSEnabled
		}
		newInjJS := oldInjJS
		if req.InjectJS != nil {
			if len(*req.InjectJS) > maxInjectJSSize {
				http.Error(w, "inject_js too large (max 64 KB)", http.StatusBadRequest)
				return
			}
			newInjJS = *req.InjectJS
		}
		newInjRules := oldInjRules
		if req.InjectRules != nil {
			newInjRules = *req.InjectRules
		}
		if newInjJS != oldInjJS {
			if err := saveInjectJS(p.cfg, newInjJS); err != nil {
				http.Error(w, "save inject.js: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}

		p.setRecordConfig(newRM, newIR, newER)

		nftChanged := newTrans != oldTrans || newBQ != oldBQ || newC != oldC || newBC != oldBC
		p.setMode(newMode)
		p.setEmudhraOld(newEO)
		p.setBlockQuic(newBQ)
		p.setTransparent(newTrans)
		p.setFilters(newC, newI, newB, newBC)

		if nftChanged {
			if newTrans {
				if err := p.applyNft(); err != nil {
					p.setMode(oldMode)
					p.setEmudhraOld(oldEO)
					p.setBlockQuic(oldBQ)
					p.setTransparent(oldTrans)
					p.setFilters(oldC, oldI, oldB, oldBC)
					if oldTrans {
						_ = p.applyNft()
					} else {
						p.removeNft()
					}
					http.Error(w, "nft: "+err.Error(), http.StatusInternalServerError)
					return
				}
			} else {
				p.removeNft()
			}
		}

		if req.Paused != nil {
			p.store.SetPaused(*req.Paused)
		}
		p.setInjectConfig(newInjEnabled, newInjJS, newInjRules)
		persistConfigUCI(newMode, newEO, newBQ, newTrans, newC, newI, newB, newBC, newRM, newIR, newER, newInjEnabled, newInjRules)
		writeJSON(w, p.status())
	})
	mux.HandleFunc("/api/ca.crt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", "attachment; filename=mitmcap-ca.crt")
		_, _ = w.Write(p.certs.CAPEM())
	})
	mux.Handle("/", fileServer)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func boolUCI(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func persistConfigUCI(mode string, emudhraOld, blockQuic, transparent bool, client, include, bypass, bypassCIDRs, recordMode, includeRules, excludeRules string, injectJSEnabled bool, injectRules string) {
	vals := map[string]string{
		"mode":              mode,
		"emudhra_old":       boolUCI(emudhraOld),
		"block_quic":        boolUCI(blockQuic),
		"transparent":       boolUCI(transparent),
		"client_filter":     client,
		"include_domains":   include,
		"bypass_domains":    bypass,
		"bypass_cidrs":      bypassCIDRs,
		"record_mode":       recordMode,
		"include_rules":     includeRules,
		"exclude_rules":     excludeRules,
		"inject_js_enabled": boolUCI(injectJSEnabled),
		"inject_rules":      injectRules,
	}
	for k, v := range vals {
		if err := exec.Command("uci", "set", "mitmcap.config."+k+"="+v).Run(); err != nil {
			log.Printf("uci set %s: %v", k, err)
		}
	}
	if err := exec.Command("uci", "commit", "mitmcap").Run(); err != nil {
		log.Printf("uci commit: %v", err)
	}
}
