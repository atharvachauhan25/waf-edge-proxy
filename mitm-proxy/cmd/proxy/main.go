package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/elazarl/goproxy"

	"mitmproxy/certs"
	"mitmproxy/waf"
)

func checkRateLimit(authHeader, ip, destinationHost string) (bool, error) {
	start := time.Now()
	defer func() {
		log.Printf("[PERF] Rate limit check latency: %v for %s", time.Since(start), destinationHost)
	}()

	payload := map[string]string{
		"ip":              ip,
		"destinationHost": destinationHost,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return true, err
	}

	gatewayURL := os.Getenv("GATEWAY_URL")
	if gatewayURL == "" {
		gatewayURL = "http://localhost:8080"
	}
	req, err := http.NewRequest("POST", gatewayURL+"/api/check-rate-limit", bytes.NewReader(body))
	if err != nil {
		return true, err
	}
	req.Header.Set("Content-Type", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return true, err // fail open if gateway is unreachable
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return false, nil
	}
	return true, nil
}


func isImportantRequest(r *http.Request) bool {
	// Chrome's speculative prefetch/preconnect requests carry this header
	// even when Sec-Fetch-Dest looks like a real navigation - exclude them
	// so unconfirmed omnibox predictions don't get logged as visits.
	if sp := r.Header.Get("Sec-Purpose"); strings.Contains(sp, "prefetch") {
		return false
	}
	if r.Header.Get("Purpose") == "prefetch" {
		return false
	}
	if r.Header.Get("Sec-Fetch-Dest") == "document" {
		return true
	}
	if isBackendTestEndpoint(r) {
		return true
	}
	if isGmailShellLoad(r) {
		return true
	}
	return false
}

func isGmailShellLoad(r *http.Request) bool {
	if r.Host != "mail.google.com" {
		return false
	}
	if r.Method != "POST" {
		return false
	}
	if r.URL.Path != "/mail/u/0/" && r.URL.Path != "/mail/u/1/" {
		return false
	}
	return r.URL.Query().Get("view") == "dd"
}

func isCloudflareChallengeAsset(r *http.Request) bool {
	return strings.Contains(r.URL.Path, "/cdn-cgi/challenge-platform/")
}

var backendTestHosts = map[string]bool{
	"localhost:8080": true,
	"localhost:8081": true,
}

func isBackendTestEndpoint(r *http.Request) bool {
	return backendTestHosts[r.Host]
}

func main() {
	leafGen, err := certs.NewLeafGenerator("ca-cert.pem", "ca-key.pem")
	if err != nil {
		log.Fatalf("failed to init leaf generator (did you run cmd/gencacert first?): %v", err)
	}

	inspector, err := waf.NewInspector()
	if err != nil {
		log.Fatalf("failed to init WAF inspector: %v", err)
	}

	loggerURL := os.Getenv("LOGGER_URL")
	if loggerURL == "" {
		loggerURL = "http://localhost:8082"
	}
	logger := waf.NewLogger(loggerURL)

	// This is the actual per-host signing hook goproxy calls during the
	// TLS handshake with the browser - wired to the same LeafGenerator
	// from Phase 1 (cert caching included), instead of goproxy's own
	// built-in signer.
	tlsConfigForHost := func(host string, ctx *goproxy.ProxyCtx) (*tls.Config, error) {
		hostname := host
		if i := strings.LastIndex(host, ":"); i != -1 {
			hostname = host[:i]
		}
		cert, err := leafGen.GetCertificate(hostname)
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{*cert}}, nil
	}

	goproxy.OkConnect = &goproxy.ConnectAction{Action: goproxy.ConnectAccept, TLSConfig: tlsConfigForHost}
	goproxy.MitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: tlsConfigForHost}

	proxy := goproxy.NewProxyHttpServer()
	proxy.Verbose = true

	// Ports that carry TLS but NOT actual HTTP traffic underneath - e.g.
	// Google Firebase Cloud Messaging (5228-5230) uses a persistent binary
	// protocol over TLS for push notifications. MITM'ing these just produces
	// "malformed HTTP request" noise with zero inspection value, so we
	// blind-tunnel them straight through instead.
	nonHTTPPorts := map[string]bool{
		"5228": true, "5229": true, "5230": true, // FCM / GCM push
		"5222": true, "5223": true, // XMPP (older push/chat protocols)
	}

	// Domains that break under MITM (cert pinning, non-standard TLS behavior,
	// or internal Chrome/Google services that reject our cert outright) -
	// these get blind-tunneled instead of inspected.
	bypassDomains := []string{
    "claude.ai",
    "anthropic.com",
    "update.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "clientservices.googleapis.com",
    "google.fastly-edge.com",
    "challenges.cloudflare.com",
    "recaptcha.net",
    "www.recaptcha.net",
    "www.gstatic.com", // reCAPTCHA also loads assets from here
    "chatgpt.com",
    "openai.com",
}


	// Force MITM on every CONNECT (i.e. every HTTPS site), using our
	// leaf generator so each host gets its own properly-signed cert -
	// except the known non-HTTP ports above, which get tunneled blind.
	proxy.OnRequest().HandleConnect(goproxy.FuncHttpsHandler(
		func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
			hostname := host
			if i := strings.LastIndex(host, ":"); i != -1 {
				hostname = host[:i]
				port := host[i+1:]

				if nonHTTPPorts[port] {
					log.Printf("[CONNECT] %s (non-HTTP port, tunneling blind)", host)
					return goproxy.OkConnect, host
				}
			}

			for _, domain := range bypassDomains {
				if hostname == domain || strings.HasSuffix(hostname, "."+domain) {
					log.Printf("[CONNECT] %s (bypass list, tunneling blind)", host)
					return goproxy.OkConnect, host
				}
			}

			log.Printf("[CONNECT] %s", host)
			return goproxy.MitmConnect, host
		}))

	// This fires for every decrypted request - both plain HTTP and the
	// now-decrypted contents of HTTPS requests. Every request is now run
	// through Coraza's rule engine before being allowed through.
	proxy.OnRequest().DoFunc(
	func(r *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		log.Printf("[REQUEST] %s %s%s", r.Method, r.Host, r.URL.Path)
		if isCloudflareChallengeAsset(r) {
	return r, nil // Cloudflare bot-check script, skip WAF inspection
}
		
		sourceIP := r.RemoteAddr
		if idx := strings.LastIndex(sourceIP, ":"); idx != -1 {
			sourceIP = sourceIP[:idx]
		}
		
		// 1. Rate Limit Check via HTTP to Spring Gateway
		isAllowed, err := checkRateLimit(r.Header.Get("Authorization"), sourceIP, r.Host)
		if err != nil {
			log.Printf("[WAF] rate limit check failed, allowing: %v", err)
		} else if !isAllowed {
			log.Printf("[BLOCKED] %s %s%s -> Rate Limit Exceeded", r.Method, r.Host, r.URL.Path)
			return r, goproxy.NewResponse(r,
				goproxy.ContentTypeText, http.StatusOK,
				"")
		}

		// 2. Coraza WAF Inspection
		result, err := inspector.Inspect(r)
		
		if err != nil {
			log.Printf("[WAF] inspection error (allowing request through): %v", err)
			return r, nil
		}

		if result.Blocked {
			log.Printf("[BLOCKED] %s %s%s -> %s (rule %d)",
				r.Method, r.Host, r.URL.Path, result.AttackType, result.RuleID)

			sourceIP := r.RemoteAddr
			if idx := strings.LastIndex(sourceIP, ":"); idx != -1 {
				sourceIP = sourceIP[:idx]
			}
			logger.ReportBlocked(sourceIP, r.Host, r.URL.Path, result.AttackType)

			return r, goproxy.NewResponse(r,
				goproxy.ContentTypeText, http.StatusOK,
				"")
		}

		// Clean request - log if it's worth logging, then forward untouched
		if isImportantRequest(r) {
			sourceIP := r.RemoteAddr
			if idx := strings.LastIndex(sourceIP, ":"); idx != -1 {
				sourceIP = sourceIP[:idx]
			}
			log.Printf("[DEBUG] Reporting PASSED for %s%s", r.Host, r.URL.Path)
			logger.ReportEvent("PASSED", sourceIP, r.Host, r.URL.Path, "", "Clean request passed")
		}

		return r, nil // clean request - forward untouched
	})
	addr := "0.0.0.0:8888"
	log.Printf("MITM forward proxy listening on %s", addr)
	log.Printf("Point Chrome's proxy settings at this address to test")
	log.Fatal(http.ListenAndServe(addr, proxy))
}
