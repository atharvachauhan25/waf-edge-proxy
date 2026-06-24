package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"mitmproxy/waf"
)

func main() {
	inspector, err := waf.NewInspector()
	if err != nil {
		log.Fatalf("failed to init inspector: %v", err)
	}

	tests := []struct {
		name   string
		method string
		target string
	}{
		{"clean request", "GET", "https://example.com/search?q=hello"},
		{"path traversal", "GET", "https://example.com/download?file=..%2f..%2f..%2fetc%2fpasswd"},
		{"sql injection", "GET", "https://example.com/login?user=admin%27%20OR%20%271%27%3D%271"},
		{"xss", "GET", "https://example.com/comment?text=%3Cscript%3Ealert(1)%3C%2Fscript%3E"},
		{"command injection", "GET", "https://example.com/ping?host=8.8.8.8%3Bwhoami"},
	}

	for _, t := range tests {
		req := httptest.NewRequest(t.method, t.target, nil)
		req.RemoteAddr = "192.168.1.50:54321"

		result, err := inspector.Inspect(req)
		if err != nil {
			fmt.Printf("%-20s ERROR: %v\n", t.name, err)
			continue
		}

		status := "ALLOWED"
		if result.Blocked {
			status = fmt.Sprintf("BLOCKED (%s, rule %d)", result.AttackType, result.RuleID)
		}
		fmt.Printf("%-20s %s\n", t.name, status)
	}

	_ = http.StatusOK
}
