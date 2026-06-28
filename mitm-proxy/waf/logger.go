package waf

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
)

// Logger reports blocked requests to the same Spring Logger service the
// Caddy/Coraza reverse-proxy setup already uses, so the existing dashboard
// and PostgreSQL schema keep working unchanged - now populated with
// events from every site the proxy inspects, not just your own backend.
type Logger struct {
	baseURL string // e.g. "http://localhost:8082"
	client  *http.Client
}

func NewLogger(baseURL string) *Logger {
	return &Logger{
		baseURL: baseURL,
		client:  &http.Client{},
	}
}

// ReportBlocked fires the same /logs/waf-event call your Caddy setup makes
// on a 403, but now sourceIp/endpoint refer to the real destination site
// the browser was blocked from reaching, not just your own backend.
func (l *Logger) ReportBlocked(sourceIP, destinationHost, path, attackType string) {
	u := l.baseURL + "/logs/waf-event?" + url.Values{
		"sourceIp":   {sourceIP},
		"endpoint":   {destinationHost + path},
		"attackType": {attackType},
	}.Encode()

	go func() {
		resp, err := l.client.Get(u)
		if err != nil {
			log.Printf("[LOGGER] failed to report blocked request: %v", err)
			return
		}
		defer resp.Body.Close()
	}()
}

type logPayload struct {
	SourceIp  string `json:"sourceIp"`
	EventType string `json:"eventType"`
	Endpoint  string `json:"endpoint"`
	RuleId    string `json:"ruleId"`
	Details   string `json:"details"`
}

// ReportEvent posts a clean event (e.g. PASSED) to the generic /logs
// ingest endpoint as a JSON body, matching LogController's @PostMapping.
func (l *Logger) ReportEvent(eventType, sourceIP, host, path, ruleID, details string) {
	payload := logPayload{
		SourceIp:  sourceIP,
		EventType: eventType,
		Endpoint:  host + path,
		RuleId:    ruleID,
		Details:   details,
	}

	go func() {
		body, err := json.Marshal(payload)
		if err != nil {
			log.Printf("[LOGGER] failed to marshal event: %v", err)
			return
		}
		resp, err := l.client.Post(l.baseURL+"/logs", "application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("[LOGGER] failed to report event: %v", err)
			return
		}
		defer resp.Body.Close()
	}()
}