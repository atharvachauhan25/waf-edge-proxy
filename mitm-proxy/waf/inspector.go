package waf

import (
	"bytes"
	"fmt"
	"io"
	"net/http"

	"github.com/corazawaf/coraza/v3"
)

// These rules mirror the custom SecRules you already validated in the
// Caddy/Coraza setup (path traversal, SQLi, XSS, command injection) plus
// the file-upload signature checks from HelloController.java, ported to
// run inline against decrypted proxy traffic for ANY destination host.
const rules = `
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off

# --- Path Traversal ---
SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx (\.\.\/|\.\.\\\\|\.\.%2f|\.\.%5c|\.\.%255c)" \
    "id:200001,phase:2,t:none,t:urlDecodeUni,deny,status:403,log,msg:'Path Traversal detected',tag:'attack-path-traversal'"

# --- SQL Injection ---
SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx (?i:('|%27)?\s*(or|and)\s*('|%27)?\d+('|%27)?\s*=\s*('|%27)?\d+|union\s+select|--(\s|$)|;--|sleep\(\d+\))" \
    "id:200002,phase:2,t:none,t:urlDecodeUni,deny,status:403,log,msg:'SQL Injection detected',tag:'attack-sqli'"

# --- XSS ---
SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx (?i:<script|onerror\s*=|onload\s*=|javascript:|<img[^>]+onerror)" \
    "id:200003,phase:2,t:none,t:urlDecodeUni,deny,status:403,log,msg:'XSS detected',tag:'attack-xss'"

# --- Command Injection ---
SecRule REQUEST_URI|ARGS|REQUEST_HEADERS "@rx (;\s*(ls|cat|whoami|id|pwd)\b|\|\s*(ls|cat|whoami)\b|\$\(.+\)|` + "`" + `.+` + "`" + `)" \
    "id:200004,phase:2,t:none,deny,status:403,log,msg:'Command Injection detected',tag:'attack-cmdi'"

# --- Known malware test signature (EICAR) ---
SecRule REQUEST_BODY "@contains X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" \
    "id:200005,phase:2,t:none,deny,status:403,log,msg:'EICAR test file detected',tag:'attack-malware'"

# --- Webshell signatures ---
SecRule REQUEST_BODY "@rx (?i:<\?php|<%eval|system\()" \
    "id:200006,phase:2,t:none,deny,status:403,log,msg:'Webshell signature detected',tag:'attack-webshell'"
`

// Inspector wraps a Coraza WAF instance configured with the rules above.
type Inspector struct {
	waf coraza.WAF
}

func NewInspector() (*Inspector, error) {
	cfg := coraza.NewWAFConfig().WithDirectives(rules)
	w, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize Coraza WAF: %w", err)
	}
	return &Inspector{waf: w}, nil
}

// Result describes the outcome of inspecting a single request.
type Result struct {
	Blocked    bool
	AttackType string // human-readable, matches the tags above
	RuleID     int
	Message    string
}

// attackTypeFromTag converts a Coraza rule tag into the same attack-type
// vocabulary your Spring Logger / dashboard already expects.
func attackTypeFromTag(tag string) string {
	switch tag {
	case "attack-path-traversal":
		return "Path Traversal"
	case "attack-sqli":
		return "SQLi"
	case "attack-xss":
		return "XSS"
	case "attack-cmdi":
		return "Command Injection"
	case "attack-malware":
		return "EICAR Test File"
	case "attack-webshell":
		return "Malicious Script Content"
	default:
		return "Unknown"
	}
}

// Inspect runs a decrypted HTTP request through the Coraza rule engine.
// It reads and restores the request body so the request can still be
// forwarded on to the real destination afterward if it isn't blocked.
func (i *Inspector) Inspect(r *http.Request) (*Result, error) {
	tx := i.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	tx.ProcessConnection(r.RemoteAddr, 0, "", 0)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)

	for name, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	tx.ProcessRequestHeaders()

	if r.Body != nil {
		bodyBytes, err := io.ReadAll(r.Body)
		if err == nil {
			_, _, _ = tx.WriteRequestBody(bodyBytes)
			// restore body so the request can still be forwarded if clean
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			r.ContentLength = int64(len(bodyBytes))
		}
	}

	interruption, err := tx.ProcessRequestBody()
	if err != nil {
		return nil, fmt.Errorf("coraza ProcessRequestBody failed: %w", err)
	}

	if interruption == nil {
		// headers-only interruption (e.g. from ProcessRequestHeaders) also possible
		interruption = tx.Interruption()
	}

	if interruption != nil {
		ruleID := interruption.RuleID
		matched := tx.MatchedRules()
		if ruleID == 0 && len(matched) > 0 {
			ruleID = matched[0].Rule().ID()
		}
		tag := firstAttackTag(ruleID)

		for _, mr := range matched {
			for _, md := range mr.MatchedDatas() {
				fmt.Printf("[WAF-DEBUG] rule=%d variable=%s key=%s value=%q\n",
					mr.Rule().ID(), md.Variable().Name(), md.Key(), md.Value())
			}
		}

		return &Result{
			Blocked:    true,
			AttackType: attackTypeFromTag(tag),
			RuleID:     ruleID,
		}, nil
	}

	return &Result{Blocked: false}, nil
}

// firstAttackTag pulls the matched rule's tag off the interruption's
// associated data where available. Coraza's Interruption doesn't carry
// tags directly, so in practice we match by RuleID range instead.
func firstAttackTag(ruleID int) string {
	switch ruleID {
	case 200001:
		return "attack-path-traversal"
	case 200002:
		return "attack-sqli"
	case 200003:
		return "attack-xss"
	case 200004:
		return "attack-cmdi"
	case 200005:
		return "attack-malware"
	case 200006:
		return "attack-webshell"
	default:
		return "unknown"
	}
}
