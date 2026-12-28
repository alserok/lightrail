package masking

import (
	"encoding/json"
	e "errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
)

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

func TestPartialAndHashStrategies(t *testing.T) {
	partialMasker, err := Compile([]config.MaskRule{
		{
			Headers:    []string{"X-Card", "X-Short", "X-Custom"},
			Strategy:   config.MaskStrategyPartial,
			KeepPrefix: 0,
			KeepSuffix: intPtr(4),
		},
		{
			Headers:    []string{"X-Email"},
			Strategy:   config.MaskStrategyPartial,
			KeepPrefix: 2,
			KeepSuffix: intPtr(4),
			MaskChar:   "#",
		},
		{
			Headers:    []string{"X-Zero"},
			Strategy:   config.MaskStrategyPartial,
			KeepSuffix: intPtr(0),
		},
	})
	if err != nil {
		t.Fatalf("Compile(partial) error = %v", err)
	}

	headers := http.Header{
		"X-Card":   []string{"4111-1111-1111-1234"},
		"X-Short":  []string{"1234"}, // length <= keep_suffix must be fully masked
		"X-Email":  []string{"alice@example.com"},
		"X-Zero":   []string{"topsecret"},
		"X-Safe":   []string{"untouched"},
		"X-Custom": []string{""},
	}
	if _, err := partialMasker.MaskRequest(headers, nil, nil); err != nil {
		t.Fatalf("MaskRequest() error = %v", err)
	}

	if got := headers.Get("X-Card"); got != "****1234" {
		t.Fatalf("X-Card = %q, want ****1234", got)
	}
	if got := headers.Get("X-Short"); got != "****" {
		t.Fatalf("X-Short = %q, want **** (must not leak short secret)", got)
	}
	if got := headers.Get("X-Email"); got != "al####.com" {
		t.Fatalf("X-Email = %q, want al####.com", got)
	}
	if got := headers.Get("X-Zero"); got != "****" {
		t.Fatalf("X-Zero = %q, want ****", got)
	}
	if got := headers.Get("X-Safe"); got != "untouched" {
		t.Fatalf("X-Safe = %q, want untouched", got)
	}
	if got := headers.Get("X-Custom"); got != "" {
		t.Fatalf("X-Custom = %q, want empty", got)
	}

	hashMasker, err := Compile([]config.MaskRule{
		{
			Headers:    []string{"X-User-ID"},
			Strategy:   config.MaskStrategyHash,
			HashPrefix: strPtr("h:"),
			HashLength: 12,
		},
	})
	if err != nil {
		t.Fatalf("Compile(hash) error = %v", err)
	}

	h1 := http.Header{}
	h1.Set("X-User-ID", "user-42")
	h2 := http.Header{}
	h2.Set("X-User-ID", "user-42")
	_, _ = hashMasker.MaskRequest(h1, nil, nil)
	_, _ = hashMasker.MaskResponse(h2, nil)

	gotHash := h1.Get("X-User-ID")
	if !strings.HasPrefix(gotHash, "h:") || len(gotHash) != 14 {
		t.Fatalf("hash output = %q, want h:<12 hex chars>", gotHash)
	}
	if gotHash != h2.Get("X-User-ID") {
		t.Fatalf("hash not deterministic across request/response: %q != %q", gotHash, h2.Get("X-User-ID"))
	}
}

func TestMaskQueryAndDirectionScoping(t *testing.T) {
	masker, err := Compile([]config.MaskRule{
		{
			Direction: config.MaskDirectionRequest,
			Headers:   []string{"X-Req-Secret"},
			Query:     []string{"api_key", "ssn"},
		},
		{
			Direction: config.MaskDirectionResponse,
			Headers:   []string{"X-Resp-Secret"},
		},
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	reqHeaders := http.Header{
		"X-Req-Secret":  []string{"req-secret-9999"},
		"X-Resp-Secret": []string{"should-not-mask-on-req"},
	}
	u, _ := url.Parse("https://api.example.com/v1/search?api_key=abcdef1234&page=1&ssn=123-45-6789")
	if _, err := masker.MaskRequest(reqHeaders, u, nil); err != nil {
		t.Fatalf("MaskRequest() error = %v", err)
	}

	if got := reqHeaders.Get("X-Req-Secret"); got != "****9999" {
		t.Fatalf("X-Req-Secret = %q, want ****9999", got)
	}
	if got := reqHeaders.Get("X-Resp-Secret"); got != "should-not-mask-on-req" {
		t.Fatalf("X-Resp-Secret = %q, want untouched on request", got)
	}
	if got := u.Query().Get("api_key"); got != "****1234" {
		t.Fatalf("query api_key = %q, want ****1234", got)
	}
	if got := u.Query().Get("ssn"); got != "****6789" {
		t.Fatalf("query ssn = %q, want ****6789", got)
	}
	if got := u.Query().Get("page"); got != "1" {
		t.Fatalf("query page = %q, want 1", got)
	}

	respHeaders := http.Header{
		"X-Req-Secret":  []string{"should-not-mask-on-resp"},
		"X-Resp-Secret": []string{"resp-secret-8888"},
	}
	if _, err := masker.MaskResponse(respHeaders, nil); err != nil {
		t.Fatalf("MaskResponse() error = %v", err)
	}
	if got := respHeaders.Get("X-Req-Secret"); got != "should-not-mask-on-resp" {
		t.Fatalf("X-Req-Secret = %q, want untouched on response", got)
	}
	if got := respHeaders.Get("X-Resp-Secret"); got != "****8888" {
		t.Fatalf("X-Resp-Secret = %q, want ****8888", got)
	}
}

func TestMaskJSONPathsWithWildcardsAndSubtrees(t *testing.T) {
	masker, err := Compile([]config.MaskRule{
		{
			JSONPaths: []string{
				"params.ssn",
				"params.users.*.phone",
				"params.pin",
				"params.credentials",
			},
		},
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	input := []byte(`{
		"jsonrpc": "2.0",
		"params": {
			"ssn": "123-45-6789",
			"pin": 987654,
			"safe": "hello",
			"users": [
				{"name": "Alice", "phone": "+1-555-010-1111"},
				{"name": "Bob", "phone": "+1-555-010-2222"}
			],
			"credentials": {
				"secret": "abcdef9999",
				"short": "abc"
			}
		}
	}`)

	out, err := masker.MaskRequest(nil, nil, input)
	if err != nil {
		t.Fatalf("MaskRequest() error = %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("Unmarshal(masked) error = %v", err)
	}

	params := parsed["params"].(map[string]any)
	if params["ssn"] != "****6789" {
		t.Fatalf("params.ssn = %v, want ****6789", params["ssn"])
	}
	if params["pin"] != "****7654" {
		t.Fatalf("params.pin = %v, want ****7654", params["pin"])
	}
	if params["safe"] != "hello" {
		t.Fatalf("params.safe = %v, want hello", params["safe"])
	}

	users := params["users"].([]any)
	if users[0].(map[string]any)["phone"] != "****1111" || users[1].(map[string]any)["phone"] != "****2222" {
		t.Fatalf("params.users = %#v", users)
	}
	if users[0].(map[string]any)["name"] != "Alice" {
		t.Fatalf("params.users[0].name = %v, want Alice", users[0].(map[string]any)["name"])
	}

	creds := params["credentials"].(map[string]any)
	if creds["secret"] != "****9999" || creds["short"] != "****" {
		t.Fatalf("params.credentials = %#v", creds)
	}
}

func TestMaskRequestJSONPathsFailsClosedOnMalformedJSON(t *testing.T) {
	masker, err := Compile([]config.MaskRule{
		{
			Direction: config.MaskDirectionBoth,
			JSONPaths: []string{"params.ssn"},
			PII:       []string{config.MaskPIIEmail},
		},
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	// Non-empty non-JSON request body must fail closed when json_paths applies.
	if _, err := masker.MaskRequest(nil, nil, []byte("not json {")); !e.Is(err, errors.ErrInvalidJSON) {
		t.Fatalf("MaskRequest(invalid JSON) error = %v, want ErrInvalidJSON", err)
	}

	// Empty request body (e.g. GET) is allowed.
	if out, err := masker.MaskRequest(nil, nil, nil); err != nil || len(out) != 0 {
		t.Fatalf("MaskRequest(empty) = %q, %v", out, err)
	}

	// Non-JSON upstream response (e.g. plain-text 500 error) still masks PII without failing.
	respOut, err := masker.MaskResponse(nil, []byte("error for user alice@example.com"))
	if err != nil {
		t.Fatalf("MaskResponse(text) error = %v", err)
	}
	if string(respOut) != "error for user ****.com" {
		t.Fatalf("MaskResponse(text) = %q, want %q", respOut, "error for user ****.com")
	}
}

func TestBuiltinPIIAndCustomPatternsInJSONAndText(t *testing.T) {
	masker, err := Compile([]config.MaskRule{
		{
			PII: []string{
				config.MaskPIIEmail,
				config.MaskPIICreditCard,
				config.MaskPIISSN,
				config.MaskPIIIPv4,
				config.MaskPIIJWT,
				config.MaskPIIAPIKey,
			},
			Patterns: []string{`\bEMP-\d{6}\b`},
		},
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	payload := []byte(`{"note":"Email bob@corp.io, card 4111-1111-1111-4321, ssn 123-45-6789, ip 10.20.30.40, id EMP-654321, auth Bearer sk-live-abcdef9876, jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}`)
	out, err := masker.MaskResponse(nil, payload)
	if err != nil {
		t.Fatalf("MaskResponse() error = %v", err)
	}

	var decoded map[string]string
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	note := decoded["note"]
	for _, forbidden := range []string{
		"bob@corp.io",
		"4111-1111-1111-4321",
		"123-45-6789",
		"10.20.30.40",
		"EMP-654321",
		"sk-live-abcdef9876",
		"eyJhbGciOiJIUzI1NiJ9",
	} {
		if strings.Contains(note, forbidden) {
			t.Fatalf("masked note still contains %q: %q", forbidden, note)
		}
	}
	for _, expected := range []string{
		"****p.io",
		"****4321",
		"****6789",
		"****0.40",
		"****4321",
		"Bearer ****9876",
	} {
		if !strings.Contains(note, expected) {
			t.Fatalf("masked note missing expected partial mask %q: %q", expected, note)
		}
	}
}
