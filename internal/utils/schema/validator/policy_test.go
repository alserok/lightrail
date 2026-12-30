package validator

import (
	"context"
	e "errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/alserok/lightrail/internal/config"
	"github.com/alserok/lightrail/internal/errors"
)

func matchedRule(match *config.RequestMatch) config.Rule {
	rule := endpointRule("exact", "api.example.com")
	rule.Match = match
	return rule
}

func TestMatchRequestMethodPathHeadersQuery(t *testing.T) {
	v := mustValidator(t,
		matchedRule(&config.RequestMatch{
			Methods: []string{"POST"},
			Paths:   []string{"/v1/chat"},
			Headers: map[string]string{"X-Tenant": "acme"},
			Query:   map[string]string{"stream": "true"},
		}),
		withSchema(endpointRule("exact", "api.example.com"), map[string]any{"type": "object"}),
	)

	headers := http.Header{"X-Tenant": []string{"acme"}}
	query := url.Values{"stream": []string{"true"}}
	match, err := v.Match(context.Background(), Request{
		Host: "api.example.com", Method: "POST", Path: "/v1/chat", Headers: headers, Query: query,
	})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if match.Index != 0 || match.HasSchema {
		t.Fatalf("Match() = %#v, want first rule without schema", match)
	}
	if match.Match == nil || len(match.Match.Methods) != 1 {
		t.Fatalf("SelectedRule.Match = %+v, want request match exposed", match.Match)
	}

	// A GET falls through to the second rule, which has no request match.
	match, err = v.Match(context.Background(), Request{Host: "api.example.com", Method: "GET", Path: "/v1/chat"})
	if err != nil {
		t.Fatalf("Match(GET) error = %v", err)
	}
	if match.Index != 1 || !match.HasSchema {
		t.Fatalf("Match(GET) = %#v, want fallback rule with schema", match)
	}

	// IgnoreMatch is used for TLS SNI classification before decryption.
	match, err = v.Match(context.Background(), Request{Host: "api.example.com", IgnoreMatch: true})
	if err != nil || match.Index != 0 {
		t.Fatalf("Match(IgnoreMatch) = %#v, %v; want first rule", match, err)
	}
}

func TestValidateResponseSchema(t *testing.T) {
	rule := endpointRule("exact", "api.example.com")
	rule.Rule.ResponseSchema = map[string]any{
		"type":     "object",
		"required": []any{"ok"},
		"properties": map[string]any{
			"ok": map[string]any{"type": "boolean"},
		},
	}
	v := mustValidator(t, rule)
	match, err := v.Match(context.Background(), Request{Host: "api.example.com"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if !match.HasResponseSchema {
		t.Fatal("HasResponseSchema = false, want true")
	}
	if err := v.ValidateResponse(context.Background(), match, Request{Host: "api.example.com", Body: []byte(`{"ok":true}`)}); err != nil {
		t.Fatalf("ValidateResponse(valid) error = %v", err)
	}
	err = v.ValidateResponse(context.Background(), match, Request{Host: "api.example.com", Body: []byte(`{"ok":"yes"}`)})
	var respErr *ResponseValidationError
	if !e.As(err, &respErr) {
		t.Fatalf("ValidateResponse(invalid) error = %v, want ResponseValidationError", err)
	}
	if err := v.ValidateResponse(context.Background(), match, Request{Host: "api.example.com", TLS: true, Body: []byte(`{}`)}); !e.Is(err, errors.ErrTLSNotIntercepted) {
		t.Fatalf("ValidateResponse(TLS) error = %v, want ErrTLSNotIntercepted", err)
	}
}

func TestCheckMCPPolicy(t *testing.T) {
	rule := endpointRule("exact", "mcp.example.com")
	rule.Rule.MCPPolicy = &config.MCPPolicy{
		AllowedMethods: []string{"tools/list", "tools/call"},
		AllowedTools:   []string{"get_weather"},
		DeniedTools:    []string{"exec"},
	}
	v := mustValidator(t, rule)
	match, err := v.Match(context.Background(), Request{Host: "mcp.example.com"})
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}

	okBodies := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_weather","arguments":{}}}`,
	}
	for _, body := range okBodies {
		if err := v.CheckMCPPolicy(match, []byte(body)); err != nil {
			t.Fatalf("CheckMCPPolicy(%s) error = %v", body, err)
		}
	}
	deniedBodies := []string{
		``,
		`not json`,
		`{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
	}
	for _, body := range deniedBodies {
		if err := v.CheckMCPPolicy(match, []byte(body)); !e.Is(err, errors.ErrToolDenied) {
			t.Fatalf("CheckMCPPolicy(%s) error = %v, want ErrToolDenied", body, err)
		}
	}
}
