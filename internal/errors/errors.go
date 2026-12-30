package errors

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

func WriteHTTP1JSONError(w io.Writer, status int, code, message string) {
	body := map[string]interface{}{
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}

	b, _ := json.Marshal(body)

	_, _ = fmt.Fprintf(
		w,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(b), b,
	)
}

func WriteHTTP2JSONError(w http.ResponseWriter, status int, code, message string) {
	body := map[string]interface{}{
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}

	b, _ := json.Marshal(body)

	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Content-Length", fmt.Sprintf("%d", len(b)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, string(b))
}

var (
	// ErrNoMatchingRule means egress is denied because no rule matched.
	ErrNoMatchingRule = errors.New("no matching egress rule")
	// ErrTLSNotIntercepted means a schema rule matched TLS traffic, but the
	// encrypted body cannot be validated without TLS interception.
	ErrTLSNotIntercepted = errors.New("TLS request cannot be schema-validated")
	// ErrUnsupportedProtocol means a rule requires schema validation, but the
	// request is not parseable as HTTP.
	ErrUnsupportedProtocol = errors.New("request cannot be schema-validated")
)

var (
	// ErrTLSNotMasked means a rule requires masking, but the TLS traffic is
	// not intercepted, so the encrypted payload cannot be masked.
	ErrTLSNotMasked = errors.New("TLS request cannot be masked")
	// ErrMaskingUnsupportedProtocol means a rule requires masking, but the
	// traffic cannot be parsed as HTTP.
	ErrMaskingUnsupportedProtocol = errors.New("traffic cannot be masked")
)

// ErrInvalidJSON is returned when request masking configures json_paths on a
// non-empty request body that is not valid structured JSON.
var ErrInvalidJSON = errors.New("payload is not valid JSON for json_paths masking")

var ErrBodyTooLarge = errors.New("request body too large")

// ErrMalformedRequest means the payload is not parseable as an HTTP request.
var ErrMalformedRequest = errors.New("malformed HTTP request")

// ErrRequestBodyUnreadable means the request body could not be read from the
// client connection.
var ErrRequestBodyUnreadable = errors.New("request body cannot be read")

// ErrMaskingFailed means masking was configured for the traffic, but could not
// be applied to the payload.
var ErrMaskingFailed = errors.New("masking failed")

// ErrNotFound is returned when a key is absent or has expired.
var ErrNotFound = errors.New("cache: entry not found")

var (
	ErrUnsupportedScheme = errors.New("unsupported secret reference scheme")
	ErrProviderMissing   = errors.New("secret provider is not configured")
	// ErrSecretResolutionFailed means a configured secret binding could not be
	// resolved or injected, so the request was not forwarded.
	ErrSecretResolutionFailed = errors.New("secret resolution failed")
)

var (
	ErrUpstreamDial     = errors.New("upstream unreachable")
	ErrUpstreamWrite    = errors.New("upstream write failed")
	ErrUpstreamResponse = errors.New("upstream response failed")
)

var (
	// ErrDestinationDenied means the original destination failed the matched
	// rule's SSRF/DNS binding policy.
	ErrDestinationDenied = errors.New("destination denied by policy")
	// ErrDestinationMismatch means the original destination address is not one
	// of the addresses resolved for the matched hostname.
	ErrDestinationMismatch = errors.New("destination does not match resolved hostname")
	// ErrResponseSchemaFailed means the upstream response body did not match
	// the rule's response_schema.
	ErrResponseSchemaFailed = errors.New("response schema validation failed")
	// ErrToolDenied means a JSON-RPC/MCP tool call was rejected by policy.
	ErrToolDenied = errors.New("tool denied by policy")
	// ErrRateLimited means the rule's rate limiter rejected the request.
	ErrRateLimited = errors.New("rate limit exceeded")
	// ErrDomainDenied means a DNS name failed the configured DNS policy.
	ErrDomainDenied = errors.New("domain denied by DNS policy")
	// ErrDNSTunneling means a DNS query looked like tunneling/exfiltration.
	ErrDNSTunneling = errors.New("DNS tunneling detected")
	// ErrUpstreamTLS means an intercepted upstream TLS handshake failed
	// verification or client authentication.
	ErrUpstreamTLS = errors.New("upstream TLS verification failed")
)
