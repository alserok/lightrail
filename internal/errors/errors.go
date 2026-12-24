package errors

import "errors"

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
