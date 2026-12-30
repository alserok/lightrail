package http2

import (
	"net/http"

	"github.com/alserok/lightrail/internal/cache"
	"github.com/alserok/lightrail/internal/interceptor/policies"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	secretproviders "github.com/alserok/lightrail/internal/providers/secrets"
	"github.com/alserok/lightrail/internal/utils/masking"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
)

type request struct {
	Writer          http.ResponseWriter
	Request         *http.Request
	Host            string
	Destination     string
	Match           *validator.SelectedRule
	TLSUpstream     bool
	HTTP2Upstream   bool
	Masker          *masking.RuleMasker
	Observer        metricsotel.RequestObserver
	Resolver        *secretproviders.Resolver
	SchemaValidator validator.Validator
	CacheStore      cache.Cache
	Metrics         *metricsotel.Recorder
	Policies        *policies.Set
}
