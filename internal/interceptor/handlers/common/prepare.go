package common

import (
	"context"
	e "errors"
	"net/http"
	"strings"

	"github.com/alserok/lightrail/internal/errors"
	metricsotel "github.com/alserok/lightrail/internal/providers/metrics/otel"
	"github.com/alserok/lightrail/internal/utils/readers"
	"github.com/alserok/lightrail/internal/utils/schema/validator"
)

func PrepareRequest(
	ctx context.Context,
	req *http.Request,
	match *validator.SelectedRule,
	observer metricsotel.RequestObserver,
	w ResponseWriter,
) ([]byte, error) {
	traffic := match.Traffic

	maxBody := traffic.MaxRequestBytes
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	if req.ContentLength > maxBody {
		observer.Fail(errors.ErrBodyTooLarge)
		w.WriteJSONError(http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_request_bytes")
		return nil, e.New("request body exceeds max_request_bytes")
	}

	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Expect")), "100-continue") {
		if err := w.WriteContinue(); err != nil {
			return nil, err
		}
	}

	body, err := readers.ReadLimited(req.Body, maxBody)
	if err != nil {
		if e.Is(err, errors.ErrBodyTooLarge) {
			observer.Fail(errors.ErrBodyTooLarge)
			w.WriteJSONError(http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds max_request_bytes")
		} else {
			observer.Fail(errors.ErrRequestBodyUnreadable)
			w.WriteJSONError(http.StatusBadRequest, "invalid_request", "failed to read request body")
		}
		return nil, err
	}

	return body, nil
}
