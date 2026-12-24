package common

import (
	"fmt"
	"io"
	"net/http"
)

func WriteJSONError(w io.Writer, status int, code, message string) {
	body := fmt.Sprintf("{\"error\":{\"code\":%q,\"message\":%q}}\n", code, message)
	_, _ = fmt.Fprintf(
		w,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body,
	)
}
