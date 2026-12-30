package cache

import (
	"io"
	"net/http"
	"testing"
)

func TestKeyDeterministic(t *testing.T) {
	k1 := Key("GET", "example.com", "/path", "a=1", []byte("body"))
	k2 := Key("GET", "example.com", "/path", "a=1", []byte("body"))
	if k1 != k2 {
		t.Fatalf("Key() not deterministic: %q != %q", k1, k2)
	}
}

func TestKeyDiffersByEveryComponent(t *testing.T) {
	base := Key("GET", "example.com", "/path", "a=1", []byte("body"))
	cases := map[string]string{
		"method": Key("POST", "example.com", "/path", "a=1", []byte("body")),
		"host":   Key("GET", "other.example.com", "/path", "a=1", []byte("body")),
		"path":   Key("GET", "example.com", "/other", "a=1", []byte("body")),
		"query":  Key("GET", "example.com", "/path", "a=2", []byte("body")),
		"body":   Key("GET", "example.com", "/path", "a=1", []byte("different")),
	}
	for name, key := range cases {
		if key == base {
			t.Errorf("Key() unchanged when only %s differs", name)
		}
	}
}

func TestCacheableMethod(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "get", "head"} {
		if !CacheableMethod(method) {
			t.Errorf("CacheableMethod(%q) = false, want true", method)
		}
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		if CacheableMethod(method) {
			t.Errorf("CacheableMethod(%q) = true, want false", method)
		}
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	want := Entry{
		StatusCode: 200,
		Header: http.Header{
			"Content-Type": []string{"application/json"},
			"X-Multi":      []string{"a", "b"},
		},
		Body: []byte(`{"ok":true}`),
	}

	data, err := want.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	var got Entry
	err = got.Decode(data)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}

	if got.StatusCode != want.StatusCode {
		t.Fatalf("StatusCode = %d, want %d", got.StatusCode, want.StatusCode)
	}
	if string(got.Body) != string(want.Body) {
		t.Fatalf("Body = %q, want %q", got.Body, want.Body)
	}
	if got.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("Content-Type = %q", got.Header.Get("Content-Type"))
	}
	if len(got.Header["X-Multi"]) != 2 {
		t.Fatalf("X-Multi = %v, want two values", got.Header["X-Multi"])
	}
}

func TestEncodeNormalizesNilHeader(t *testing.T) {
	e := Entry{StatusCode: 204}

	data, err := e.Encode()
	if err != nil {
		t.Fatalf("Encode() error = %v", err)
	}

	var got Entry
	err = got.Decode(data)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}

	if got.Header == nil {
		t.Fatal("Header = nil, want an empty map")
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	var got Entry
	if err := got.Decode([]byte("not json")); err == nil {
		t.Fatal("Decode(garbage) error = nil, want an error")
	}
}

func TestToHTTP(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v", err)
	}
	entry := Entry{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte("hello"),
	}

	resp := entry.ToHTTP(req)
	if resp.StatusCode != 200 {
		t.Fatalf("StatusCode = %d, want 200", resp.StatusCode)
	}
	if resp.ContentLength != 5 {
		t.Fatalf("ContentLength = %d, want 5", resp.ContentLength)
	}
	if resp.Proto != "HTTP/1.1" {
		t.Fatalf("Proto = %q, want HTTP/1.1", resp.Proto)
	}
	if resp.Request != req {
		t.Fatal("Request was not carried over")
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if string(body) != "hello" {
		t.Fatalf("body = %q, want %q", body, "hello")
	}

	// The caller mutates response headers before writing them out; the stored
	// entry must not be affected.
	resp.Header.Set("Content-Type", "text/plain")
	if entry.Header.Get("Content-Type") != "application/json" {
		t.Fatal("ToHTTP did not clone the header")
	}
}
