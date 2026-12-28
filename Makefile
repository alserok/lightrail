GO ?= go
BIN := bin/lightrail-sidecar

.PHONY: build test test-race vet fmt tidy clean

build:
	$(GO) build -trimpath -o $(BIN) ./cmd/lightrail-sidecar

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

tidy:
	$(GO) mod tidy

clean:
	$(GO) clean
	rm -rf bin
