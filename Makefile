GO ?= go
BIN := bin/lightrail-sidecar
CLI := bin/lightrail
ifeq ($(OS),Windows_NT)
BIN := bin/lightrail-sidecar.exe
CLI := bin/lightrail.exe
endif

.PHONY: build build-cli test test-race vet fmt tidy clean

build:
	$(GO) build -trimpath -o $(BIN) ./cmd/lightrail/sidecar

build-cli:
	$(GO) build -trimpath -o $(CLI) ./cmd/lightrail/cli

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
