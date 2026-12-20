# Builds the Lightrail sidecar binary.
FROM golang:1.26-bookworm AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /bin/lightrail-sidecar ./cmd/lightrail/sidecar

# Minimal runtime image.
FROM gcr.io/distroless/static:nonroot

USER nonroot:nonroot

COPY --from=builder /bin/lightrail-sidecar /bin/lightrail-sidecar

ENTRYPOINT ["/bin/lightrail-sidecar"]
CMD ["--config", "/etc/lightrail/config.yaml"]
