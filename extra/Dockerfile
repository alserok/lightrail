# syntax=docker/dockerfile:1

# Build on the host platform and cross-compile with TARGETARCH below: running
# the Go compiler under emulation is an order of magnitude slower.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETARCH

# TARGETARCH comes from BuildKit and must not carry a default: a default
# shadows the automatic value, which would put an amd64 binary in every
# arm64 image. The fallback only matters for builders that set no platform.
RUN CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
    go build -trimpath -ldflags "-s -w" \
    -o /out/lightrail ./cmd/lightrail-sidecar

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/lightrail /lightrail
USER nonroot:nonroot
ENTRYPOINT ["/lightrail"]
CMD ["--config", "/etc/lightrail/config.yaml"]
