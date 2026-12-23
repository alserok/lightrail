# syntax=docker/dockerfile:1

FROM golang:1.27 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w" \
    -o /out/lightrail ./cmd/lightrail-sidecar

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/lightrail /lightrail
USER nonroot:nonroot
ENTRYPOINT ["/lightrail"]
CMD ["--config", "/etc/lightrail/config.yaml"]
