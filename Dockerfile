# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY pkg/ ./pkg/

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/syn4ps3 ./cmd/syn4ps3

FROM scratch
LABEL org.opencontainers.image.title="syn4ps3" \
      org.opencontainers.image.description="Line-rate eBPF/XDP and host/kernel-event fixed-point neural inference and sandboxed edge swarm engine" \
      org.opencontainers.image.source="https://github.com/fr0g-66723067-io/syn4ps3" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/syn4ps3 /syn4ps3

EXPOSE 9998/udp 9997/udp 9108/tcp 9110/tcp
ENTRYPOINT ["/syn4ps3"]
CMD ["version"]
