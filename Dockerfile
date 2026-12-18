# ===== BUILD STAGE =====
FROM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/security-dashboard .

# ===== RUNTIME STAGE =====
FROM alpine:3.21

# nmap runs unprivileged (TCP connect scan); no root or raw sockets needed.
RUN apk add --no-cache ca-certificates nmap nmap-scripts wget \
 && addgroup -S app && adduser -S -G app app

WORKDIR /app

COPY --from=builder /out/security-dashboard .
COPY templates ./templates
COPY static ./static

USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

CMD ["./security-dashboard"]
