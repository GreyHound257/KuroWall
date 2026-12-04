FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN go build -o /dns-engine ./cmd/dns-engine

FROM alpine:3.20
COPY --from=builder /dns-engine /usr/local/bin/dns-engine
EXPOSE 53/udp 53/tcp 853/tcp 8053/tcp
CMD ["/usr/local/bin/dns-engine"]
