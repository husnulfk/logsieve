FROM golang:1.25-bookworm AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/logsieve ./cmd/logsieve

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends grep python3 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/logsieve /usr/local/bin/logsieve
COPY testdata /testdata
WORKDIR /testdata
ENTRYPOINT ["logsieve"]
