# Production multi-stage container with strictly pinned base images and zero external network dependencies.
FROM golang:1.23.6-alpine3.21 AS builder

WORKDIR /app
COPY go.mod ./
COPY configs/ ./configs/
COPY src/ ./src/
COPY tests/ ./tests/

# Verify unit, invariant, and adversarial suites during container build
RUN CGO_ENABLED=0 GOOS=linux go test ./tests/...
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sentinel ./src/cmd/sentinel

FROM alpine:3.21

WORKDIR /app
RUN addgroup -S sentinel && adduser -S sentinel -G sentinel
COPY --from=builder /out/sentinel /app/sentinel
COPY --from=builder /app/configs /app/configs
COPY data/ /app/data/
RUN mkdir -p /app/artifacts && chown -R sentinel:sentinel /app

USER sentinel
EXPOSE 8080

ENTRYPOINT ["/app/sentinel"]
CMD ["--calls", "100000", "--policy", "/app/configs/default_policy.json", "--out-dir", "/app/artifacts"]
