# Builds an unprivileged agentgated image for `make demo`. Not the
# production deployment path (see README's systemd/`make install` flow for
# that) — this exists to let anyone try the proxy in under a minute without
# root or a real DNS port.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/agentgated ./cmd/agentgated

FROM alpine:3.20
RUN adduser -D -H -u 10001 agentgated
COPY --from=build /out/agentgated /usr/local/bin/agentgated
USER agentgated
ENTRYPOINT ["/usr/local/bin/agentgated"]
