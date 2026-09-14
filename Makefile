BINARY  := agentgated
DIST    := dist
VERSION ?= dev

.PHONY: build test fmt vet clean install demo demo-down

build:
	mkdir -p $(DIST)
	go build -ldflags "-X main.version=$(VERSION)" -o $(DIST)/$(BINARY) ./cmd/agentgated

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l .

clean:
	rm -rf $(DIST)

install: build
	install -m 0755 $(DIST)/$(BINARY) /usr/local/sbin/$(BINARY)
	mkdir -p /etc/agentgated
	install -m 0644 init/agentgated.service /etc/systemd/system/agentgated.service

# Runs agentgated unprivileged in Docker on high ports (see demo/) with a
# toy allowlist, then exercises it: a DNS lookup and a CONNECT tunnel for
# an allow-listed host, the same for a host that isn't allow-listed, and a
# CONNECT tunnel to a host that IS allow-listed but sits on the shipped
# DoH-resolver denylist -- showing that override winning anyway. Needs
# `dig` and `curl` on the host; the daemon itself runs entirely in the
# container.
demo:
	docker compose -f demo/docker-compose.yml up -d --build
	@for i in $$(seq 1 20); do \
		dig @127.0.0.1 -p 1053 +time=1 +tries=1 api.anthropic.com >/dev/null 2>&1 && break; \
		sleep 0.5; \
	done
	@echo; echo "=== DNS: api.anthropic.com (allow-listed) ==="
	dig @127.0.0.1 -p 1053 api.anthropic.com +short
	@echo; echo "=== DNS: evil.example (not allow-listed -> NXDOMAIN) ==="
	dig @127.0.0.1 -p 1053 evil.example | grep -i status
	@echo; echo "=== CONNECT: api.anthropic.com (allow-listed) ==="
	curl -sv -o /dev/null -x http://127.0.0.1:1080 https://api.anthropic.com 2>&1 | grep -m1 "< HTTP" || true
	@echo; echo "=== CONNECT: one.one.one.one (allow-listed, but a known DoH resolver -> hard-blocked) ==="
	curl -sv -o /dev/null -x http://127.0.0.1:1080 https://one.one.one.one 2>&1 | grep -m1 "< HTTP" || true
	@echo; echo "=== CONNECT: evil.example (not allow-listed) ==="
	curl -sv -o /dev/null -x http://127.0.0.1:1080 https://evil.example 2>&1 | grep -m1 "< HTTP" || true
	@echo; echo "=== agentgated's own decision log ==="
	docker compose -f demo/docker-compose.yml logs --no-color agentgated | tail -20
	$(MAKE) demo-down

demo-down:
	docker compose -f demo/docker-compose.yml down
