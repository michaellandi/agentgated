# agentgated

[![CI](https://github.com/michaellandi/agentgated/actions/workflows/ci.yml/badge.svg)](https://github.com/michaellandi/agentgated/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/go-1.23%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**agentgated** is an egress control daemon for AI agents. It sits between an
agent's tools and the network, enforcing a single allow/deny hostname policy
across every path an agent can reach the outside world through: DNS lookups
and HTTP CONNECT tunnels alike, so an agent that already knows a destination
IP can't bypass policy by skipping resolution and data can't be exfiltrated
through DNS.

Every query and connection is logged (name, type, client, allow/block
decision, and whether it was served from cache or upstream). DNS queries
are also scored with observe-only exfiltration heuristics (entropy, length,
per-client unique-name bursts, and beaconing); matches are logged as
warnings and never change resolution or allow/deny decisions.

## Features

- Transparent DNS proxy — forwards queries to an upstream resolver over the
  same transport the client used (UDP or TCP). UDP answers that exceed the
  client's payload size are truncated (TC=1) so stub resolvers can retry
  over TCP
- HTTP CONNECT tunnel proxy — filters by the tunnel's target hostname using
  the same allow/deny list as DNS, then relays bytes opaquely (no TLS
  termination). Independent of that hostname policy, it also: restricts
  which ports a target may use, always blocks hosts on a built-in denylist
  (seeded with known DNS-over-HTTPS/DNS-over-TLS resolvers) regardless of
  any allow list — including by resolved IP, whether the client sent the
  address or a hostname that resolves to it, keeping last-known-good
  addresses if a later lookup fails — rejects a target that
  resolves to an internal-only address (loopback, link-local/cloud-metadata,
  private, shared/CGNAT, or other non-global space), and bounds how long
  any tunnel can stay open
- Static allow list or deny list filtering by hostname (suffix-matched, so an
  entry also covers its subdomains), shared by both proxies — reloadable
  live on `SIGHUP`, no restart needed
- Optional multi-tenant mode: resolve each request's allow/deny list from a
  URL template (e.g. keyed by client IP), fetched and refreshed in the
  background with fail-safe fallback to the last-known-good list
- Configurable redirect IP for blocked A queries, or NXDOMAIN
- In-memory response cache honoring upstream TTLs, capped at a configurable
  maximum lifetime and a configurable maximum number of entries. Truncated
  (TC=1) responses are not cached
- Structured per-query and per-connection logging to stdout or a log file
- Observe-only DNS exfiltration heuristics: Shannon entropy on subdomain
  labels, suspiciously long query names or labels, per-client unique-name
  bursts, and regular-interval beaconing. Matches emit a structured
  `dns exfiltration anomaly` warning and never block or rewrite a query
- Single static binary, no runtime dependencies

## Requirements

- Go 1.23+ to build
- Root (or `CAP_NET_BIND_SERVICE`) to bind port 53

## Building

```bash
make build
# binary at ./dist/agentgated
```

## Try it in a minute

No root, no port 53, no config file to write — `make demo` builds an image,
runs agentgated unprivileged in Docker on high ports with a toy allowlist
(`api.anthropic.com`, plus `one.one.one.one` on purpose), and exercises it:

```bash
make demo
```

```
=== DNS: api.anthropic.com (allow-listed) ===
160.79.104.10

=== DNS: evil.example (not allow-listed -> NXDOMAIN) ===
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 54466

=== CONNECT: api.anthropic.com (allow-listed) ===
< HTTP/1.1 200 Connection Established

=== CONNECT: one.one.one.one (allow-listed, but a known DoH resolver -> hard-blocked) ===
< HTTP/1.1 403 Forbidden

=== CONNECT: evil.example (not allow-listed) ===
< HTTP/1.1 403 Forbidden
```

That middle CONNECT result is the point of `connect_denylist_file`:
`one.one.one.one` is in the demo's allowlist, but it's also a public
DNS-over-HTTPS resolver on the shipped denylist, so it's blocked anyway —
an allowed hostname can't be used as a DoH tunnel to resolve (and
exfiltrate through) names this proxy never sees. See
[demo/](demo/) for the compose file and config, and
[Security model and known limitations](#security-model-and-known-limitations)
for what this does and doesn't close off.

## Releases

Tagged versions (`vX.Y.Z`) are built automatically by
[`.github/workflows/release.yml`](.github/workflows/release.yml) into static
binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`, and
`darwin/arm64`, published on the
[Releases page](https://github.com/michaellandi/agentgated/releases) as
`agentgated_<version>_<os>_<arch>.tar.gz` alongside a `checksums.txt`.

```bash
curl -LO https://github.com/michaellandi/agentgated/releases/download/vX.Y.Z/agentgated_vX.Y.Z_linux_amd64.tar.gz
curl -LO https://github.com/michaellandi/agentgated/releases/download/vX.Y.Z/checksums.txt
sha256sum -c checksums.txt --ignore-missing
tar xzf agentgated_vX.Y.Z_linux_amd64.tar.gz
```

`agentgated -version` prints the build's version.

## Installing

```bash
sudo make install
```

This installs the binary to `/usr/local/sbin/agentgated` and the systemd unit
to `/etc/systemd/system/agentgated.service`. Then set up config:

```bash
sudo mkdir -p /etc/agentgated
sudo cp configs/agentgated.yaml.example /etc/agentgated/agentgated.yaml
sudo cp configs/allowlist.txt.example /etc/agentgated/allowlist.txt
sudo cp configs/denylist.txt.example /etc/agentgated/denylist.txt
sudo systemctl daemon-reload
sudo systemctl enable --now agentgated
```

agentgated only filters traffic that's actually sent to it — installing and
running it doesn't, by itself, stop an agent from resolving DNS against
`8.8.8.8` directly or opening a raw TCP connection to `443` on its own. See
[Enforcing egress through agentgated](#enforcing-egress-through-agentgated)
to close those off.

## Enforcing egress through agentgated

agentgated is a filter, not a firewall — it only sees traffic that's routed
or configured to reach it. Getting real value out of it means making it the
*only* way out, not just *a* way out available alongside the agent's normal
network access. That's two separate things:

1. **Point the agent at agentgated.** Set the agent's DNS resolver to
   agentgated's `dns_listen` address (e.g. `nameserver 127.0.0.1` in
   `/etc/resolv.conf`, or the container/sandbox runtime's equivalent), and
   set `HTTP_PROXY`/`HTTPS_PROXY` (and lowercase `http_proxy`/`https_proxy`,
   since not every tool checks both) to agentgated's `connect_listen`
   address, e.g. `http://127.0.0.1:3128`.
2. **Block everything that skips step 1.** An agent (or a library it uses)
   that hardcodes a resolver, ignores proxy env vars, or is simply
   misconfigured otherwise reaches the network directly, bypassing
   agentgated entirely. Step 1 alone is advisory; step 2 is what actually
   enforces it.

The rest of this section is a worked example of step 2 on Linux with
`iptables`, for the common case of running the agent as its own unprivileged
user (`agent`) on the same host as agentgated. Adjust the interface/uid
matching for your topology (a container's network namespace, a dedicated
veth, `nftables`, a cloud egress security group, ...) — the three rules
below are the part that doesn't change: force DNS to agentgated regardless
of what resolver is asked for, allow the agent to reach agentgated's own
CONNECT port, and default-deny everything else that user can send.

```bash
AGENT_UID=$(id -u agent)          # the user your agent process runs as
CONNECT_PORT=3128                 # agentgated's connect_listen port

# 1. Force DNS through agentgated regardless of what server the agent asks
#    for, so a hardcoded resolver (e.g. an agent or library that queries
#    8.8.8.8 directly instead of respecting /etc/resolv.conf) still goes
#    through the filter rather than around it.
iptables -t nat -A OUTPUT -m owner --uid-owner "$AGENT_UID" -p udp --dport 53 -j REDIRECT --to-ports 53
iptables -t nat -A OUTPUT -m owner --uid-owner "$AGENT_UID" -p tcp --dport 53 -j REDIRECT --to-ports 53

# 2. Let the agent reach agentgated's CONNECT proxy (and the address DNS
#    above now redirects to) — this must come before rule 3's catch-all.
iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -p tcp --dport "$CONNECT_PORT" -d 127.0.0.1 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -p udp --dport 53 -d 127.0.0.1 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -p tcp --dport 53 -d 127.0.0.1 -j ACCEPT

# 3. Reject everything else this user sends outbound — a direct connection
#    to 443, a DNS query to some other resolver that rule 1 didn't catch,
#    anything. Without this rule, steps above are just a suggestion an
#    agent that ignores its proxy/DNS config can freely ignore.
iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT
```

agentgated itself must run as a *different* user (or the rules above would
also block its own outbound DNS/CONNECT traffic to the real upstream) —
`sudo systemctl enable --now agentgated` above already runs it as `root` via
`AmbientCapabilities=CAP_NET_BIND_SERVICE`, which is unaffected by rules
scoped to `$AGENT_UID`.

In a container-per-agent setup, the same three rules apply to the
container's network namespace instead of a uid — `-m owner --uid-owner`
becomes unnecessary since the whole namespace's egress is what's being
restricted, and agentgated typically runs as a sidecar reachable at a fixed
address on a shared Docker network rather than `127.0.0.1`.

## Configuration

Configuration is read from the path given by `-config` (default
`/etc/agentgated/agentgated.yaml`). See
[`configs/agentgated.yaml.example`](configs/agentgated.yaml.example) for all
options:

| Option | Default | Description |
|---|---|---|
| `dns_listen` | `:53` | Address to listen on for DNS (UDP and TCP) |
| `dns_upstream` | `1.1.1.1:53` | Upstream resolver for permitted DNS queries |
| `filter_mode` | `allow` | `none`, `allow`, or `deny` — applied to both DNS and CONNECT. **Named for which list is authoritative, not the resulting posture**: `allow` (an allow list) is default-**deny** and restrictive; `deny` (a deny list) is default-**allow** and permissive. Default is the restrictive `allow` mode — deploying `deny` against a threat model that assumes default-deny silently inverts it |
| `allowlist_file` | `/etc/agentgated/allowlist.txt` | Hostnames to allow, one per line — the authoritative list under the default `filter_mode: allow` |
| `denylist_file` | `/etc/agentgated/denylist.txt` | Hostnames to block, one per line — the authoritative list under `filter_mode: deny` |
| `dns_blocked_ip` | *(empty)* | IP to answer with for a blocked `A` query; empty means NXDOMAIN |
| `dns_cache` | `true` | Enable in-memory DNS response caching |
| `dns_cache_max_ttl` | `1h` | Upper bound on cached DNS entry lifetime |
| `dns_cache_max_entries` | `10000` | Maximum number of cached DNS responses; expired entries are dropped on lookup, and the oldest remaining entry is evicted when the cache is full |
| `dns_exfil` | `true` | Enable observe-only DNS exfiltration heuristics; matches are logged and never change resolution or policy |
| `dns_exfil_entropy_threshold` | `3.5` | Minimum Shannon entropy (bits/character) on a scored subdomain label |
| `dns_exfil_min_label_length` | `16` | Shortest subdomain label considered for entropy scoring; registrable/base tail labels are skipped |
| `dns_exfil_max_query_length` | `100` | Query-name length above which a name is scored as suspiciously long |
| `dns_exfil_max_label_length` | `45` | Single-label length above which a name is scored as having a suspiciously long label |
| `dns_exfil_unique_window` | `1m` | Sliding window for per-client unique query-name counts |
| `dns_exfil_unique_threshold` | `50` | Distinct query names from one client inside `dns_exfil_unique_window` that trigger a unique-burst warning |
| `dns_exfil_beacon_window` | `10m` | Window of recent timestamps used for per-client beaconing detection |
| `dns_exfil_beacon_min_samples` | `8` | Minimum timestamps to the same base domain before beaconing is scored |
| `dns_exfil_beacon_max_cv` | `0.2` | Maximum inter-arrival coefficient of variation treated as regular-interval beaconing |
| `dns_exfil_max_clients` | `1024` | Maximum clients tracked by the detector; the oldest client is evicted when full |
| `dns_exfil_max_names_per_client` | `256` | Maximum unique names and beacon domains stored per client |
| `dns_exfil_max_timestamps` | `16` | Maximum recent timestamps stored per client and base domain |
| `log_path` | *(empty)* | Log file path; empty logs to stdout |
| `connect_listen` | *(empty)* | Address for the HTTP CONNECT proxy, e.g. `:3128`; empty disables it |
| `connect_allowed_ports` | `["443"]` | Ports a CONNECT target may use; empty means unrestricted |
| `connect_denylist_file` | `/etc/agentgated/connect-denylist.txt` | Hostnames a CONNECT target is always blocked against, regardless of `filter_mode` or any allow list — see [Security model and known limitations](#security-model-and-known-limitations) |
| `connect_denylist_resolve_ips` | `true` | Also resolve `connect_denylist_file`'s hostnames to IPs and block a CONNECT target matching one — a raw IP, or a hostname that resolves to one of those addresses |
| `connect_denylist_ip_refresh_interval` | `10m` | How often `connect_denylist_resolve_ips` re-resolves; independent of when the file itself is reloaded. A hostname whose lookup fails keeps its last successfully resolved IPs, so a transient DNS error does not drop IP-based blocking |
| `connect_block_private_ips` | `true` | Reject a CONNECT target resolving to a loopback/link-local/private/unspecified address, regardless of policy |
| `connect_idle_timeout` | `5m` | Close a CONNECT tunnel after this long with no data in either direction; `0` disables it |
| `connect_max_duration` | `1h` | Close a CONNECT tunnel after this long regardless of activity; `0` disables it |
| `allowlist_url_template` | *(empty)* | URL template to resolve a per-request allow list from; see [Multi-tenant policy resolution](#multi-tenant-policy-resolution) |
| `denylist_url_template` | *(empty)* | URL template to resolve a per-request deny list from; see [Multi-tenant policy resolution](#multi-tenant-policy-resolution) |
| `policy_refresh_interval` | `5m` | How often a resolved policy URL is re-fetched |
| `policy_fetch_timeout` | `10s` | Timeout for a single policy fetch |

Restart the daemon after changing any other config field (`filter_mode`,
a listen address, `connect_allowed_ports`, `dns_exfil_*`, ...) — those are
read once at startup. `allowlist_file`, `denylist_file`, and `connect_denylist_file` can
instead be reloaded live: send the process `SIGHUP` and each is re-read
from disk and swapped in, without dropping in-flight DNS/CONNECT traffic —
mirroring `squid -k reconfigure`. A file that fails to read is skipped,
leaving the previous list in place, and logged as `reload failed`
(a successful one logs `reloaded list`).

`kill -HUP` on its own can't tell you which of those happened — sending a
signal always succeeds regardless of what the daemon does with it. Check
first with `agentgated -config /etc/agentgated/agentgated.yaml -validate`,
which loads the config and every list file it references and exits nonzero
if any of them won't load, without touching the running daemon. Chaining
the two — `agentgated -validate && kill -HUP <pid>` — mirrors `squid -k
parse && reconfigure`: a botched edit fails the reload command itself
instead of only showing up in the log afterward. `systemctl reload
agentgated` already does this (see `ExecReload` in
[`init/agentgated.service`](init/agentgated.service)). Lists resolved via
`allowlist_url_template`/`denylist_url_template` refresh themselves on
`policy_refresh_interval` without a restart or a signal.

## Multi-tenant policy resolution

Setting `allowlist_url_template` and/or `denylist_url_template` turns
agentgated into a multi-tenant system: instead of one fixed list, the URL to
fetch a request's allow/deny list from is built per-request by substituting
placeholders into the template. Two placeholders are supported:

- `{ip}` — the client's source IP. Works for both DNS and CONNECT.
- `{header.Name}` — the value of HTTP header `Name` on a CONNECT request. A
  DNS query has no headers, so a template that uses this placeholder can
  never resolve for DNS traffic — see the fallback behavior below.

```yaml
allowlist_url_template: "https://policy.internal/tenants/{ip}/allow.txt"
denylist_url_template:  "https://policy.internal/tenants/{ip}/deny.txt"
```

Resolved lists are fetched once on first use, cached, and refreshed every
`policy_refresh_interval`. If a refresh fails, agentgated keeps serving the
last successfully fetched list rather than clearing it or failing the
request. If a template can't be resolved for a given request (e.g. a
`{header.*}` placeholder on a DNS query, or a missing header), or its first
fetch fails before anything is cached, agentgated falls back to the static
`allowlist_file`/`denylist_file` for that request.

**Security note:** agentgated substitutes these values into a URL — it does
not authenticate them. A bare `{header.*}` placeholder is only as trustworthy
as your network is at preventing a client from setting that header itself;
an agent that can set its own headers on its own CONNECT requests can set
that header to whatever it wants. `{ip}` is a stronger signal in topologies
where each tenant genuinely has its own unspoofable source IP, but is not
sufficient behind a shared NAT/gateway. Ensuring the identifying value can't
be spoofed for your topology (e.g. verifying a real `Proxy-Authorization`
credential upstream before a header is ever trusted, or enforcing one IP per
tenant at the network level) is the deploying admin/architect's
responsibility.

## Running locally

```bash
cp configs/agentgated.yaml.example configs/agentgated.yaml
go run ./cmd/agentgated -config ./configs/agentgated.yaml
dig @127.0.0.1 -p 5353 example.com   # if dns_listen: ":5353" in your config
```

Binding to port 53 requires root; for local testing without `sudo`, set
`dns_listen: "127.0.0.1:5353"` in your config. `filter_mode: allow` is the
default, so `example.com` above only resolves because it's already in
[`configs/allowlist.txt.example`](configs/allowlist.txt.example).

To test the CONNECT proxy, set `connect_listen: "127.0.0.1:3128"` and:

```bash
curl -x http://127.0.0.1:3128 https://example.com
```

An agent process can be sandboxed by setting `HTTPS_PROXY=http://127.0.0.1:3128`
(and `HTTP_PROXY` if it makes plain HTTP requests too — only CONNECT tunnels
are currently supported, so plain-HTTP proxying isn't filtered).

## Security model and known limitations

What hostname matching does guarantee: an allow/deny entry only matches
itself and its real subdomains — `google.com` matches `mail.google.com` but
never `badgoogle.com`, `xgoogle.com`, or any other look-alike glued on
without a label boundary (`internal/filter`'s `Contains` splits on `.`
rather than doing a raw string-suffix check, so this can't regress silently;
see `TestListDoesNotMatchLookalikeDomains`). A CONNECT target that's a raw
IP literal (an agent that already has an address and skips hostname
resolution) is never implicitly allowed by "not on the deny list" — unlike
a hostname, there's no way to enumerate bad IPs in advance, so a raw IP must
be explicitly present on the allow list to pass, in every mode except
`none`.

What the CONNECT proxy additionally guarantees, independent of hostname
policy (see the `connect_*` options above):
- **Port restriction.** A target's port must be in `connect_allowed_ports`
  (default: 443 only). An allowed hostname can't be reached on a different
  port running a different service — notably a DNS-over-TLS resolver (853).
- **A hard-override denylist.** `connect_denylist_file` always blocks a
  matching host, even under `filter_mode: none` or an allow list — static or
  dynamically resolved via `allowlist_url_template` — that includes it; deny
  wins over allow here, with no override mechanism other than editing the
  file. It ships seeded with known public DNS-over-HTTPS/DNS-over-TLS
  resolver hostnames (`configs/connect-denylist.txt.example`), since on port
  443 those are otherwise indistinguishable from ordinary HTTPS traffic —
  letting an allowed tunnel become a channel for resolving (and exfiltrating
  data through) arbitrary domains entirely outside agentgated's own DNS
  filtering. A hostname-only list stops a CONNECT given by name but not the
  same target given by its raw IP — a well-known DoH resolver's address
  needs no lookup to find — so `connect_denylist_resolve_ips` (default
  `true`) additionally resolves every listed hostname and blocks a match on
  the address too, refreshed on `connect_denylist_ip_refresh_interval`
  independent of the file itself. That IP check applies both to a CONNECT
  given as a raw IP and to a hostname target whose resolved addresses land
  on the set (for example a DNS alias pointing at a listed resolver). The
  hostname is resolved once and the validated address is dialed directly,
  so a later lookup cannot swap in a denylisted IP. Each refresh keeps a
  per-hostname last-known-good address set: if a listed name fails to
  resolve (or returns no usable addresses), its previously resolved IPs
  stay blocked rather than dropping out of the set, matching the
  last-known-good fallback used for list reloads and tenant policy
  refresh. A hostname removed from `connect_denylist_file` is pruned on
  the next refresh so its old addresses do not stay blocked forever.
  Neither form makes the list exhaustive — a resolver that was never
  added can't be blocked by name or by address — only that whatever *is*
  listed is blocked either way it's reached.
- **Private/internal-address blocking.** `connect_block_private_ips`
  (default `true`) rejects a target resolving to a loopback, link-local
  (including a cloud metadata endpoint like `169.254.169.254`), private,
  unspecified, shared/carrier-grade-NAT (`100.64.0.0/10` — notably what
  overlay networks like Tailscale use), `0.0.0.0/8` ("this network"),
  deprecated IPv6 site-local (`fec0::/10`), or local-use NAT64
  (`64:ff9b:1::/48`) address, regardless of any allow list; Go's own
  `net.IP.IsPrivate` only covers RFC 1918 + RFC 4193 and its documentation
  says as much ("should not be used for access control"), so this is
  deliberately broader than that one check. It also looks inside 6to4,
  NAT64, Teredo, and deprecated IPv4-compatible IPv6 addresses, each of
  which can carry an otherwise-disallowed IPv4 address encoded in its low
  bits behind what otherwise looks like ordinary global-unicast IPv6. Every
  resolved address is validated, then the validated IPs are dialed in
  order rather than the hostname a second time, so a DNS answer that
  changes between the check and the dial can't slip a disallowed address
  through — and if resolution itself fails, the target is blocked rather
  than falling through to the dialer's own unvalidated lookup.
- **Bounded tunnel lifetime.** `connect_idle_timeout` and
  `connect_max_duration` close a tunnel after inactivity or a hard ceiling,
  respectively, so a permitted tunnel can't stay open indefinitely.

What it does not (yet) guarantee, even with every other egress path from
the network blocked and *all* traffic forced through agentgated's own
listeners (see
[Enforcing egress through agentgated](#enforcing-egress-through-agentgated)):
neither proxy inspects content once a target is fully permitted.
- **DNS tunneling to a permitted domain.** Suffix matching says nothing
  about the labels *under* an allowed/non-denied domain, so an agent can
  encode data into query names like `<data>.api.anthropic.com` and have it
  leave via every DNS query, regardless of what the response is. The
  observe-only `dns_exfil_*` heuristics score those names (entropy, length,
  unique-name bursts, beaconing) and log a warning, but they do not block
  the query: a permitted name still resolves.
- **CONNECT tunnels are byte-blind once a target clears every check above**
  (host, port, not on the built-in denylist, not a disallowed IP). Within
  those bounds, an agent can still send arbitrary HTTP request bodies,
  paths, and headers to an allowed host — e.g. exfiltrating via an allowed
  storage/paste/gist service's own write API — since agentgated has no
  visibility into what crosses an open tunnel. The port restriction and
  built-in denylist close the specific DNS-over-HTTPS/TLS bypass this
  previously allowed through *any* allowed hostname, but they don't give
  agentgated content-level visibility in general; only TLS termination
  (which agentgated deliberately does not do) could.

In short: tightening `filter_mode: allow` to a small, trusted set of
hostnames meaningfully shrinks what an agent can reach, but a hostname
allow list alone doesn't guarantee no data can leave through an allowed
destination — only that the destination is one you chose to trust, on the
port and address you meant to trust it on.

## Hardening history

Several rounds of review since the CONNECT proxy landed, each closing a real
bypass rather than a hypothetical one — kept here instead of buried in
commit messages, because for a security tool "here's what we found and
fixed" is signal, not noise:

1. **Raw-IP CONNECT bypass.** An agent that already had a destination IP
   (no hostname, no DNS lookup) could skip the deny list entirely, since a
   deny list holds hostnames and an IP essentially never matches one. Fixed
   by requiring a raw IP literal to be explicitly allow-listed in every
   mode except `none`.
2. **DoH/DoT tunneling through an allowed host.** A permitted CONNECT
   tunnel is relayed byte-blind, so an allow-listed hostname was reachable
   on any port — including a DNS-over-TLS resolver — letting an agent
   tunnel arbitrary DNS queries completely outside this proxy's own
   filtering. Fixed with `connect_allowed_ports` (443-only by default) and
   `connect_denylist_file`, a hard override seeded with known public
   DoH/DoT resolver hostnames.
3. **SSRF to internal addresses, and unbounded tunnels.** An allowed (or
   later DNS-rebound) hostname could still be dialed straight through to
   something like the cloud metadata endpoint `169.254.169.254`, and an
   open tunnel had no lifetime limit. Fixed with `connect_block_private_ips`
   (resolves once and dials that exact address, so a rebind between check
   and dial can't slip through) plus `connect_idle_timeout` /
   `connect_max_duration`.
4. **A resolution-error fallback that bypassed the private-IP guard, a
   missing CGNAT range, and an inverted default.** If agentgated's own DNS
   lookup errored, it fell through to the dialer's unvalidated resolution —
   now a failed lookup blocks instead. The private-IP check also missed
   shared/carrier-grade-NAT space (`100.64.0.0/10`, notably used by
   Tailscale); added. And `filter_mode`'s default was the permissive
   deny-list mode despite the name suggesting otherwise — flipped so an
   unconfigured deployment fails closed.
5. **IPv6 addresses smuggling a disallowed IPv4 address.** 6to4, NAT64, and
   Teredo addresses can each carry an arbitrary IPv4 address — private,
   CGNAT, loopback — encoded in their low bits behind what otherwise looks
   like ordinary global-unicast IPv6. The private-IP guard now unwraps and
   validates the embedded address for all three.
6. **The hard-override denylist itself was hostname-only.** `connect_denylist_file`
   matches by hostname, so a CONNECT straight to a listed provider's IP —
   `1.1.1.1` instead of `cloudflare-dns.com`, no lookup needed since these
   are well-known addresses — never matched an entry at all, bypassing the
   exact "regardless of `filter_mode`" guarantee round 2 added. Verified
   live: `cloudflare-dns.com:443` got `403`, `1.1.1.1:443` got `200`, under
   the same denylist. Fixed with `connect_denylist_resolve_ips`, which
   resolves each listed hostname to its current IPs and blocks a match on
   those too, refreshed independently of the file.
7. **Resolved denylist IPs were only matched against raw-IP CONNECT
   targets, and hostname resolution had a few remaining holes.** A client
   that sent `CONNECT` to an allowed hostname whose DNS answers pointed at
   a denylisted resolver IP skipped the IP check, because that check only
   ran on IP literals. Hostname targets are now resolved and every address
   is matched against the denylist set before dialing, and the proxy dials
   those validated IPs (falling back across them if the first is
   unreachable) rather than looking the name up again. The private-IP
   guard also now rejects `0.0.0.0/8`, `64:ff9b:1::/48`, and `fec0::/10`.
8. **A denylist IP refresh that failed open on lookup errors.** Periodic
   re-resolution rebuilt the blocked-IP set from only the hostnames that
   answered this cycle. A listed DoH/DoT name whose lookup failed — or
   every name, during a transient upstream DNS outage — dropped out of
   that set, so a raw-IP CONNECT (or a DNS alias of that address) was
   allowed until a later refresh succeeded. Refresh now keeps each
   hostname's last successfully resolved IPs across lookup failures, and
   prunes a hostname only when it is removed from `connect_denylist_file`.
9. **DNS TCP queries forwarded over UDP, and truncated answers cached.**
   The daemon listened on UDP and TCP, but every upstream exchange used a
   default UDP client, so a stub that retried a large answer over TCP
   still got a UDP lookup (and often another truncated reply). Truncated
   UDP responses with answers were also cached, so the TCP retry could
   be served the same incomplete message. Incoming queries are now
   forwarded on the client's transport, truncated responses are never
   cached, and a UDP cache hit that exceeds the client's payload size
   (512 bytes, or EDNS0 UDPSize when larger) is truncated with TC=1.

## Origins

agentgated started as a Go port of
[dnsproxyd](https://github.com/michaellandi/dnsproxyd) (Java/gcj) — same
DNS filtering shape, one static binary, no JVM. It's since been repointed at
a narrower problem: giving an AI agent a single, auditable point of control
for what it can reach on the network, rather than being a general-purpose
DNS filter.

## License

MIT License. See [LICENSE](LICENSE) for details.
