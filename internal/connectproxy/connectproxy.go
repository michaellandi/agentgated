// Package connectproxy implements an HTTP CONNECT tunnel proxy. It enforces
// the same hostname allow/deny policy as the DNS proxy, evaluated against
// the CONNECT target itself, so a client that already knows a destination
// IP can't bypass policy by skipping DNS resolution. It does not terminate
// TLS — once a tunnel is permitted, bytes are relayed opaquely in both
// directions, so nothing inside the tunnel is inspected. Options narrows
// what "permitted" can mean regardless of hostname policy: which ports a
// target may use, a hard-override denylist, whether a target resolving to
// a loopback/link-local/private address is rejected, and how long an open
// tunnel may sit idle or stay open in total.
package connectproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/michaellandi/agentgated/internal/filter"
	"github.com/michaellandi/agentgated/internal/tenant"
)

const (
	readHeaderTimeout = 10 * time.Second
	dialTimeout       = 10 * time.Second

	// denyListIPResolveTimeout bounds a single resolution pass over every
	// DenyList hostname (not per-hostname), so a dead or slow resolver
	// can't hang Proxy construction or wedge the refresh loop indefinitely.
	denyListIPResolveTimeout = 10 * time.Second
)

// IPResolver looks up a hostname's IP addresses. Satisfied by
// *net.Resolver (e.g. net.DefaultResolver); overridable in Options for
// tests that need deterministic results without a real DNS lookup.
type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Options holds Proxy's optional hardening knobs, each independent of
// tenant/hostname policy. See internal/config for the corresponding
// connect_* settings and the reasoning behind each one.
type Options struct {
	AllowedPorts    []string
	DenyList        *filter.List
	BlockPrivateIPs bool
	IdleTimeout     time.Duration
	MaxDuration     time.Duration

	// ResolveDenyListIPs, DenyListIPRefreshInterval, and IPResolver
	// configure whether DenyList's hostnames are also resolved to IPs and
	// matched against a CONNECT target — including a hostname target whose
	// own addresses land on that resolved set. See ConnectDenyListResolveIPs
	// in internal/config. IPResolver defaults to net.DefaultResolver if nil;
	// overriding it is mainly for tests. DenyListIPRefreshInterval <= 0
	// keeps the startup resolution and skips the periodic refresh loop
	// (time.NewTicker panics on a non-positive interval).
	ResolveDenyListIPs        bool
	DenyListIPRefreshInterval time.Duration
	IPResolver                IPResolver
}

// Proxy is an HTTP CONNECT tunnel proxy that filters targets and relays
// permitted connections.
type Proxy struct {
	resolver tenant.Resolver
	logger   *slog.Logger

	// allowedPorts restricts CONNECT target ports; empty means unrestricted.
	allowedPorts map[string]struct{}

	// denyList always blocks a matching host, regardless of tenant policy
	// or filter mode. See ConnectDenyListFile in internal/config.
	denyList *filter.List

	blockPrivateIPs bool
	idleTimeout     time.Duration
	maxDuration     time.Duration

	// denyListIPs holds denyList's hostnames resolved to IP addresses, kept
	// current by a background refresh loop, so a CONNECT target is matched
	// against the same hosts denyList blocks by name — whether the client
	// sent the raw IP or a hostname that resolves to it.
	// nil (and left nil) when ResolveDenyListIPs is false.
	//
	// denyListHostIPs is the last successfully resolved address set for
	// each denylist hostname. A refresh that fails to look a hostname up
	// (or gets no usable addresses) keeps that hostname's cached IPs, so
	// IP-based blocking does not fail open on a transient DNS error.
	// Hostnames removed from denyList are pruned on the next refresh.
	denyListIPsMu     sync.RWMutex
	denyListIPs       *filter.List
	denyListHostIPs   map[string][]string
	denyListRefreshMu sync.Mutex
	ipResolver        IPResolver
	ipRefreshInterval time.Duration
}

// New builds a Proxy from its dependencies and Options.
func New(r tenant.Resolver, logger *slog.Logger, opts Options) *Proxy {
	ports := make(map[string]struct{}, len(opts.AllowedPorts))
	for _, p := range opts.AllowedPorts {
		ports[p] = struct{}{}
	}
	p := &Proxy{
		resolver:        r,
		logger:          logger,
		allowedPorts:    ports,
		denyList:        opts.DenyList,
		blockPrivateIPs: opts.BlockPrivateIPs,
		idleTimeout:     opts.IdleTimeout,
		maxDuration:     opts.MaxDuration,
		ipResolver:      opts.IPResolver,
	}
	if p.ipResolver == nil {
		p.ipResolver = net.DefaultResolver
	}

	if opts.ResolveDenyListIPs && opts.DenyList != nil {
		p.ipRefreshInterval = opts.DenyListIPRefreshInterval

		ctx, cancel := context.WithTimeout(context.Background(), denyListIPResolveTimeout)
		p.refreshDenyListIPs(ctx)
		cancel()

		// time.NewTicker panics if the interval is <= 0. A zero (or
		// negative) refresh interval still keeps the startup resolution
		// above, so IP-based denylist matching stays active; it just
		// isn't rebuilt again until process restart.
		if p.ipRefreshInterval > 0 {
			go p.refreshDenyListIPsLoop(context.Background())
		}
	}

	return p
}

// refreshDenyListIPsLoop rebuilds denyListIPs on ipRefreshInterval until ctx
// is done. Runs for the life of the process, since Proxy has no shutdown
// path today.
func (p *Proxy) refreshDenyListIPsLoop(ctx context.Context) {
	ticker := time.NewTicker(p.ipRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, denyListIPResolveTimeout)
			p.refreshDenyListIPs(refreshCtx)
			cancel()
		}
	}
}

// refreshDenyListIPs resolves every denyList hostname and rebuilds
// denyListIPs from the per-host last-known-good cache. A hostname that
// resolves to one or more usable addresses updates its cache entry. A
// hostname whose lookup fails, or whose answer contains no usable
// addresses, keeps the IPs from its last successful lookup so a transient
// DNS error cannot drop that host's IP-based blocking. Hostnames no
// longer present on denyList (for example after a SIGHUP reload of
// connect_denylist_file) are pruned so a removed entry does not stay
// blocked by address forever. The hostname-based denyList check still
// covers a listed name even when that name has never resolved.
func (p *Proxy) refreshDenyListIPs(ctx context.Context) {
	p.denyListRefreshMu.Lock()
	defer p.denyListRefreshMu.Unlock()

	hosts := p.denyList.Entries()
	fresh := make(map[string][]string, len(hosts))
	failed := 0
	empty := 0
	for _, host := range hosts {
		addrs, err := p.ipResolver.LookupIPAddr(ctx, host)
		if err != nil {
			failed++
			continue
		}
		ips := usableLookupIPs(addrs)
		if len(ips) == 0 {
			// LookupIPAddr normally returns an error when a name has no
			// addresses, but a resolver that yields an empty (or all-nil)
			// answer with a nil error is treated like a failed lookup:
			// replacing last-known-good IPs with nothing would fail open.
			empty++
			continue
		}
		fresh[host] = ips
	}

	// Re-read after the lookups so a concurrent SIGHUP reload that added
	// or removed hostnames is reflected in the set we publish, rather than
	// the snapshot we started resolving.
	current := p.denyList.Entries()
	currentSet := make(map[string]struct{}, len(current))
	for _, host := range current {
		currentSet[host] = struct{}{}
	}

	p.denyListIPsMu.Lock()
	if p.denyListHostIPs == nil {
		p.denyListHostIPs = make(map[string][]string, len(current))
	}
	for host := range p.denyListHostIPs {
		if _, ok := currentSet[host]; !ok {
			delete(p.denyListHostIPs, host)
		}
	}
	retained := 0
	for _, host := range current {
		if ips, ok := fresh[host]; ok {
			p.denyListHostIPs[host] = ips
			continue
		}
		if _, ok := p.denyListHostIPs[host]; ok {
			retained++
		}
	}
	var ips []string
	for _, hostIPs := range p.denyListHostIPs {
		ips = append(ips, hostIPs...)
	}
	p.denyListIPs = filter.NewList(ips)
	p.denyListIPsMu.Unlock()

	if p.logger != nil {
		p.logger.Info("resolved connect_denylist_file for IP-based blocking",
			"hostnames", len(current),
			"resolved_ips", len(ips),
			"hostnames_failed", failed,
			"hostnames_empty", empty,
			"hostnames_retained_cached", retained)
	}
}

// usableLookupIPs returns the textual form of every non-nil address in
// addrs. A nil IP is skipped rather than recorded as "<nil>".
func usableLookupIPs(addrs []net.IPAddr) []string {
	ips := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		ips = append(ips, a.IP.String())
	}
	return ips
}

// ListenAndServe listens for TCP connections on addr and serves them until
// Accept fails.
func (p *Proxy) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", addr, err)
	}
	defer ln.Close()
	return p.Serve(ln)
}

// Serve accepts and handles connections from ln until Accept fails.
func (p *Proxy) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go p.handle(conn)
	}
}

func (p *Proxy) handle(conn net.Conn) {
	defer conn.Close()
	start := time.Now()
	client := clientAddr(conn)

	conn.SetReadDeadline(time.Now().Add(readHeaderTimeout))
	// Keep this reader for the life of the tunnel: it may read past the
	// end of the request headers, so any tunnel bytes the client sent
	// together with (or right after) its CONNECT request can already be
	// sitting in its buffer. Reading the relay from conn directly would
	// silently drop them.
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})

	if req.Method != http.MethodConnect {
		respond(conn, http.StatusMethodNotAllowed, "only CONNECT is supported")
		p.log(client, req.Method, req.Host, "reject", "method_not_allowed", start)
		return
	}

	host, port, err := net.SplitHostPort(req.Host)
	if err != nil {
		respond(conn, http.StatusBadRequest, "malformed CONNECT target")
		p.log(client, req.Method, req.Host, "reject", "bad_target", start)
		return
	}

	if len(p.allowedPorts) > 0 {
		if _, ok := p.allowedPorts[port]; !ok {
			respond(conn, http.StatusForbidden, "port not permitted")
			p.log(client, req.Method, req.Host, "reject", "port_not_allowed", start)
			return
		}
	}

	f := p.resolver.Resolve(context.Background(), tenant.Request{IP: client, Header: req.Header})
	decision, reason := evaluate(f, host), "policy"
	if decision != filter.Block && p.denyList != nil && p.denyList.Contains(host) {
		decision, reason = filter.Block, "connect_denylist"
	}
	if decision != filter.Block && p.matchesDenyListIP(host) {
		decision, reason = filter.Block, "connect_denylist_ip"
	}
	if decision == filter.Block {
		respond(conn, http.StatusForbidden, "host blocked by policy")
		p.log(client, req.Method, req.Host, "block", reason, start)
		return
	}

	addrs, blockReason := p.validatedDialAddrs(host, port)
	if blockReason != "" {
		msg := "host blocked by policy"
		if blockReason == "private_ip" || blockReason == "resolve_failed" {
			msg = "target address not permitted"
		}
		respond(conn, http.StatusForbidden, msg)
		p.log(client, req.Method, req.Host, "block", blockReason, start)
		return
	}

	upstream, err := dialAny(addrs, dialTimeout)
	if err != nil {
		respond(conn, http.StatusBadGateway, "upstream connect failed")
		p.log(client, req.Method, req.Host, "allow", "dial_failed", start)
		return
	}
	defer upstream.Close()

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	p.log(client, req.Method, req.Host, "allow", "tunnel", start)

	relay(&bufferedConn{Conn: conn, r: br}, upstream, p.idleTimeout, p.maxDuration)
}

// validatedDialAddrs returns the addresses handle should dial for host:port,
// or a non-empty block reason if the target is not permitted.
//
// When BlockPrivateIPs is set, or denyListIPs is populated, a hostname
// target is resolved once (via p.ipResolver, bounded by dialTimeout) and
// every returned address is checked before any dial. The proxy then dials
// those validated IPs rather than the original hostname, so a second,
// independent lookup at dial time cannot slip through an address that was
// never checked (DNS rebinding / TOCTOU). Resolution failure fails closed
// rather than falling through to the dialer's own unvalidated lookup.
//
// If neither check is active, a hostname is returned unchanged and the
// dialer's own resolver is used, matching the historical unrestricted path.
func (p *Proxy) validatedDialAddrs(host, port string) (addrs []string, blockReason string) {
	checkDenyIP := p.denyListIPsActive()
	checkPrivate := p.blockPrivateIPs

	if ip := net.ParseIP(host); ip != nil {
		if checkDenyIP && p.matchesDenyListIP(host) {
			return nil, "connect_denylist_ip"
		}
		if checkPrivate && isDisallowedIP(ip) {
			return nil, "private_ip"
		}
		return []string{net.JoinHostPort(host, port)}, ""
	}

	if !checkPrivate && !checkDenyIP {
		return []string{net.JoinHostPort(host, port)}, ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	resolved, err := p.ipResolver.LookupIPAddr(ctx, host)
	if err != nil || len(resolved) == 0 {
		if checkPrivate {
			return nil, "private_ip"
		}
		return nil, "resolve_failed"
	}

	addrs = make([]string, 0, len(resolved))
	for _, a := range resolved {
		if a.IP == nil {
			if checkPrivate {
				return nil, "private_ip"
			}
			return nil, "resolve_failed"
		}
		if checkDenyIP && p.ipOnDenyList(a.IP) {
			return nil, "connect_denylist_ip"
		}
		if checkPrivate && isDisallowedIP(a.IP) {
			return nil, "private_ip"
		}
		addrs = append(addrs, net.JoinHostPort(a.IP.String(), port))
	}
	return addrs, ""
}

// denyListIPsActive reports whether resolved denylist-IP matching is in
// effect. denyListIPs stays nil until ResolveDenyListIPs has completed its
// startup resolution pass.
func (p *Proxy) denyListIPsActive() bool {
	p.denyListIPsMu.RLock()
	defer p.denyListIPsMu.RUnlock()
	return p.denyListIPs != nil
}

// ipOnDenyList reports whether ip is in the currently-resolved denylist
// set, canonicalizing via matchesDenyListIP so an IPv4-mapped or otherwise
// alternate textual form still matches.
func (p *Proxy) ipOnDenyList(ip net.IP) bool {
	return p.matchesDenyListIP(ip.String())
}

// dialAny tries each address in order until one connects or timeout is
// exhausted. timeout is an overall budget: a failed attempt consumes part
// of it, and the next address is tried with whatever remains. Callers pass
// already-validated IP:port addresses (or a single host:port when no
// validation lookup was required).
func dialAny(addrs []string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for _, addr := range addrs {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		conn, err := net.DialTimeout("tcp", addr, remaining)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses to dial")
	}
	return nil, lastErr
}

// extraDisallowedCIDRs covers ranges net.IP's own IsPrivate/IsLoopback/
// IsLinkLocalUnicast/IsUnspecified don't: those are RFC 1918 + RFC 4193
// only (the Go stdlib's own IsPrivate doc says as much: "does not describe
// a security property of addresses, and should not be used for access
// control"). Shared address space (100.64.0.0/10, RFC 6598) is the gap that
// matters most in practice -- it's what carrier-grade NAT and overlay
// networks like Tailscale use, so an internal-only gateway can live there
// on a network this guard is meant to protect. The rest are equally
// uncovered by those helpers:
//   - 0.0.0.0/8 ("this network", RFC 1122): IsUnspecified only matches
//     0.0.0.0 itself, but Linux routes the rest of 0.0.0.0/8 locally
//     (e.g. 0.1.2.3), so it is as reachable as loopback from this host.
//   - 255.255.255.255/32: IPv4 limited broadcast.
//   - 198.18.0.0/15: RFC 2544 benchmark testing.
//   - 240.0.0.0/4: still reserved for future use.
//   - 64:ff9b:1::/48: RFC 8215 local-use NAT64, distinct from the
//     well-known 64:ff9b::/96 prefix unwrapped below.
//   - fec0::/10: deprecated IPv6 site-local (RFC 3879); IsPrivate covers
//     unique-local fc00::/7 and IsLinkLocalUnicast covers fe80::/10, but
//     not this range.
//   - 100::/64: RFC 6666 discard-only prefix.
var extraDisallowedCIDRs = []*net.IPNet{
	mustCIDR("0.0.0.0/8"),
	mustCIDR("100.64.0.0/10"),
	mustCIDR("198.18.0.0/15"),
	mustCIDR("240.0.0.0/4"),
	mustCIDR("255.255.255.255/32"),
	mustCIDR("64:ff9b:1::/48"),
	mustCIDR("fec0::/10"),
	mustCIDR("100::/64"),
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// ipv4TransitionPrefixes are IPv6 ranges that carry an embedded IPv4
// address net.IP's own checks don't look inside: an address in one of
// these can look like ordinary global-unicast IPv6 while actually routing
// to whatever IPv4 address (private, CGNAT, loopback...) is encoded in its
// low bits. All of these prefixes are reserved exclusively for this
// purpose (IANA special-purpose registries), so matching one is never a
// false positive. Teredo's embedded client address is additionally
// obfuscated by XOR with 0xFFFFFFFF per RFC 4380. IPv4-mapped addresses
// (::ffff:0:0/96) are already unpacked by net.IP.To4; the deprecated
// IPv4-compatible form (::/96, RFC 4291) is not, so it is unwrapped here
// the same way.
var (
	sixToFourPrefix      = mustCIDR("2002::/16")    // RFC 3056
	nat64Prefix          = mustCIDR("64:ff9b::/96") // RFC 6052 well-known prefix
	teredoPrefix         = mustCIDR("2001::/32")    // RFC 4380
	ipv4CompatiblePrefix = mustCIDR("::/96")        // RFC 4291, deprecated
)

// embeddedIPv4 extracts the IPv4 address encoded in a 6to4, NAT64, Teredo,
// or IPv4-compatible IPv6 address, or nil if ip is none of those.
func embeddedIPv4(ip net.IP) net.IP {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return nil
	}
	switch {
	case sixToFourPrefix.Contains(ip16):
		return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5])
	case nat64Prefix.Contains(ip16):
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	case teredoPrefix.Contains(ip16):
		return net.IPv4(ip16[12]^0xFF, ip16[13]^0xFF, ip16[14]^0xFF, ip16[15]^0xFF)
	case ipv4CompatiblePrefix.Contains(ip16):
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	default:
		return nil
	}
}

func isDisallowedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() {
		return true
	}
	for _, cidr := range extraDisallowedCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	if embedded := embeddedIPv4(ip); embedded != nil {
		return isDisallowedIP(embedded)
	}
	return false
}

// bufferedConn is a client connection whose reads come from the
// bufio.Reader that parsed the CONNECT request, so bytes that reader
// buffered past the request headers are still delivered to the tunnel.
// Writes, deadlines, and half-closes go to the underlying connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// CloseWrite preserves TCP half-close so the upstream sees EOF when the
// client is done sending; embedding net.Conn alone would hide it.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// relay copies bytes bidirectionally between a and b until both directions
// are closed, one direction sits idle longer than idleTimeout, or
// maxDuration elapses since the tunnel opened — whichever comes first.
// Either zero value disables that limit.
func relay(a, b net.Conn, idleTimeout, maxDuration time.Duration) {
	var deadline time.Time
	if maxDuration > 0 {
		deadline = time.Now().Add(maxDuration)
	}

	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		copyWithLimits(dst, src, idleTimeout, deadline)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

// copyWithLimits is io.Copy with an optional idle read deadline, renewed
// before every read, and an optional absolute deadline that overrides it
// once closer. src must support SetReadDeadline (net.Conn always does).
func copyWithLimits(dst io.Writer, src net.Conn, idleTimeout time.Duration, maxDeadline time.Time) {
	buf := make([]byte, 32*1024)
	for {
		if idleTimeout > 0 || !maxDeadline.IsZero() {
			readDeadline := maxDeadline
			if idleTimeout > 0 {
				if idle := time.Now().Add(idleTimeout); readDeadline.IsZero() || idle.Before(readDeadline) {
					readDeadline = idle
				}
			}
			src.SetReadDeadline(readDeadline)
		}

		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func respond(conn net.Conn, code int, msg string) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(msg), msg)
}

func (p *Proxy) log(client, method, target, decision, reason string, start time.Time) {
	p.logger.Info("connect",
		"client", client,
		"method", method,
		"target", target,
		"decision", decision,
		"reason", reason,
		"duration_ms", time.Since(start).Milliseconds(),
	)
}

// evaluate applies f to a CONNECT target host, with one addition: a raw IP
// literal is never implicitly permitted just because it doesn't appear on
// a deny list. Unlike a hostname, there's no way to enumerate "bad IPs" in
// advance, so f's deny-list mode would otherwise silently allow a CONNECT
// straight to any IP an agent already knows — bypassing hostname policy
// entirely. An IP literal must be explicitly present on the allow list to
// pass, except in filter.None mode, which disables filtering entirely.
func evaluate(f filter.Filter, host string) filter.Decision {
	decision := f.Evaluate(host)
	if f.Mode == filter.None || decision == filter.Block {
		return decision
	}
	if net.ParseIP(host) == nil {
		return decision
	}
	if f.AllowList != nil && f.AllowList.Contains(host) {
		return filter.Allow
	}
	return filter.Block
}

// matchesDenyListIP reports whether host — canonicalized via net.ParseIP so
// an alternate textual form of the same address (e.g. IPv6 zero-compression
// written differently) still matches — is one of denyList's hostnames'
// currently-resolved IP addresses. Always false if ResolveDenyListIPs
// wasn't configured (denyListIPs stays nil) or host isn't an IP literal at
// all. A hostname target is checked separately, after resolution, in
// validatedDialAddrs: matching only the CONNECT request's host string
// would miss a DNS alias that resolves to a denylisted address.
func (p *Proxy) matchesDenyListIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	p.denyListIPsMu.RLock()
	denyListIPs := p.denyListIPs
	p.denyListIPsMu.RUnlock()
	return denyListIPs != nil && denyListIPs.Contains(ip.String())
}

func clientAddr(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}
