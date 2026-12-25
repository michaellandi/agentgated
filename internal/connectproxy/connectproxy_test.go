package connectproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michaellandi/agentgated/internal/filter"
	"github.com/michaellandi/agentgated/internal/tenant"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// startProxy starts a Proxy with every Options knob left at its zero value
// (unrestricted ports, no denylist, private IPs allowed, no idle/max
// tunnel limits) -- the tests using it are exercising something other than
// those knobs, and most dial loopback fixtures that BlockPrivateIPs would
// otherwise reject.
func startProxy(t *testing.T, f filter.Filter) string {
	t.Helper()
	return startProxyWith(t, f, Options{})
}

func startProxyWith(t *testing.T, f filter.Filter, opts Options) string {
	t.Helper()
	addr, _ := startProxyWithLogger(t, f, opts, testLogger())
	return addr
}

func startProxyWithLogger(t *testing.T, f filter.Filter, opts Options, logger *slog.Logger) (string, *Proxy) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	p := New(tenant.StaticResolver{Filter: f}, logger, opts)
	go p.Serve(ln)
	return ln.Addr().String(), p
}

// syncBuffer is a concurrency-safe bytes.Buffer so a test can read slog
// output while the proxy's handlers are still writing to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func capturingLogger() (*slog.Logger, *syncBuffer) {
	buf := &syncBuffer{}
	return slog.New(slog.NewTextHandler(buf, nil)), buf
}

func echoServer(t *testing.T) string {
	t.Helper()
	return echoServerOn(t, "127.0.0.1")
}

// echoServerOn is echoServer bound to a specific loopback address, so a
// test can hold two distinct, dialable IPs (127.0.0.1 and ::1 are both
// loopback and need no OS-level setup, unlike a second IPv4 loopback alias
// such as 127.0.0.2) rather than two ports on the same address -- IP-based
// denylist matching (matchesDenyListIP) is host-only and ignores port.
func echoServerOn(t *testing.T, ip string) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

// connectRequest sends a raw CONNECT request to the proxy and parses the
// status line and headers, returning the still-open connection (and its
// buffered reader, since any tunnel bytes must be read through it too) for
// the caller to use as a tunnel.
func connectRequest(t *testing.T, proxyAddr, target string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write request: %v", err)
	}

	br := bufio.NewReader(conn)
	tp := textproto.NewReader(br)
	statusLine, err := tp.ReadLine()
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if _, err := tp.ReadMIMEHeader(); err != nil {
		t.Fatalf("read headers: %v", err)
	}

	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 {
		t.Fatalf("malformed status line: %q", statusLine)
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("parse status code %q: %v", parts[1], err)
	}
	return conn, br, status
}

func TestConnectAllowedTunnelsTraffic(t *testing.T) {
	upstream := echoServer(t)
	proxyAddr := startProxy(t, filter.Filter{Mode: filter.None})

	conn, br, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want %q", buf, "ping")
	}
}

func TestConnectBlockedByPolicy(t *testing.T) {
	dir := t.TempDir()
	denylistPath := filepath.Join(dir, "denylist.txt")
	if err := os.WriteFile(denylistPath, []byte("blocked.example.com\n"), 0o644); err != nil {
		t.Fatalf("write deny list: %v", err)
	}
	denyList, err := filter.LoadList(denylistPath)
	if err != nil {
		t.Fatalf("load deny list: %v", err)
	}

	proxyAddr := startProxy(t, filter.Filter{Mode: filter.DenyList, DenyList: denyList})

	_, _, status := connectRequest(t, proxyAddr, "blocked.example.com:443")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
}

func TestEvaluateBlocksRawIPLiteralNotOnAllowList(t *testing.T) {
	// filter_mode: deny with an empty deny list would otherwise silently
	// allow any raw IP, since an IP essentially never matches a deny list
	// of hostnames. A CONNECT target that's already an IP has skipped DNS
	// entirely, so this must not be implicitly allowed.
	f := filter.Filter{Mode: filter.DenyList}
	if got := evaluate(f, "93.184.216.34"); got != filter.Block {
		t.Errorf("evaluate() = %v, want Block for an unlisted raw IP under deny mode", got)
	}
}

func TestEvaluateAllowsRawIPLiteralExplicitlyOnAllowList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.txt")
	if err := os.WriteFile(path, []byte("93.184.216.34\n"), 0o644); err != nil {
		t.Fatalf("write allow list: %v", err)
	}
	allowList, err := filter.LoadList(path)
	if err != nil {
		t.Fatalf("load allow list: %v", err)
	}

	f := filter.Filter{Mode: filter.DenyList, AllowList: allowList}
	if got := evaluate(f, "93.184.216.34"); got != filter.Allow {
		t.Errorf("evaluate() = %v, want Allow for a raw IP explicitly on the allow list", got)
	}
}

func TestEvaluateNoneModeIgnoresRawIPRule(t *testing.T) {
	// filter.None means filtering is off entirely; the raw-IP restriction
	// must not silently reintroduce filtering when an operator explicitly
	// disabled it.
	f := filter.Filter{Mode: filter.None}
	if got := evaluate(f, "93.184.216.34"); got != filter.Allow {
		t.Errorf("evaluate() = %v, want Allow for a raw IP under none mode", got)
	}
}

func TestEvaluateHostnamesUnaffectedByRawIPRule(t *testing.T) {
	f := filter.Filter{Mode: filter.DenyList}
	if got := evaluate(f, "example.com"); got != filter.Allow {
		t.Errorf("evaluate() = %v, want Allow for an unlisted hostname under deny mode", got)
	}
}

func TestConnectBlocksRawIPLiteralByDefault(t *testing.T) {
	// upstream is already "127.0.0.1:<port>" — a raw IP literal target.
	upstream := echoServer(t)

	// deny mode, nothing on the deny list: a hostname target would be
	// allowed, but a raw IP target must not be.
	proxyAddr := startProxy(t, filter.Filter{Mode: filter.DenyList})

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for an unlisted raw IP CONNECT target", status)
	}
}

func TestConnectAllowsRawIPLiteralOnAllowList(t *testing.T) {
	upstream := echoServer(t)
	upstreamIP, _, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.txt")
	if err := os.WriteFile(path, []byte(upstreamIP+"\n"), 0o644); err != nil {
		t.Fatalf("write allow list: %v", err)
	}
	allowList, err := filter.LoadList(path)
	if err != nil {
		t.Fatalf("load allow list: %v", err)
	}

	proxyAddr := startProxy(t, filter.Filter{Mode: filter.DenyList, AllowList: allowList})

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a raw IP explicitly on the allow list", status)
	}
}

func TestConnectRejectsDisallowedPort(t *testing.T) {
	upstream := echoServer(t) // random high port, not 443
	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{AllowedPorts: []string{"443"}})

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a CONNECT target port outside connect_allowed_ports", status)
	}
}

func TestConnectAllowsConfiguredPort(t *testing.T) {
	upstream := echoServer(t)
	_, upstreamPort, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}
	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{AllowedPorts: []string{upstreamPort}})

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a CONNECT target port in connect_allowed_ports", status)
	}
}

func TestConnectDenyListOverridesAllowedPolicy(t *testing.T) {
	// A host explicitly allowed by tenant policy must still be blocked by
	// the built-in denylist — it exists specifically to hold hosts (e.g.
	// known DoH/DoT resolvers) that must never be reachable via CONNECT
	// regardless of what any allow list says.
	upstream := echoServer(t)
	upstreamHost, _, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "connect-denylist.txt")
	if err := os.WriteFile(path, []byte(upstreamHost+"\n"), 0o644); err != nil {
		t.Fatalf("write connect denylist: %v", err)
	}
	denyList, err := filter.LoadList(path)
	if err != nil {
		t.Fatalf("load connect denylist: %v", err)
	}

	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{DenyList: denyList})

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a host on the built-in denylist despite filter.None", status)
	}
}

// fakeIPResolver is a deterministic, in-memory stand-in for
// net.DefaultResolver, so tests can control exactly what a hostname
// "resolves" to without a real DNS lookup. Safe for concurrent use since
// the refresh loop under test calls LookupIPAddr from its own goroutine.
type fakeIPResolver struct {
	mu      sync.Mutex
	answers map[string][]string // host -> IP strings
}

func (f *fakeIPResolver) set(host string, ips ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.answers == nil {
		f.answers = make(map[string][]string)
	}
	f.answers[host] = ips
}

func (f *fakeIPResolver) fail(host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.answers, host)
}

func (f *fakeIPResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ips, ok := f.answers[host]
	if !ok {
		return nil, fmt.Errorf("fakeIPResolver: no answer configured for %q", host)
	}
	addrs := make([]net.IPAddr, len(ips))
	for i, ip := range ips {
		addrs[i] = net.IPAddr{IP: net.ParseIP(ip)}
	}
	return addrs, nil
}

func TestConnectDenyListResolveIPsBlocksRawIP(t *testing.T) {
	// The exact bypass this closes: an agent that knows a denylisted
	// hostname's IP address directly, and CONNECTs to that instead of the
	// name, skipping the hostname-based denyList.Contains check entirely.
	resolver := &fakeIPResolver{}
	resolver.set("doh.example", "203.0.113.9")

	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: time.Hour, // long enough not to fire during the test
		IPResolver:                resolver,
	})

	_, _, status := connectRequest(t, proxyAddr, "203.0.113.9:443")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for the denylisted hostname's resolved IP", status)
	}

	// Sanity: this isn't "block every raw IP" -- an unrelated one must
	// still be allowed through.
	upstream := echoServer(t)
	_, _, status2 := connectRequest(t, proxyAddr, upstream)
	if status2 != http.StatusOK {
		t.Fatalf("status = %d, want 200 for an IP not on the resolved denylist", status2)
	}
}

func TestConnectDenyListResolveIPsDisabledLeavesRawIPUnblocked(t *testing.T) {
	// ResolveDenyListIPs defaults to false (the zero value): the resolved
	// set must never be consulted, so an otherwise-permitted raw IP that
	// happens to match a denylisted hostname's address still gets through.
	upstream := echoServer(t)
	upstreamIP, _, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	resolver := &fakeIPResolver{}
	resolver.set("doh.example", upstreamIP)

	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:   filter.NewList([]string{"doh.example"}),
		IPResolver: resolver, // present but must be unused since ResolveDenyListIPs is false
	})

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 -- resolved-IP blocking must be inert when ResolveDenyListIPs is false", status)
	}
}

func TestConnectDenyListResolveIPsRefreshPicksUpChange(t *testing.T) {
	// A provider's IP can change without its hostname changing. The
	// refresh loop, not just the one-time resolve at startup, is what
	// keeps the resolved set current. Both addresses used below are real,
	// dialable loopback listeners so an unblocked request resolves near-
	// instantly instead of waiting out a dial timeout against a bogus IP.
	upstream := echoServer(t)
	upstreamIP, _, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}
	placeholder := echoServerOn(t, "::1")
	placeholderIP, _, err := net.SplitHostPort(placeholder)
	if err != nil {
		t.Fatalf("split placeholder addr: %v", err)
	}

	resolver := &fakeIPResolver{}
	resolver.set("doh.example", placeholderIP) // not upstream's address yet

	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: 20 * time.Millisecond,
		IPResolver:                resolver,
	})

	if _, _, status := connectRequest(t, proxyAddr, upstream); status != http.StatusOK {
		t.Fatalf("status = %d, want 200 before the resolved address changes", status)
	}

	// The provider's IP changes -- same hostname, new address -- without
	// anyone touching the denylist file.
	resolver.set("doh.example", upstreamIP)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, status := connectRequest(t, proxyAddr, upstream); status == http.StatusForbidden {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("refresh loop never picked up the hostname's new resolved IP within 2s")
}

func TestConnectBlocksPrivateIPWhenGuardEnabled(t *testing.T) {
	// TestConnectAllowsRawIPLiteralOnAllowList shows a loopback target
	// explicitly on the allow list is normally permitted. With the
	// private-IP guard enabled, it must be blocked anyway -- the guard
	// overrides tenant policy the same way the built-in denylist does.
	upstream := echoServer(t)
	upstreamIP, _, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "allowlist.txt")
	if err := os.WriteFile(path, []byte(upstreamIP+"\n"), 0o644); err != nil {
		t.Fatalf("write allow list: %v", err)
	}
	allowList, err := filter.LoadList(path)
	if err != nil {
		t.Fatalf("load allow list: %v", err)
	}

	proxyAddr := startProxyWith(t,
		filter.Filter{Mode: filter.DenyList, AllowList: allowList},
		Options{BlockPrivateIPs: true},
	)

	_, _, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a loopback target with connect_block_private_ips enabled", status)
	}
}

func TestConnectBlocksUnresolvableHostWhenGuardEnabled(t *testing.T) {
	// resolveSafeAddr must fail closed when its own lookup errors, rather
	// than falling through to the dialer's own unvalidated resolution --
	// otherwise a resolver that answers the validating lookup and the
	// dialer's lookup differently could reach an address that was never
	// checked. ".invalid" is reserved by RFC 2606 to never resolve.
	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{BlockPrivateIPs: true})

	_, _, status := connectRequest(t, proxyAddr, "this-host-does-not-exist.invalid:443")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for an unresolvable host with connect_block_private_ips enabled", status)
	}
}

func TestIsDisallowedIPCoversSharedAndReservedRanges(t *testing.T) {
	// net.IP.IsPrivate() only covers RFC 1918 + RFC 4193 (its own doc says
	// as much, and explicitly warns it "should not be used for access
	// control") -- these ranges are the gap, most importantly shared
	// address space (100.64.0.0/10, RFC 6598), which carrier-grade NAT and
	// overlay networks such as Tailscale use.
	disallowed := []string{
		"100.64.0.1",       // RFC 6598 shared address space (CGNAT / Tailscale)
		"100.127.255.254",  // top of 100.64.0.0/10
		"198.18.0.1",       // RFC 2544 benchmark testing
		"240.0.0.1",        // reserved for future use
		"239.1.1.1",        // global (non-link-local) multicast
		"0.1.2.3",          // RFC 1122 "this network" (0.0.0.0/8); IsUnspecified only matches 0.0.0.0
		"0.0.0.0",          // unspecified, already covered by IsUnspecified
		"255.255.255.255",  // IPv4 limited broadcast
		"64:ff9b:1::1",     // RFC 8215 local-use NAT64
		"64:ff9b:1:ffff::", // still inside 64:ff9b:1::/48
		"fec0::1",          // deprecated IPv6 site-local
		"feff:ffff::1",     // top of fec0::/10
		"100::1",           // RFC 6666 discard-only
	}
	for _, ip := range disallowed {
		if !isDisallowedIP(net.ParseIP(ip)) {
			t.Errorf("isDisallowedIP(%q) = false, want true", ip)
		}
	}

	if isDisallowedIP(net.ParseIP("93.184.216.34")) {
		t.Errorf("isDisallowedIP(%q) = true, want false for an ordinary public address", "93.184.216.34")
	}
}

func TestIsDisallowedIPUnwrapsEmbeddedIPv4(t *testing.T) {
	// 6to4, NAT64, and Teredo addresses can each carry an otherwise-
	// disallowed IPv4 address inside an address that otherwise looks like
	// ordinary global-unicast IPv6, which net.IP's own checks don't unpack.
	cases := []struct {
		name string
		ip   string
	}{
		{"6to4 embedding a private address (10.0.0.1)", "2002:a00:1::"},
		{"NAT64 embedding a CGNAT address (100.64.0.1)", "64:ff9b::6440:1"},
		{"Teredo embedding loopback (127.0.0.1, XOR-obfuscated)", "2001::80ff:fffe"},
		{"IPv4-compatible embedding loopback (127.0.0.1)", "::127.0.0.1"},
	}
	for _, c := range cases {
		if !isDisallowedIP(net.ParseIP(c.ip)) {
			t.Errorf("isDisallowedIP(%q) = false, want true (%s)", c.ip, c.name)
		}
	}

	// A 6to4 address embedding an ordinary public IPv4 address must not be
	// blocked just for being a transition-mechanism address.
	if isDisallowedIP(net.ParseIP("2002:5db8:d422::")) { // embeds 93.184.212.34
		t.Errorf("isDisallowedIP(2002:5db8:d422::) = true, want false: embeds a public address")
	}
}

func TestConnectIdleTimeoutClosesTunnel(t *testing.T) {
	upstream := echoServer(t)
	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{IdleTimeout: 50 * time.Millisecond})

	conn, br, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	// Nothing is sent in either direction; the tunnel must be closed by
	// idle_timeout well before our own read deadline below fires.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.Read(make([]byte, 1)); err == nil {
		t.Fatalf("read succeeded, want the idle tunnel closed by idle_timeout")
	} else if isDeadlineExceeded(err) {
		t.Fatalf("read hit our own 3s deadline: idle_timeout did not close the tunnel: %v", err)
	}
}

func TestConnectMaxDurationClosesTunnel(t *testing.T) {
	upstream := echoServer(t)
	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{MaxDuration: 100 * time.Millisecond})

	conn, br, status := connectRequest(t, proxyAddr, upstream)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	// Confirm the tunnel works before the ceiling hits.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	pingBuf := make([]byte, 4)
	if _, err := io.ReadFull(br, pingBuf); err != nil {
		t.Fatalf("read echo: %v", err)
	}

	// No idle_timeout is set, so only max_duration can close this -- and it
	// must, even though the tunnel was just actively used.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.Read(make([]byte, 1)); err == nil {
		t.Fatalf("read succeeded, want the tunnel closed by max_duration despite being active")
	} else if isDeadlineExceeded(err) {
		t.Fatalf("read hit our own 3s deadline: max_duration did not close the tunnel: %v", err)
	}
}

// isDeadlineExceeded reports whether err is our own test-side read deadline
// firing, as opposed to the proxy closing the connection -- the two are
// otherwise both just "a read error" and must not be confused.
func isDeadlineExceeded(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestConnectRejectsNonConnectMethod(t *testing.T) {
	proxyAddr := startProxy(t, filter.Filter{Mode: filter.None})

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}

	tp := textproto.NewReader(bufio.NewReader(conn))
	statusLine, err := tp.ReadLine()
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 {
		t.Fatalf("malformed status line: %q", statusLine)
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("parse status code %q: %v", parts[1], err)
	}
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", status)
	}
}

func TestConnectDenyListResolveIPsBlocksHostnameResolvingToDenyListIP(t *testing.T) {
	// matchesDenyListIP only inspects a raw IP literal in the CONNECT
	// target. A client that CONNECTs to an allowed hostname whose A/AAAA
	// records point at a denylisted resolver IP would otherwise skip the
	// IP check entirely and be dialed. Both BlockPrivateIPs settings must
	// close that path: the private-IP guard never looks at denyListIPs,
	// and with the guard off the proxy previously dialed the hostname
	// with no resolution of its own.
	for _, blockPrivate := range []bool{true, false} {
		t.Run(fmt.Sprintf("BlockPrivateIPs=%v", blockPrivate), func(t *testing.T) {
			resolver := &fakeIPResolver{}
			resolver.set("doh.example", "203.0.113.9")
			resolver.set("alias.example", "203.0.113.9")

			logger, logs := capturingLogger()
			proxyAddr, _ := startProxyWithLogger(t, filter.Filter{Mode: filter.None}, Options{
				DenyList:                  filter.NewList([]string{"doh.example"}),
				ResolveDenyListIPs:        true,
				DenyListIPRefreshInterval: time.Hour,
				IPResolver:                resolver,
				BlockPrivateIPs:           blockPrivate,
			}, logger)

			_, _, status := connectRequest(t, proxyAddr, "alias.example:443")
			if status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 for a hostname resolving to a denylist IP", status)
			}
			waitForLogReason(t, logs, "connect_denylist_ip")
		})
	}
}

func TestConnectDenyListResolveIPsBlocksHostnameIfAnyResolvedIPIsDenied(t *testing.T) {
	// Fail closed: a hostname that returns one ordinary address and one
	// denylist address must not be dialed on the ordinary one.
	resolver := &fakeIPResolver{}
	resolver.set("doh.example", "203.0.113.9")
	resolver.set("mixed.example", "93.184.216.34", "203.0.113.9")

	logger, logs := capturingLogger()
	proxyAddr, _ := startProxyWithLogger(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: time.Hour,
		IPResolver:                resolver,
	}, logger)

	_, _, status := connectRequest(t, proxyAddr, "mixed.example:443")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 when any resolved IP is on the denylist", status)
	}
	waitForLogReason(t, logs, "connect_denylist_ip")
}

// waitForLogReason polls until the proxy logs reason. handle writes the
// HTTP response before the decision log line, so connectRequest can return
// before the reason is visible.
func waitForLogReason(t *testing.T, logs *syncBuffer, reason string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), reason) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("log = %q, want block reason %s", logs.String(), reason)
}

func TestIsDisallowedIPRejectsThisNetworkNAT64LocalAndSiteLocal(t *testing.T) {
	// Dedicated coverage for the ranges called out as missing from
	// extraDisallowedCIDRs: 0.0.0.0/8, RFC 8215 local-use NAT64, and
	// deprecated IPv6 site-local. The broader table in
	// TestIsDisallowedIPCoversSharedAndReservedRanges includes these too.
	for _, ip := range []string{"0.1.2.3", "64:ff9b:1::1", "fec0::1"} {
		if !isDisallowedIP(net.ParseIP(ip)) {
			t.Errorf("isDisallowedIP(%q) = false, want true", ip)
		}
	}
}

func TestConnectDialFallsBackAcrossValidatedIPs(t *testing.T) {
	// After validating every resolved address, dialing must try the
	// remaining IPs if the first one is unreachable. Returning only
	// addrs[0] made a dual-stack name whose first answer was a dead
	// address fail even when a later address was live.
	upstream := echoServer(t)
	upstreamIP, upstreamPort, err := net.SplitHostPort(upstream)
	if err != nil {
		t.Fatalf("split upstream addr: %v", err)
	}

	resolver := &fakeIPResolver{}
	resolver.set("doh.example", "203.0.113.9")
	// 127.0.0.2 is loopback and refuses a connection on upstreamPort
	// (nothing is listening there); 127.0.0.1 is the echo server.
	resolver.set("dual.example", "127.0.0.2", upstreamIP)

	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: time.Hour,
		IPResolver:                resolver,
		BlockPrivateIPs:           false, // loopback fixtures would otherwise be rejected
	})

	conn, br, status := connectRequest(t, proxyAddr, net.JoinHostPort("dual.example", upstreamPort))
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 after falling back to the second validated IP", status)
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want %q", buf, "ping")
	}
}

func TestNewZeroDenyListIPRefreshIntervalDoesNotPanic(t *testing.T) {
	// time.NewTicker panics if d <= 0. A zero refresh interval is a
	// plausible misconfiguration (or an explicit "resolve once") and
	// must not crash the process; the startup resolution should still
	// populate denyListIPs so raw-IP denylist matching stays active.
	resolver := &fakeIPResolver{}
	resolver.set("doh.example", "203.0.113.9")

	proxyAddr := startProxyWith(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: 0,
		IPResolver:                resolver,
	})

	// If the refresh goroutine called NewTicker(0), the process would
	// already have crashed. Give it a moment anyway, then confirm the
	// startup resolve still blocks the denylisted IP.
	time.Sleep(20 * time.Millisecond)

	_, _, status := connectRequest(t, proxyAddr, "203.0.113.9:443")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for the denylisted hostname's resolved IP with refresh interval 0", status)
	}
}

func TestConnectDenyListIPRefreshKeepsCachedIPsOnPartialLookupFailure(t *testing.T) {
	// A listed hostname whose lookup fails on a later refresh must keep
	// its last-known-good IPs blocked — both as a raw-IP CONNECT target
	// and as a hostname alias that still resolves to that address —
	// while other hostnames still pick up freshly resolved IPs.
	movedFrom := echoServer(t)
	movedFromIP, movedFromPort, err := net.SplitHostPort(movedFrom)
	if err != nil {
		t.Fatalf("split moved-from addr: %v", err)
	}
	movedTo := echoServerOn(t, "::1")
	movedToIP, _, err := net.SplitHostPort(movedTo)
	if err != nil {
		t.Fatalf("split moved-to addr: %v", err)
	}

	const staleIP = "203.0.113.9"
	resolver := &fakeIPResolver{}
	resolver.set("doh-a.example", staleIP)
	resolver.set("doh-b.example", movedFromIP)
	resolver.set("alias.example", staleIP)

	logger, logs := capturingLogger()
	proxyAddr, p := startProxyWithLogger(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh-a.example", "doh-b.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: 0, // refresh only when the test asks
		IPResolver:                resolver,
	}, logger)

	if _, _, status := connectRequest(t, proxyAddr, staleIP+":443"); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for doh-a.example's IP after the initial refresh", status)
	}
	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(movedFromIP, movedFromPort)); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for doh-b.example's initial IP", status)
	}

	resolver.fail("doh-a.example")
	resolver.set("doh-b.example", movedToIP)
	p.refreshDenyListIPs(context.Background())

	if _, _, status := connectRequest(t, proxyAddr, staleIP+":443"); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for doh-a.example's last-known-good IP after its lookup failed", status)
	}
	if _, _, status := connectRequest(t, proxyAddr, "alias.example:443"); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a hostname alias of doh-a.example's cached IP", status)
	}
	waitForLogReason(t, logs, "connect_denylist_ip")

	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(movedFromIP, movedFromPort)); status != http.StatusOK {
		t.Fatalf("status = %d, want 200 for doh-b.example's previous IP after a successful re-resolve", status)
	}
	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(movedToIP, "443")); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for doh-b.example's freshly resolved IP", status)
	}
	if !strings.Contains(logs.String(), "hostnames_retained_cached=1") {
		t.Fatalf("log = %q, want hostnames_retained_cached=1 after a partial lookup failure", logs.String())
	}
}

func TestConnectDenyListIPRefreshKeepsCachedIPsOnFullLookupFailure(t *testing.T) {
	// If every listed hostname fails to resolve, the previously published
	// IP set must stay in place. Rebuilding from only this cycle's
	// successes would empty denyListIPs and fail open.
	resolver := &fakeIPResolver{}
	resolver.set("doh-a.example", "203.0.113.9")
	resolver.set("doh-b.example", "203.0.113.10")
	resolver.set("alias.example", "203.0.113.9")

	logger, logs := capturingLogger()
	proxyAddr, p := startProxyWithLogger(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh-a.example", "doh-b.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: 0,
		IPResolver:                resolver,
	}, logger)

	resolver.fail("doh-a.example")
	resolver.fail("doh-b.example")
	p.refreshDenyListIPs(context.Background())

	for _, target := range []string{"203.0.113.9:443", "203.0.113.10:443", "alias.example:443"} {
		if _, _, status := connectRequest(t, proxyAddr, target); status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 for %s after every denylist lookup failed", status, target)
		}
	}
	waitForLogReason(t, logs, "connect_denylist_ip")
	if !strings.Contains(logs.String(), "hostnames_retained_cached=2") {
		t.Fatalf("log = %q, want hostnames_retained_cached=2 after a full lookup failure", logs.String())
	}
}

func TestConnectDenyListIPRefreshPrunesRemovedHostname(t *testing.T) {
	// Removing a hostname from connect_denylist_file (the same in-place
	// List.Reload a SIGHUP handler performs) must drop that hostname's
	// cached IPs on the next refresh, so a removed entry does not stay
	// blocked by connect_denylist_ip forever. A hostname that remains on
	// the list must keep its IP blocked.
	removedUpstream := echoServer(t)
	removedIP, removedPort, err := net.SplitHostPort(removedUpstream)
	if err != nil {
		t.Fatalf("split removed upstream addr: %v", err)
	}
	keptUpstream := echoServerOn(t, "::1")
	keptIP, _, err := net.SplitHostPort(keptUpstream)
	if err != nil {
		t.Fatalf("split kept upstream addr: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "connect-denylist.txt")
	if err := os.WriteFile(path, []byte("removed.example\nkept.example\n"), 0o644); err != nil {
		t.Fatalf("write connect denylist: %v", err)
	}
	denyList, err := filter.LoadList(path)
	if err != nil {
		t.Fatalf("load connect denylist: %v", err)
	}

	resolver := &fakeIPResolver{}
	resolver.set("removed.example", removedIP)
	resolver.set("kept.example", keptIP)
	resolver.set("alias.example", removedIP)

	proxyAddr, p := startProxyWithLogger(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  denyList,
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: 0,
		IPResolver:                resolver,
	}, testLogger())

	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(removedIP, removedPort)); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for removed.example's IP before the reload", status)
	}
	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(keptIP, "443")); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for kept.example's IP before the reload", status)
	}

	if err := os.WriteFile(path, []byte("kept.example\n"), 0o644); err != nil {
		t.Fatalf("rewrite connect denylist: %v", err)
	}
	if err := denyList.Reload(path); err != nil {
		t.Fatalf("reload connect denylist: %v", err)
	}
	p.refreshDenyListIPs(context.Background())

	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(removedIP, removedPort)); status != http.StatusOK {
		t.Fatalf("status = %d, want 200 for the removed hostname's former IP after reload+refresh", status)
	}
	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort("alias.example", removedPort)); status != http.StatusOK {
		t.Fatalf("status = %d, want 200 for an alias of the removed hostname's former IP", status)
	}
	if _, _, status := connectRequest(t, proxyAddr, net.JoinHostPort(keptIP, "443")); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for kept.example's IP after the other hostname was removed", status)
	}
}

func TestConnectDenyListIPRefreshKeepsCachedIPsOnEmptyAnswer(t *testing.T) {
	// An empty successful answer is treated like a failed lookup: wiping
	// last-known-good IPs because this cycle returned nothing would fail
	// open the same way a DNS error used to.
	resolver := &fakeIPResolver{}
	resolver.set("doh.example", "203.0.113.9")

	proxyAddr, p := startProxyWithLogger(t, filter.Filter{Mode: filter.None}, Options{
		DenyList:                  filter.NewList([]string{"doh.example"}),
		ResolveDenyListIPs:        true,
		DenyListIPRefreshInterval: 0,
		IPResolver:                resolver,
	}, testLogger())

	resolver.set("doh.example") // empty answer, nil error
	p.refreshDenyListIPs(context.Background())

	if _, _, status := connectRequest(t, proxyAddr, "203.0.113.9:443"); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for the last-known-good IP after an empty lookup answer", status)
	}
}
