package proxy

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/michaellandi/agentgated/internal/cache"
	"github.com/michaellandi/agentgated/internal/config"
	"github.com/michaellandi/agentgated/internal/filter"
	"github.com/michaellandi/agentgated/internal/tenant"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type stubResponseWriter struct {
	msg    *dns.Msg
	remote net.Addr
	local  net.Addr
}

func (s *stubResponseWriter) LocalAddr() net.Addr {
	if s.local != nil {
		return s.local
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (s *stubResponseWriter) RemoteAddr() net.Addr { return s.remote }
func (s *stubResponseWriter) WriteMsg(m *dns.Msg) error {
	s.msg = m.Copy()
	return nil
}
func (s *stubResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (s *stubResponseWriter) Close() error                { return nil }
func (s *stubResponseWriter) TsigStatus() error           { return nil }
func (s *stubResponseWriter) TsigTimersOnly(bool)         {}
func (s *stubResponseWriter) Hijack()                     {}

func startUpstream(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	server := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func loadAllowList(t *testing.T, content string) *filter.List {
	t.Helper()
	path := t.TempDir() + "/allow.txt"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write allow list: %v", err)
	}
	l, err := filter.LoadList(path)
	if err != nil {
		t.Fatalf("LoadList: %v", err)
	}
	return l
}

func newTestProxy(t *testing.T, cfg config.Config, allow string, c *cache.Cache) *Proxy {
	t.Helper()
	f := filter.Filter{Mode: filter.AllowList, AllowList: loadAllowList(t, allow)}
	return New(cfg, tenant.StaticResolver{Filter: f}, c, testLogger())
}

func serve(p *Proxy, req *dns.Msg) *dns.Msg {
	w := &stubResponseWriter{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}}
	p.ServeDNS(w, req)
	return w.msg
}

func serveTCP(p *Proxy, req *dns.Msg) *dns.Msg {
	w := &stubResponseWriter{
		remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
		local:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53},
	}
	p.ServeDNS(w, req)
	return w.msg
}

func query(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.Id = 0x1234
	return m
}

func TestServeDNSFormatError(t *testing.T) {
	p := newTestProxy(t, config.Config{DNSCache: false}, "example.com\n", cache.New(time.Hour))
	req := new(dns.Msg)
	req.Id = 7
	resp := serve(p, req)
	if resp == nil {
		t.Fatal("no response")
	}
	if resp.Rcode != dns.RcodeFormatError {
		t.Errorf("Rcode = %s, want FORMERR", dns.RcodeToString[resp.Rcode])
	}
}

func TestServeDNSBlockedNXDOMAIN(t *testing.T) {
	p := newTestProxy(t, config.Config{DNSCache: false}, "example.com\n", cache.New(time.Hour))
	resp := serve(p, query("evil.example", dns.TypeA))
	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("Rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
}

func TestServeDNSBlockedRedirect(t *testing.T) {
	cfg := config.Config{DNSCache: false, DNSBlockedIP: "0.0.0.0"}
	p := newTestProxy(t, cfg, "example.com\n", cache.New(time.Hour))
	resp := serve(p, query("evil.example", dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("Rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type %T, want *dns.A", resp.Answer[0])
	}
	if a.A.String() != "0.0.0.0" {
		t.Errorf("redirect A = %s, want 0.0.0.0", a.A)
	}
}

func TestServeDNSCachesUpstreamResponse(t *testing.T) {
	var hits atomic.Int32
	upstream := startUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		}}
		_ = w.WriteMsg(resp)
	})

	cfg := config.Config{DNSCache: true, DNSUpstream: upstream}
	c := cache.New(time.Hour)
	p := newTestProxy(t, cfg, "example.com\n", c)

	first := serve(p, query("example.com", dns.TypeA))
	if first.Rcode != dns.RcodeSuccess || len(first.Answer) != 1 {
		t.Fatalf("first response rcode=%s answers=%d", dns.RcodeToString[first.Rcode], len(first.Answer))
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits.Load())
	}

	secondReq := query("Example.COM", dns.TypeA)
	secondReq.Id = 0xabcd
	second := serve(p, secondReq)
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d after cacheable repeat, want 1", hits.Load())
	}
	if second.Id != 0xabcd {
		t.Errorf("cached response Id = %d, want request Id", second.Id)
	}
	if len(second.Question) != 1 || second.Question[0].Name != "Example.COM." {
		t.Errorf("cached question = %+v, want original 0x20-bit name Example.COM.", second.Question)
	}
	if second.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Errorf("cached A = %s, want 1.2.3.4", second.Answer[0].(*dns.A).A)
	}
}

func TestServeDNSCacheDisabledAlwaysForwards(t *testing.T) {
	var hits atomic.Int32
	upstream := startUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		}}
		_ = w.WriteMsg(resp)
	})

	cfg := config.Config{DNSCache: false, DNSUpstream: upstream}
	p := newTestProxy(t, cfg, "example.com\n", cache.New(time.Hour))

	serve(p, query("example.com", dns.TypeA))
	serve(p, query("example.com", dns.TypeA))
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2 with cache disabled", hits.Load())
	}
}

func TestServeDNSUpstreamFailure(t *testing.T) {
	cfg := config.Config{DNSCache: false, DNSUpstream: "127.0.0.1:1"}
	p := newTestProxy(t, cfg, "example.com\n", cache.New(time.Hour))
	resp := serve(p, query("example.com", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Errorf("Rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
}

func TestServeDNSTCPQueryUsesTCPUpstream(t *testing.T) {
	up := startDualUpstream(t, func(network string, w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if network == "tcp" {
			resp.Answer = largeTXTAnswer(r.Question[0].Name, 12, 80)
		} else {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.2.3.4"),
			}}
		}
		_ = w.WriteMsg(resp)
	})

	cfg := config.Config{DNSCache: true, DNSUpstream: up.addr}
	p := newTestProxy(t, cfg, "example.com\n", cache.New(time.Hour))

	resp := serveTCP(p, query("example.com", dns.TypeTXT))
	if resp == nil {
		t.Fatal("no TCP response")
	}
	if resp.Truncated {
		t.Fatal("TCP response was truncated")
	}
	if txtCount(t, resp) != 12 {
		t.Fatalf("TCP TXT answers = %d, want 12 from the TCP upstream", txtCount(t, resp))
	}
	if resp.Len() <= dns.MinMsgSize {
		t.Fatalf("TCP response len = %d, want > %d", resp.Len(), dns.MinMsgSize)
	}
	if up.tcpHits.Load() != 1 {
		t.Fatalf("TCP upstream hits = %d, want 1", up.tcpHits.Load())
	}
	if up.udpHits.Load() != 0 {
		t.Fatalf("UDP upstream hits = %d, want 0 for a TCP client query", up.udpHits.Load())
	}
}

func TestServeDNSUDPQueryUsesUDPUpstream(t *testing.T) {
	up := startDualUpstream(t, func(network string, w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if network == "udp" {
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.2.3.4"),
			}}
		} else {
			resp.Answer = largeTXTAnswer(r.Question[0].Name, 12, 80)
		}
		_ = w.WriteMsg(resp)
	})

	cfg := config.Config{DNSCache: false, DNSUpstream: up.addr}
	p := newTestProxy(t, cfg, "example.com\n", cache.New(time.Hour))

	resp := serve(p, query("example.com", dns.TypeA))
	if len(resp.Answer) != 1 {
		t.Fatalf("UDP answers = %d, want 1", len(resp.Answer))
	}
	if _, ok := resp.Answer[0].(*dns.A); !ok {
		t.Fatalf("UDP answer type %T, want *dns.A from the UDP upstream", resp.Answer[0])
	}
	if up.udpHits.Load() != 1 {
		t.Fatalf("UDP upstream hits = %d, want 1", up.udpHits.Load())
	}
	if up.tcpHits.Load() != 0 {
		t.Fatalf("TCP upstream hits = %d, want 0 for a UDP client query", up.tcpHits.Load())
	}
}

func TestTruncatedUDPResponseIsNotCachedTCPRetryFetchesFull(t *testing.T) {
	up := startDualUpstream(t, func(network string, w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		if network == "udp" {
			resp.Truncated = true
			resp.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{"partial"},
			}}
		} else {
			resp.Answer = largeTXTAnswer(r.Question[0].Name, 12, 80)
		}
		_ = w.WriteMsg(resp)
	})

	c := cache.New(time.Hour)
	cfg := config.Config{DNSCache: true, DNSUpstream: up.addr}
	p := newTestProxy(t, cfg, "example.com\n", c)
	proxyAddr := startProxyServers(t, p)

	udpResp := exchange(t, "udp", proxyAddr, query("example.com", dns.TypeTXT))
	if !udpResp.Truncated {
		t.Fatal("UDP response was not truncated")
	}
	if c.Len() != 0 {
		t.Fatalf("cache Len() = %d after truncated UDP response, want 0", c.Len())
	}
	if up.udpHits.Load() != 1 {
		t.Fatalf("UDP upstream hits = %d, want 1", up.udpHits.Load())
	}

	tcpReq := query("example.com", dns.TypeTXT)
	tcpReq.Id = 0x2222
	tcpResp := exchange(t, "tcp", proxyAddr, tcpReq)
	if tcpResp.Truncated {
		t.Fatal("TCP retry returned a truncated response")
	}
	if txtCount(t, tcpResp) != 12 {
		t.Fatalf("TCP retry TXT answers = %d, want 12", txtCount(t, tcpResp))
	}
	if up.tcpHits.Load() != 1 {
		t.Fatalf("TCP upstream hits = %d, want 1", up.tcpHits.Load())
	}
	if c.Len() != 1 {
		t.Fatalf("cache Len() = %d after full TCP response, want 1", c.Len())
	}

	cached := exchange(t, "tcp", proxyAddr, query("example.com", dns.TypeTXT))
	if cached.Truncated || txtCount(t, cached) != 12 {
		t.Fatalf("cached TCP response truncated=%v answers=%d", cached.Truncated, txtCount(t, cached))
	}
	if up.tcpHits.Load() != 1 {
		t.Fatalf("TCP upstream hits = %d after cacheable TCP repeat, want 1", up.tcpHits.Load())
	}
}

func TestUDPCacheHitTruncatesLargeResponse(t *testing.T) {
	up := startDualUpstream(t, func(network string, w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = largeTXTAnswer(r.Question[0].Name, 20, 90)
		_ = w.WriteMsg(resp)
	})

	c := cache.New(time.Hour)
	cfg := config.Config{DNSCache: true, DNSUpstream: up.addr}
	p := newTestProxy(t, cfg, "example.com\n", c)
	proxyAddr := startProxyServers(t, p)

	full := exchange(t, "tcp", proxyAddr, query("example.com", dns.TypeTXT))
	if full.Truncated {
		t.Fatal("TCP populate returned a truncated response")
	}
	if txtCount(t, full) != 20 {
		t.Fatalf("TCP populate TXT answers = %d, want 20", txtCount(t, full))
	}
	if full.Len() <= 1232 {
		t.Fatalf("cached response len = %d, want > 1232 so EDNS and default UDP sizes both truncate", full.Len())
	}
	if c.Len() != 1 {
		t.Fatalf("cache Len() = %d after TCP populate, want 1", c.Len())
	}
	if up.tcpHits.Load() != 1 {
		t.Fatalf("TCP upstream hits = %d, want 1", up.tcpHits.Load())
	}

	udpResp := exchange(t, "udp", proxyAddr, query("example.com", dns.TypeTXT))
	if !udpResp.Truncated {
		t.Fatal("UDP cache hit was not truncated")
	}
	udpTXT := txtCount(t, udpResp)
	if udpTXT >= 20 {
		t.Fatalf("UDP cache hit kept all %d TXT answers, want a truncated subset", udpTXT)
	}

	ednsReq := query("example.com", dns.TypeTXT)
	ednsReq.SetEdns0(1232, false)
	ednsResp := exchange(t, "udp", proxyAddr, ednsReq)
	if !ednsResp.Truncated {
		t.Fatal("UDP cache hit with EDNS0 UDPSize 1232 was not truncated")
	}
	ednsTXT := txtCount(t, ednsResp)
	if ednsTXT <= udpTXT {
		t.Fatalf("EDNS 1232 UDP cache hit kept %d TXT answers, want more than the %d kept at 512 bytes", ednsTXT, udpTXT)
	}
	if ednsTXT >= 20 {
		t.Fatalf("EDNS 1232 UDP cache hit kept all %d TXT answers, want a truncated subset", ednsTXT)
	}

	fitReq := query("example.com", dns.TypeTXT)
	fitReq.SetEdns0(4096, false)
	fitResp := exchange(t, "udp", proxyAddr, fitReq)
	if fitResp.Truncated {
		t.Fatal("UDP cache hit with EDNS0 UDPSize 4096 was truncated even though the answer fits")
	}
	if txtCount(t, fitResp) != txtCount(t, full) {
		t.Fatalf("EDNS 4096 UDP TXT answers = %d, want full cached %d", txtCount(t, fitResp), txtCount(t, full))
	}

	tcpAgain := exchange(t, "tcp", proxyAddr, query("example.com", dns.TypeTXT))
	if tcpAgain.Truncated {
		t.Fatal("TCP cache hit returned a truncated response")
	}
	if txtCount(t, tcpAgain) != txtCount(t, full) {
		t.Fatalf("TCP cache hit TXT answers = %d, want full cached %d", txtCount(t, tcpAgain), txtCount(t, full))
	}
	if up.tcpHits.Load() != 1 {
		t.Fatalf("TCP upstream hits = %d after cache hits, want 1", up.tcpHits.Load())
	}
	if up.udpHits.Load() != 0 {
		t.Fatalf("UDP upstream hits = %d, want 0; cache was populated over TCP", up.udpHits.Load())
	}
}

func TestUDPMaxSizeHonorsEDNS(t *testing.T) {
	if got := udpMaxSize(query("example.com", dns.TypeA)); got != dns.MinMsgSize {
		t.Errorf("udpMaxSize(no EDNS) = %d, want %d", got, dns.MinMsgSize)
	}
	small := query("example.com", dns.TypeA)
	small.SetEdns0(512, false)
	if got := udpMaxSize(small); got != dns.MinMsgSize {
		t.Errorf("udpMaxSize(EDNS 512) = %d, want %d", got, dns.MinMsgSize)
	}
	below := query("example.com", dns.TypeA)
	below.SetEdns0(256, false)
	if got := udpMaxSize(below); got != dns.MinMsgSize {
		t.Errorf("udpMaxSize(EDNS 256) = %d, want %d", got, dns.MinMsgSize)
	}
	large := query("example.com", dns.TypeA)
	large.SetEdns0(1232, false)
	if got := udpMaxSize(large); got != 1232 {
		t.Errorf("udpMaxSize(EDNS 1232) = %d, want 1232", got)
	}
}

type dualUpstream struct {
	addr    string
	udpHits atomic.Int32
	tcpHits atomic.Int32
}

func startDualUpstream(t *testing.T, handle func(network string, w dns.ResponseWriter, r *dns.Msg)) *dualUpstream {
	t.Helper()
	up := &dualUpstream{}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		network := "udp"
		if addrNetwork(w.LocalAddr()) == "tcp" || addrNetwork(w.RemoteAddr()) == "tcp" {
			network = "tcp"
			up.tcpHits.Add(1)
		} else {
			up.udpHits.Add(1)
		}
		handle(network, w, r)
	})
	up.addr = startDNSServers(t, handler)
	return up
}

func startProxyServers(t *testing.T, p *Proxy) string {
	t.Helper()
	return startDNSServers(t, dns.HandlerFunc(p.ServeDNS))
}

func startDNSServers(t *testing.T, handler dns.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	addr := ln.Addr().String()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("listen udp %s: %v", addr, err)
	}

	udpStarted := make(chan struct{})
	tcpStarted := make(chan struct{})
	udpServer := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(udpStarted) }}
	tcpServer := &dns.Server{Listener: ln, Net: "tcp", Handler: handler, NotifyStartedFunc: func() { close(tcpStarted) }}
	go func() { _ = udpServer.ActivateAndServe() }()
	go func() { _ = tcpServer.ActivateAndServe() }()
	waitStarted(t, udpStarted)
	waitStarted(t, tcpStarted)
	t.Cleanup(func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	})
	return addr
}

func waitStarted(t *testing.T, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DNS server did not start")
	}
}

func exchange(t *testing.T, network, addr string, req *dns.Msg) *dns.Msg {
	t.Helper()
	client := &dns.Client{Net: network, Timeout: 2 * time.Second}
	if opt := req.IsEdns0(); opt != nil {
		client.UDPSize = opt.UDPSize()
	}
	resp, _, err := client.Exchange(req, addr)
	if err != nil {
		t.Fatalf("%s exchange %s: %v", network, addr, err)
	}
	if resp == nil {
		t.Fatalf("%s exchange %s: nil response", network, addr)
	}
	return resp
}

func txtCount(t *testing.T, msg *dns.Msg) int {
	t.Helper()
	n := 0
	for _, rr := range msg.Answer {
		if _, ok := rr.(*dns.TXT); !ok {
			t.Fatalf("answer type %T, want *dns.TXT", rr)
		}
		n++
	}
	return n
}

func TestServeDNSExfilAnomalyIsLoggedAndStillResolves(t *testing.T) {
	upstream := startUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		}}
		_ = w.WriteMsg(resp)
	})

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	cfg := config.Config{
		DNSCache:    false,
		DNSUpstream: upstream,
		DNSExfil:    true,
	}
	f := filter.Filter{Mode: filter.AllowList, AllowList: loadAllowList(t, "example.com\n")}
	p := New(cfg, tenant.StaticResolver{Filter: f}, cache.New(time.Hour), logger)

	normal := serve(p, query("api.example.com", dns.TypeA))
	if normal.Rcode != dns.RcodeSuccess || len(normal.Answer) != 1 {
		t.Fatalf("normal query rcode=%s answers=%d", dns.RcodeToString[normal.Rcode], len(normal.Answer))
	}
	if strings.Contains(logs.String(), "dns exfiltration anomaly") {
		t.Fatalf("normal hostname logged an exfil anomaly:\n%s", logs.String())
	}

	tunnel := "7f3a9c2e1b8d4f06a5c7e9b1d3f0a2c4.example.com"
	resp := serve(p, query(tunnel, dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("anomalous query rcode=%s answers=%d, want successful resolution", dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
	if resp.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Errorf("anomalous query A = %s, want 1.2.3.4", resp.Answer[0].(*dns.A).A)
	}
	got := logs.String()
	if !strings.Contains(got, "dns exfiltration anomaly") {
		t.Fatalf("missing exfil warning in logs:\n%s", got)
	}
	for _, want := range []string{"high_entropy", tunnel, "127.0.0.1", "allow"} {
		if !strings.Contains(got, want) {
			t.Errorf("exfil warning missing %q:\n%s", want, got)
		}
	}
}

func TestServeDNSExfilDisabledDoesNotWarn(t *testing.T) {
	upstream := startUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("1.2.3.4"),
		}}
		_ = w.WriteMsg(resp)
	})

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	cfg := config.Config{DNSCache: false, DNSUpstream: upstream, DNSExfil: false}
	f := filter.Filter{Mode: filter.AllowList, AllowList: loadAllowList(t, "example.com\n")}
	p := New(cfg, tenant.StaticResolver{Filter: f}, cache.New(time.Hour), logger)

	resp := serve(p, query("7f3a9c2e1b8d4f06a5c7e9b1d3f0a2c4.example.com", dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("Rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if strings.Contains(logs.String(), "dns exfiltration anomaly") {
		t.Fatalf("disabled detector logged an anomaly:\n%s", logs.String())
	}
}

func largeTXTAnswer(name string, n, chunk int) []dns.RR {
	rrs := make([]dns.RR, n)
	payload := strings.Repeat("x", chunk)
	for i := 0; i < n; i++ {
		rrs[i] = &dns.TXT{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{fmt.Sprintf("%02d-%s", i, payload)},
		}
	}
	return rrs
}
