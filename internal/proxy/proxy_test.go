package proxy

import (
	"io"
	"log/slog"
	"net"
	"os"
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
}

func (s *stubResponseWriter) LocalAddr() net.Addr {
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
