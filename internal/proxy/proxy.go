// Package proxy implements the DNS request handler: filter, cache, and
// upstream forwarding.
package proxy

import (
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/miekg/dns"

	"github.com/michaellandi/agentgated/internal/cache"
	"github.com/michaellandi/agentgated/internal/config"
	"github.com/michaellandi/agentgated/internal/exfil"
	"github.com/michaellandi/agentgated/internal/filter"
	"github.com/michaellandi/agentgated/internal/tenant"
)

// Proxy is a dns.Handler that filters, caches, and forwards queries.
type Proxy struct {
	cfg         config.Config
	resolver    tenant.Resolver
	cache       *cache.Cache
	exfil       *exfil.Detector
	upstreamUDP *dns.Client
	upstreamTCP *dns.Client
	logger      *slog.Logger
}

// New builds a Proxy from its dependencies. When cfg.DNSExfil is false the
// detector is left nil and query scoring is skipped.
func New(cfg config.Config, r tenant.Resolver, c *cache.Cache, logger *slog.Logger) *Proxy {
	p := &Proxy{
		cfg:         cfg,
		resolver:    r,
		cache:       c,
		upstreamUDP: &dns.Client{Net: "udp", Timeout: 5 * time.Second},
		upstreamTCP: &dns.Client{Net: "tcp", Timeout: 5 * time.Second},
		logger:      logger,
	}
	if cfg.DNSExfil {
		p.exfil = exfil.New(exfil.Config{
			EntropyThreshold:  cfg.DNSExfilEntropyThreshold,
			MinLabelLength:    cfg.DNSExfilMinLabelLength,
			MaxQueryLength:    cfg.DNSExfilMaxQueryLength,
			MaxLabelLength:    cfg.DNSExfilMaxLabelLength,
			UniqueWindow:      cfg.DNSExfilUniqueWindow,
			UniqueThreshold:   cfg.DNSExfilUniqueThreshold,
			BeaconWindow:      cfg.DNSExfilBeaconWindow,
			BeaconMinSamples:  cfg.DNSExfilBeaconMinSamples,
			BeaconMaxCV:       cfg.DNSExfilBeaconMaxCV,
			MaxClients:        cfg.DNSExfilMaxClients,
			MaxNamesPerClient: cfg.DNSExfilMaxNamesPerClient,
			MaxTimestamps:     cfg.DNSExfilMaxTimestamps,
		})
	}
	return p
}

// ServeDNS implements dns.Handler.
func (p *Proxy) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	resp := new(dns.Msg)
	resp.SetReply(r)

	if len(r.Question) != 1 {
		resp.Rcode = dns.RcodeFormatError
		p.write(w, r, resp)
		return
	}
	q := r.Question[0]
	client := clientAddr(w)
	f := p.resolver.Resolve(context.Background(), tenant.Request{IP: client})

	if f.Evaluate(q.Name) == filter.Block {
		p.respondBlocked(w, r, resp, q, client, start)
		return
	}

	if p.cfg.DNSCache {
		if cached, ok := p.cache.Get(q); ok {
			cached.Id = r.Id
			// Preserve the client's question, including 0x20-bit case, so a
			// cache hit still matches the query that was just asked.
			cached.Question = r.Question
			p.write(w, r, cached)
			p.log(q, client, "allow", "cache", start, nil)
			return
		}
	}

	upstreamResp, _, err := p.upstreamClient(w).Exchange(r, p.cfg.DNSUpstream)
	if err != nil {
		resp.Rcode = dns.RcodeServerFailure
		p.write(w, r, resp)
		p.log(q, client, "allow", "upstream", start, err)
		return
	}

	if p.cfg.DNSCache {
		p.cache.Set(q, upstreamResp)
	}
	p.write(w, r, upstreamResp)
	p.log(q, client, "allow", "upstream", start, nil)
}

func (p *Proxy) respondBlocked(w dns.ResponseWriter, req, resp *dns.Msg, q dns.Question, client string, start time.Time) {
	if p.cfg.DNSBlockedIP == "" || q.Qtype != dns.TypeA {
		resp.Rcode = dns.RcodeNameError
		p.write(w, req, resp)
		p.log(q, client, "block", "nxdomain", start, nil)
		return
	}
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP(p.cfg.DNSBlockedIP),
	})
	p.write(w, req, resp)
	p.log(q, client, "block", "redirect", start, nil)
}

func (p *Proxy) write(w dns.ResponseWriter, req, resp *dns.Msg) {
	if isUDP(w) {
		truncateForUDP(req, resp)
	}
	if err := w.WriteMsg(resp); err != nil {
		p.logger.Error("write response failed", "error", err)
	}
}

func (p *Proxy) upstreamClient(w dns.ResponseWriter) *dns.Client {
	if isTCP(w) {
		return p.upstreamTCP
	}
	return p.upstreamUDP
}

// isTCP reports whether the client query arrived over TCP. The transport
// is taken from the ResponseWriter addresses so a stub that retried after
// a truncated UDP answer is forwarded to the upstream over TCP.
func isTCP(w dns.ResponseWriter) bool {
	return addrNetwork(w.LocalAddr()) == "tcp" || addrNetwork(w.RemoteAddr()) == "tcp"
}

func isUDP(w dns.ResponseWriter) bool {
	return !isTCP(w)
}

func addrNetwork(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	switch addr.Network() {
	case "tcp", "tcp4", "tcp6":
		return "tcp"
	case "udp", "udp4", "udp6":
		return "udp"
	default:
		return addr.Network()
	}
}

// udpMaxSize is the largest UDP payload the client is willing to accept:
// 512 bytes by default, or the request's EDNS0 UDPSize when that is larger.
func udpMaxSize(req *dns.Msg) int {
	size := dns.MinMsgSize
	if req == nil {
		return size
	}
	if opt := req.IsEdns0(); opt != nil {
		if n := int(opt.UDPSize()); n > size {
			size = n
		}
	}
	return size
}

// truncateForUDP shrinks resp so a UDP client sees TC=1 and can retry over
// TCP when the full answer does not fit in the client's payload size.
// Callers must pass a copy when resp is still needed in full (for example
// a cached message that TCP clients should continue to receive intact).
func truncateForUDP(req, resp *dns.Msg) {
	if resp == nil {
		return
	}
	maxSize := udpMaxSize(req)
	if resp.Len() > maxSize {
		resp.Truncate(maxSize)
	}
}

func (p *Proxy) log(q dns.Question, client, decision, source string, start time.Time, err error) {
	attrs := []any{
		"query", q.Name,
		"qtype", dns.TypeToString[q.Qtype],
		"client", client,
		"decision", decision,
		"source", source,
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if err != nil {
		attrs = append(attrs, "error", err.Error())
		p.logger.Warn("query", attrs...)
		p.checkExfil(q, client, decision)
		return
	}
	p.logger.Info("query", attrs...)
	p.checkExfil(q, client, decision)
}

func (p *Proxy) checkExfil(q dns.Question, client, decision string) {
	if p.exfil == nil {
		return
	}
	finding := p.exfil.Observe(client, q.Name)
	if !finding.Anomalous() {
		return
	}
	p.logger.Warn("dns exfiltration anomaly",
		"client", client,
		"query", q.Name,
		"qtype", dns.TypeToString[q.Qtype],
		"decision", decision,
		"reasons", finding.Reasons,
		"entropy", finding.Entropy,
		"entropy_label", finding.EntropyLabel,
		"query_length", finding.QueryLength,
		"max_label_length", finding.MaxLabelLength,
		"unique_count", finding.UniqueCount,
		"beacon_cv", finding.BeaconCV,
		"beacon_samples", finding.BeaconSamples,
		"beacon_interval_ms", finding.BeaconInterval.Milliseconds(),
	)
}

func clientAddr(w dns.ResponseWriter) string {
	host, _, err := net.SplitHostPort(w.RemoteAddr().String())
	if err != nil {
		return w.RemoteAddr().String()
	}
	return host
}
