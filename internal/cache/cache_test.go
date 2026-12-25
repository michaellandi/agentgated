package cache

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testCache(t *testing.T, maxTTL time.Duration, maxEntries int) (*Cache, *time.Time) {
	t.Helper()
	c := NewWithMaxEntries(maxTTL, maxEntries)
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }
	return c, &now
}

func question(name string, qtype, qclass uint16) dns.Question {
	return dns.Question{Name: name, Qtype: qtype, Qclass: qclass}
}

func aResponse(name string, ttl uint32, ip string) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(name, dns.TypeA)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		parsed = net.ParseIP("127.0.0.1")
	}
	msg.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   parsed,
	}}
	return msg
}

func TestGetMiss(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	if _, ok := c.Get(question("example.com.", dns.TypeA, dns.ClassINET)); ok {
		t.Fatal("Get() hit on empty cache")
	}
}

func TestSetGetRoundTrip(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)
	c.Set(q, aResponse("example.com.", 60, "1.2.3.4"))

	got, ok := c.Get(q)
	if !ok {
		t.Fatal("Get() miss after Set")
	}
	if len(got.Answer) != 1 {
		t.Fatalf("Get() answers = %d, want 1", len(got.Answer))
	}
	a, ok := got.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type %T, want *dns.A", got.Answer[0])
	}
	if a.A.String() != "1.2.3.4" {
		t.Errorf("A = %s, want 1.2.3.4", a.A)
	}
}

func TestGetIsCaseInsensitive(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	c.Set(question("Example.COM.", dns.TypeA, dns.ClassINET), aResponse("Example.COM.", 60, "1.2.3.4"))

	if _, ok := c.Get(question("example.com.", dns.TypeA, dns.ClassINET)); !ok {
		t.Fatal("Get() miss for case-different name; DNS names are case-insensitive")
	}
	if _, ok := c.Get(question("EXAMPLE.COM.", dns.TypeA, dns.ClassINET)); !ok {
		t.Fatal("Get() miss for upper-case name")
	}
}

func TestUnknownTypeAndClassDoNotCollide(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	const (
		unknownTypeA  = 65280
		unknownTypeB  = 65281
		unknownClassA = 65280
		unknownClassB = 65281
	)

	c.Set(question("example.com.", unknownTypeA, dns.ClassINET), aResponse("example.com.", 60, "1.2.3.4"))
	c.Set(question("example.com.", unknownTypeB, dns.ClassINET), aResponse("example.com.", 60, "5.6.7.8"))
	c.Set(question("example.com.", dns.TypeA, unknownClassA), aResponse("example.com.", 60, "1.2.3.4"))
	c.Set(question("example.com.", dns.TypeA, unknownClassB), aResponse("example.com.", 60, "5.6.7.8"))

	got, ok := c.Get(question("example.com.", unknownTypeA, dns.ClassINET))
	if !ok {
		t.Fatal("Get() miss for first unknown type")
	}
	if got.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Errorf("unknown type A collided: got %s", got.Answer[0].(*dns.A).A)
	}

	got, ok = c.Get(question("example.com.", unknownTypeB, dns.ClassINET))
	if !ok {
		t.Fatal("Get() miss for second unknown type")
	}
	if got.Answer[0].(*dns.A).A.String() != "5.6.7.8" {
		t.Errorf("unknown type B collided: got %s", got.Answer[0].(*dns.A).A)
	}

	got, ok = c.Get(question("example.com.", dns.TypeA, unknownClassB))
	if !ok {
		t.Fatal("Get() miss for second unknown class")
	}
	if got.Answer[0].(*dns.A).A.String() != "5.6.7.8" {
		t.Errorf("unknown class B collided: got %s", got.Answer[0].(*dns.A).A)
	}
}

func TestDifferentTypeIsAMiss(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	c.Set(question("example.com.", dns.TypeA, dns.ClassINET), aResponse("example.com.", 60, "1.2.3.4"))
	if _, ok := c.Get(question("example.com.", dns.TypeAAAA, dns.ClassINET)); ok {
		t.Fatal("Get() hit for a different qtype")
	}
}

func TestExpiredEntryIsRemovedOnGet(t *testing.T) {
	c, now := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)
	c.Set(q, aResponse("example.com.", 5, "1.2.3.4"))
	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want 1 after Set", c.Len())
	}

	*now = now.Add(5 * time.Second)
	if _, ok := c.Get(q); ok {
		t.Fatal("Get() hit after expiry")
	}
	if c.Len() != 0 {
		t.Fatalf("Len() = %d, want 0 after expired Get", c.Len())
	}
}

func TestGetDecrementsTTLByElapsedTime(t *testing.T) {
	c, now := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)

	msg := aResponse("example.com.", 30, "1.2.3.4")
	msg.Ns = []dns.RR{&dns.NS{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 50},
		Ns:  "ns.example.com.",
	}}
	msg.Extra = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "ns.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 40},
			A:   []byte{9, 9, 9, 9},
		},
		&dns.OPT{
			Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232, Ttl: 0},
		},
	}
	c.Set(q, msg)

	*now = now.Add(7 * time.Second)
	got, ok := c.Get(q)
	if !ok {
		t.Fatal("Get() miss before expiry")
	}
	if got.Answer[0].Header().Ttl != 23 {
		t.Errorf("answer TTL = %d, want 23", got.Answer[0].Header().Ttl)
	}
	if got.Ns[0].Header().Ttl != 43 {
		t.Errorf("authority TTL = %d, want 43", got.Ns[0].Header().Ttl)
	}
	if got.Extra[0].Header().Ttl != 33 {
		t.Errorf("additional TTL = %d, want 33", got.Extra[0].Header().Ttl)
	}
	if got.Extra[1].Header().Ttl != 0 {
		t.Errorf("OPT TTL/flags = %d, want unchanged 0", got.Extra[1].Header().Ttl)
	}
}

func TestGetClampsRemainingTTLToAtLeastOneSecond(t *testing.T) {
	c, now := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)
	c.Set(q, aResponse("example.com.", 5, "1.2.3.4"))

	*now = now.Add(5*time.Second - time.Millisecond)
	got, ok := c.Get(q)
	if !ok {
		t.Fatal("Get() miss just before expiry")
	}
	if got.Answer[0].Header().Ttl != 1 {
		t.Errorf("TTL = %d, want 1 just before expiry", got.Answer[0].Header().Ttl)
	}
}

func TestMaxTTLCapsEntryLifetimeAndRecordTTL(t *testing.T) {
	c, now := testCache(t, 10*time.Second, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)
	c.Set(q, aResponse("example.com.", 60, "1.2.3.4"))

	got, ok := c.Get(q)
	if !ok {
		t.Fatal("Get() miss immediately after Set")
	}
	if got.Answer[0].Header().Ttl != 10 {
		t.Errorf("stored TTL = %d, want capped at 10", got.Answer[0].Header().Ttl)
	}

	*now = now.Add(10 * time.Second)
	if _, ok := c.Get(q); ok {
		t.Fatal("Get() hit after maxTTL elapsed")
	}
}

func TestZeroTTLAndEmptyAnswerAreNotCached(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)

	c.Set(q, aResponse("example.com.", 0, "1.2.3.4"))
	if _, ok := c.Get(q); ok {
		t.Fatal("cached a zero-TTL response")
	}

	empty := new(dns.Msg)
	empty.SetQuestion("example.com.", dns.TypeA)
	c.Set(q, empty)
	if _, ok := c.Get(q); ok {
		t.Fatal("cached a response with no answers")
	}
}

func TestSetSkipsTruncatedAndNil(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)

	c.Set(q, nil)
	if c.Len() != 0 {
		t.Fatalf("Len() = %d after Set(nil), want 0", c.Len())
	}
	if _, ok := c.Get(q); ok {
		t.Fatal("cached a nil message")
	}

	truncated := aResponse("example.com.", 60, "1.2.3.4")
	truncated.Truncated = true
	c.Set(q, truncated)
	if c.Len() != 0 {
		t.Fatalf("Len() = %d after truncated Set, want 0", c.Len())
	}
	if _, ok := c.Get(q); ok {
		t.Fatal("cached a truncated response with answers and a non-zero TTL")
	}

	c.Set(q, aResponse("example.com.", 60, "1.2.3.4"))
	if _, ok := c.Get(q); !ok {
		t.Fatal("full response was not cached after skipping truncated/nil")
	}
}

func TestGetReturnsIndependentCopy(t *testing.T) {
	c, _ := testCache(t, time.Hour, 10)
	q := question("example.com.", dns.TypeA, dns.ClassINET)
	c.Set(q, aResponse("example.com.", 60, "1.2.3.4"))

	got, ok := c.Get(q)
	if !ok {
		t.Fatal("Get() miss")
	}
	got.Answer[0].(*dns.A).A = []byte{9, 9, 9, 9}
	got.Answer[0].Header().Ttl = 1

	again, ok := c.Get(q)
	if !ok {
		t.Fatal("second Get() miss")
	}
	if again.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Errorf("cache mutated by caller: A = %s", again.Answer[0].(*dns.A).A)
	}
	if again.Answer[0].Header().Ttl != 60 {
		t.Errorf("cache TTL mutated by caller: %d", again.Answer[0].Header().Ttl)
	}
}

func TestMaxEntriesEvictsOldest(t *testing.T) {
	c, now := testCache(t, time.Hour, 2)

	c.Set(question("one.example.", dns.TypeA, dns.ClassINET), aResponse("one.example.", 60, "1.2.3.4"))
	*now = now.Add(time.Second)
	c.Set(question("two.example.", dns.TypeA, dns.ClassINET), aResponse("two.example.", 60, "1.2.3.4"))
	*now = now.Add(time.Second)
	c.Set(question("three.example.", dns.TypeA, dns.ClassINET), aResponse("three.example.", 60, "1.2.3.4"))

	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2 at capacity", c.Len())
	}
	if _, ok := c.Get(question("one.example.", dns.TypeA, dns.ClassINET)); ok {
		t.Fatal("oldest entry was not evicted")
	}
	if _, ok := c.Get(question("two.example.", dns.TypeA, dns.ClassINET)); !ok {
		t.Fatal("second entry missing after eviction")
	}
	if _, ok := c.Get(question("three.example.", dns.TypeA, dns.ClassINET)); !ok {
		t.Fatal("newest entry missing after eviction")
	}
}

func TestMaxEntriesSweepsExpiredBeforeEvictingLive(t *testing.T) {
	c, now := testCache(t, time.Hour, 2)

	c.Set(question("live.example.", dns.TypeA, dns.ClassINET), aResponse("live.example.", 60, "1.2.3.4"))
	c.Set(question("stale.example.", dns.TypeA, dns.ClassINET), aResponse("stale.example.", 5, "1.2.3.4"))

	*now = now.Add(5 * time.Second)
	c.Set(question("new.example.", dns.TypeA, dns.ClassINET), aResponse("new.example.", 60, "1.2.3.4"))

	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}
	if _, ok := c.Get(question("live.example.", dns.TypeA, dns.ClassINET)); !ok {
		t.Fatal("live entry was evicted instead of the expired one")
	}
	if _, ok := c.Get(question("new.example.", dns.TypeA, dns.ClassINET)); !ok {
		t.Fatal("new entry missing")
	}
	if _, ok := c.Get(question("stale.example.", dns.TypeA, dns.ClassINET)); ok {
		t.Fatal("expired entry still present")
	}
}

func TestReplaceDoesNotEvict(t *testing.T) {
	c, _ := testCache(t, time.Hour, 1)
	q := question("example.com.", dns.TypeA, dns.ClassINET)
	c.Set(q, aResponse("example.com.", 60, "1.2.3.4"))
	c.Set(q, aResponse("example.com.", 60, "5.6.7.8"))

	got, ok := c.Get(q)
	if !ok {
		t.Fatal("Get() miss after replace")
	}
	if got.Answer[0].(*dns.A).A.String() != "5.6.7.8" {
		t.Errorf("A = %s, want replaced value 5.6.7.8", got.Answer[0].(*dns.A).A)
	}
	if c.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", c.Len())
	}
}

func TestNewUsesDefaultMaxEntries(t *testing.T) {
	c := New(time.Hour)
	if c.maxEntries != DefaultMaxEntries {
		t.Errorf("maxEntries = %d, want %d", c.maxEntries, DefaultMaxEntries)
	}
	c = NewWithMaxEntries(time.Hour, 0)
	if c.maxEntries != DefaultMaxEntries {
		t.Errorf("non-positive maxEntries = %d, want default %d", c.maxEntries, DefaultMaxEntries)
	}
}

func TestConcurrentGetSet(t *testing.T) {
	c := NewWithMaxEntries(time.Minute, 100)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("host-%d.example.", i%10)
			q := question(name, dns.TypeA, dns.ClassINET)
			for j := 0; j < 100; j++ {
				c.Set(q, aResponse(name, 30, "1.2.3.4"))
				c.Get(q)
				c.Len()
			}
		}(i)
	}
	wg.Wait()
	if c.Len() > 100 {
		t.Fatalf("Len() = %d, exceeded max entries", c.Len())
	}
}
