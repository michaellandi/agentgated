// Package cache implements a small in-memory DNS response cache keyed by
// query name, type, and class.
package cache

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DefaultMaxEntries is the cache size used when a caller does not set a
// positive bound. It keeps a long-running daemon from retaining an
// unbounded number of unique query names.
const DefaultMaxEntries = 10000

type entry struct {
	msg      *dns.Msg
	storedAt time.Time
	expires  time.Time
}

// Cache is a concurrency-safe, in-memory DNS response cache. Entries expire
// based on the minimum TTL among the cached response's answer records,
// capped at maxTTL. The number of stored entries is capped at maxEntries;
// expired entries are dropped lazily on Get and swept when the cache is
// full, after which the oldest remaining entry is evicted if needed.
type Cache struct {
	mu         sync.Mutex
	entries    map[string]entry
	maxTTL     time.Duration
	maxEntries int
	now        func() time.Time
}

// New returns an empty Cache that caps entry lifetimes at maxTTL and
// stores at most DefaultMaxEntries responses.
func New(maxTTL time.Duration) *Cache {
	return NewWithMaxEntries(maxTTL, DefaultMaxEntries)
}

// NewWithMaxEntries returns an empty Cache that caps entry lifetimes at
// maxTTL and stores at most maxEntries responses. A non-positive
// maxEntries uses DefaultMaxEntries.
func NewWithMaxEntries(maxTTL time.Duration, maxEntries int) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Cache{
		entries:    make(map[string]entry),
		maxTTL:     maxTTL,
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

func key(q dns.Question) string {
	// DNS names are case-insensitive (RFC 1035), and 0x20-bit queries
	// deliberately mix case. Numeric type/class values avoid the empty
	// strings TypeToString/ClassToString return for unknown codes, which
	// would otherwise collide.
	return strings.ToLower(q.Name) + "|" + strconv.FormatUint(uint64(q.Qtype), 10) + "|" + strconv.FormatUint(uint64(q.Qclass), 10)
}

// Get returns a copy of the cached response for q, if present and not
// expired. TTLs on the returned records are reduced by the time the
// entry has already spent in the cache, with a floor of 1 second so a
// still-valid hit is never advertised as uncacheable.
func (c *Cache) Get(q dns.Question) (*dns.Msg, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	k := key(q)
	e, ok := c.entries[k]
	if !ok {
		return nil, false
	}
	now := c.now()
	if !now.Before(e.expires) {
		delete(c.entries, k)
		return nil, false
	}

	msg := e.msg.Copy()
	decrementTTLs(msg, now.Sub(e.storedAt))
	return msg, true
}

// Set stores a copy of msg for q, using the minimum answer TTL (capped at
// maxTTL) as the entry's lifetime. Nil messages, truncated (TC=1)
// responses, responses with no answer records, or a zero TTL are not
// cached. When the cache is at capacity, expired entries are swept first
// and the oldest remaining entry is evicted if needed.
func (c *Cache) Set(q dns.Question, msg *dns.Msg) {
	if msg == nil || msg.Truncated {
		return
	}
	ttl := minTTL(msg)
	if ttl <= 0 {
		return
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl <= 0 {
		return
	}

	stored := msg.Copy()
	if maxSecs := ttlSeconds(c.maxTTL); maxSecs > 0 {
		capTTLs(stored, maxSecs)
	}

	now := c.now()
	k := key(q)

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[k]; !exists && len(c.entries) >= c.maxEntries {
		c.evictLocked(now)
	}
	c.entries[k] = entry{msg: stored, storedAt: now, expires: now.Add(ttl)}
}

// Len returns the number of entries currently stored, including any that
// have expired but not yet been looked up or swept.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *Cache) evictLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.maxEntries {
		return
	}

	var oldestKey string
	var oldestAt time.Time
	found := false
	for k, e := range c.entries {
		if !found || e.storedAt.Before(oldestAt) {
			oldestKey = k
			oldestAt = e.storedAt
			found = true
		}
	}
	if found {
		delete(c.entries, oldestKey)
	}
}

func minTTL(msg *dns.Msg) time.Duration {
	var min uint32
	found := false
	for _, rr := range msg.Answer {
		ttl := rr.Header().Ttl
		if !found || ttl < min {
			min = ttl
			found = true
		}
	}
	if !found {
		return 0
	}
	return time.Duration(min) * time.Second
}

func ttlSeconds(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	secs := d / time.Second
	if secs > time.Duration(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(secs)
}

func capTTLs(msg *dns.Msg, max uint32) {
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if rr.Header().Ttl > max {
				rr.Header().Ttl = max
			}
		}
	}
}

func decrementTTLs(msg *dns.Msg, elapsed time.Duration) {
	secs := ttlSeconds(elapsed)
	if secs == 0 {
		return
	}
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			h := rr.Header()
			if h.Ttl <= secs {
				h.Ttl = 1
			} else {
				h.Ttl -= secs
			}
		}
	}
}
