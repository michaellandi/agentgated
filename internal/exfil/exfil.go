// Package exfil scores DNS query names and per-client query patterns for
// signs of data exfiltration. Detection is observe-only: callers log
// findings and must not change allow/deny or resolution behavior.
package exfil

import (
	"math"
	"strings"
	"sync"
	"time"
)

const (
	ReasonHighEntropy = "high_entropy"
	ReasonLongQuery   = "long_query"
	ReasonLongLabel   = "long_label"
	ReasonUniqueBurst = "unique_burst"
	ReasonBeaconing   = "beaconing"

	defaultEntropyThreshold  = 3.5
	defaultMinLabelLength    = 16
	defaultMaxQueryLength    = 100
	defaultMaxLabelLength    = 45
	defaultUniqueWindow      = time.Minute
	defaultUniqueThreshold   = 50
	defaultBeaconWindow      = 10 * time.Minute
	defaultBeaconMinSamples  = 8
	defaultBeaconMaxCV       = 0.2
	defaultMaxClients        = 1024
	defaultMaxNamesPerClient = 256
	defaultMaxTimestamps     = 16

	// minBeaconInterval ignores near-simultaneous retries, which have
	// low jitter but are not a periodic check-in.
	minBeaconInterval = time.Second
)

// Config holds detector thresholds and memory bounds. Zero values are
// replaced with the same defaults used by agentgated's dns_exfil_* options.
type Config struct {
	EntropyThreshold  float64
	MinLabelLength    int
	MaxQueryLength    int
	MaxLabelLength    int
	UniqueWindow      time.Duration
	UniqueThreshold   int
	BeaconWindow      time.Duration
	BeaconMinSamples  int
	BeaconMaxCV       float64
	MaxClients        int
	MaxNamesPerClient int
	MaxTimestamps     int
}

// Finding is the result of scoring one query. Reasons is empty when no
// heuristic fired.
type Finding struct {
	Reasons        []string
	Entropy        float64
	EntropyLabel   string
	QueryLength    int
	MaxLabelLength int
	UniqueCount    int
	BeaconCV       float64
	BeaconSamples  int
	BeaconInterval time.Duration
}

// Anomalous reports whether any heuristic fired.
func (f Finding) Anomalous() bool {
	return len(f.Reasons) > 0
}

// Detector scores queries and tracks per-client state. It is safe for
// concurrent use. The clock defaults to time.Now and can be replaced for
// tests via SetClock.
type Detector struct {
	mu      sync.Mutex
	cfg     Config
	now     func() time.Time
	clients map[string]*clientState
}

type clientState struct {
	lastSeen time.Time
	names    map[string]time.Time
	beacons  map[string]*stampRing
}

type stampRing struct {
	times []time.Time
}

// New returns a Detector with cfg's zero values replaced by defaults.
func New(cfg Config) *Detector {
	return &Detector{
		cfg:     withDefaults(cfg),
		now:     time.Now,
		clients: make(map[string]*clientState),
	}
}

// SetClock replaces the detector's clock. A nil clock restores time.Now.
func (d *Detector) SetClock(now func() time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if now == nil {
		d.now = time.Now
		return
	}
	d.now = now
}

// Observe scores name for client and updates per-client rate and beacon
// state. name may include a trailing dot; matching is case-insensitive.
func (d *Detector) Observe(client, name string) Finding {
	if d == nil {
		return Finding{}
	}

	normalized := normalizeName(name)
	finding := scoreName(d.cfg, normalized)

	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()
	state := d.clientLocked(client, now)
	d.recordNameLocked(state, normalized, now)
	finding.UniqueCount = uniqueCount(state, now, d.cfg.UniqueWindow)
	if finding.UniqueCount >= d.cfg.UniqueThreshold {
		finding.Reasons = append(finding.Reasons, ReasonUniqueBurst)
	}

	base := baseDomain(normalized)
	ring := d.recordBeaconLocked(state, base, now)
	cv, mean, samples := intervalStats(ring.times)
	finding.BeaconCV = cv
	finding.BeaconSamples = samples
	finding.BeaconInterval = mean
	if samples >= d.cfg.BeaconMinSamples && mean >= minBeaconInterval && cv <= d.cfg.BeaconMaxCV {
		finding.Reasons = append(finding.Reasons, ReasonBeaconing)
	}

	return finding
}

// ClientCount returns the number of clients currently tracked.
func (d *Detector) ClientCount() int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.clients)
}

// NameCount returns how many unique query names are stored for client.
func (d *Detector) NameCount(client string) int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	state, ok := d.clients[client]
	if !ok {
		return 0
	}
	return len(state.names)
}

func (d *Detector) clientLocked(client string, now time.Time) *clientState {
	if state, ok := d.clients[client]; ok {
		state.lastSeen = now
		return state
	}
	if len(d.clients) >= d.cfg.MaxClients {
		d.evictOldestClientLocked()
	}
	state := &clientState{
		lastSeen: now,
		names:    make(map[string]time.Time),
		beacons:  make(map[string]*stampRing),
	}
	d.clients[client] = state
	return state
}

func (d *Detector) evictOldestClientLocked() {
	var oldestKey string
	var oldestAt time.Time
	found := false
	for key, state := range d.clients {
		if !found || state.lastSeen.Before(oldestAt) {
			oldestKey = key
			oldestAt = state.lastSeen
			found = true
		}
	}
	if found {
		delete(d.clients, oldestKey)
	}
}

func (d *Detector) recordNameLocked(state *clientState, name string, now time.Time) {
	expireNames(state, now, d.cfg.UniqueWindow)
	state.names[name] = now
	for len(state.names) > d.cfg.MaxNamesPerClient {
		evictOldestName(state)
	}
}

func (d *Detector) recordBeaconLocked(state *clientState, base string, now time.Time) *stampRing {
	expireBeacons(state, now, d.cfg.BeaconWindow)
	ring, ok := state.beacons[base]
	if !ok {
		if len(state.beacons) >= d.cfg.MaxNamesPerClient {
			evictOldestBeacon(state)
		}
		ring = &stampRing{}
		state.beacons[base] = ring
	}
	ring.add(now, d.cfg.MaxTimestamps, d.cfg.BeaconWindow)
	return ring
}

func (r *stampRing) add(now time.Time, max int, window time.Duration) {
	r.times = append(r.times, now)
	r.trim(now, max, window)
}

func (r *stampRing) trim(now time.Time, max int, window time.Duration) {
	i := 0
	for i < len(r.times) && now.Sub(r.times[i]) > window {
		i++
	}
	if i > 0 {
		r.times = append([]time.Time(nil), r.times[i:]...)
	}
	if max > 0 && len(r.times) > max {
		r.times = append([]time.Time(nil), r.times[len(r.times)-max:]...)
	}
}

func expireNames(state *clientState, now time.Time, window time.Duration) {
	for name, seen := range state.names {
		if now.Sub(seen) > window {
			delete(state.names, name)
		}
	}
}

func expireBeacons(state *clientState, now time.Time, window time.Duration) {
	for base, ring := range state.beacons {
		ring.trim(now, 0, window)
		if len(ring.times) == 0 {
			delete(state.beacons, base)
		}
	}
}

func uniqueCount(state *clientState, now time.Time, window time.Duration) int {
	n := 0
	for _, seen := range state.names {
		if now.Sub(seen) <= window {
			n++
		}
	}
	return n
}

func evictOldestName(state *clientState) {
	var oldest string
	var oldestAt time.Time
	found := false
	for name, seen := range state.names {
		if !found || seen.Before(oldestAt) {
			oldest = name
			oldestAt = seen
			found = true
		}
	}
	if found {
		delete(state.names, oldest)
	}
}

func evictOldestBeacon(state *clientState) {
	var oldest string
	var oldestAt time.Time
	found := false
	for base, ring := range state.beacons {
		if len(ring.times) == 0 {
			delete(state.beacons, base)
			return
		}
		last := ring.times[len(ring.times)-1]
		if !found || last.Before(oldestAt) {
			oldest = base
			oldestAt = last
			found = true
		}
	}
	if found {
		delete(state.beacons, oldest)
	}
}

func scoreName(cfg Config, name string) Finding {
	finding := Finding{QueryLength: len(name)}
	if name == "" {
		return finding
	}
	if finding.QueryLength > cfg.MaxQueryLength {
		finding.Reasons = append(finding.Reasons, ReasonLongQuery)
	}

	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) > finding.MaxLabelLength {
			finding.MaxLabelLength = len(label)
		}
	}
	if finding.MaxLabelLength > cfg.MaxLabelLength {
		finding.Reasons = append(finding.Reasons, ReasonLongLabel)
	}

	for _, label := range subdomainLabels(labels) {
		if len(label) < cfg.MinLabelLength {
			continue
		}
		entropy := ShannonEntropy(label)
		if entropy > finding.Entropy {
			finding.Entropy = entropy
			finding.EntropyLabel = label
		}
	}
	if finding.Entropy >= cfg.EntropyThreshold {
		finding.Reasons = append(finding.Reasons, ReasonHighEntropy)
	}
	return finding
}

// ShannonEntropy returns the Shannon entropy of s in bits per character.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func subdomainLabels(labels []string) []string {
	skip := tailLabelCount(labels)
	if len(labels) <= skip {
		return nil
	}
	return labels[:len(labels)-skip]
}

func baseDomain(name string) string {
	if name == "" {
		return ""
	}
	labels := strings.Split(name, ".")
	skip := tailLabelCount(labels)
	if len(labels) <= skip {
		return name
	}
	return strings.Join(labels[len(labels)-skip:], ".")
}

// tailLabelCount is the number of trailing labels treated as the
// registrable/base tail. Without a public-suffix list this is the last
// two labels, or three when the name looks like a common two-part public
// suffix such as example.co.uk.
func tailLabelCount(labels []string) int {
	if len(labels) >= 3 && isTwoPartSuffix(labels[len(labels)-2], labels[len(labels)-1]) {
		return 3
	}
	if len(labels) >= 2 {
		return 2
	}
	return len(labels)
}

func isTwoPartSuffix(sld, tld string) bool {
	if len(tld) != 2 {
		return false
	}
	switch sld {
	case "co", "com", "org", "net", "ac", "gov", "edu", "gob":
		return true
	default:
		return false
	}
}

func intervalStats(times []time.Time) (cv float64, mean time.Duration, samples int) {
	samples = len(times)
	if samples < 2 {
		return 0, 0, samples
	}
	intervals := make([]float64, 0, samples-1)
	var sum float64
	for i := 1; i < samples; i++ {
		sec := times[i].Sub(times[i-1]).Seconds()
		intervals = append(intervals, sec)
		sum += sec
	}
	meanSec := sum / float64(len(intervals))
	mean = time.Duration(meanSec * float64(time.Second))
	if meanSec <= 0 {
		return 0, mean, samples
	}
	var variance float64
	for _, sec := range intervals {
		diff := sec - meanSec
		variance += diff * diff
	}
	variance /= float64(len(intervals))
	return math.Sqrt(variance) / meanSec, mean, samples
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func withDefaults(cfg Config) Config {
	if cfg.EntropyThreshold <= 0 {
		cfg.EntropyThreshold = defaultEntropyThreshold
	}
	if cfg.MinLabelLength <= 0 {
		cfg.MinLabelLength = defaultMinLabelLength
	}
	if cfg.MaxQueryLength <= 0 {
		cfg.MaxQueryLength = defaultMaxQueryLength
	}
	if cfg.MaxLabelLength <= 0 {
		cfg.MaxLabelLength = defaultMaxLabelLength
	}
	if cfg.UniqueWindow <= 0 {
		cfg.UniqueWindow = defaultUniqueWindow
	}
	if cfg.UniqueThreshold <= 0 {
		cfg.UniqueThreshold = defaultUniqueThreshold
	}
	if cfg.BeaconWindow <= 0 {
		cfg.BeaconWindow = defaultBeaconWindow
	}
	if cfg.BeaconMinSamples <= 0 {
		cfg.BeaconMinSamples = defaultBeaconMinSamples
	}
	if cfg.BeaconMaxCV <= 0 {
		cfg.BeaconMaxCV = defaultBeaconMaxCV
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = defaultMaxClients
	}
	if cfg.MaxNamesPerClient <= 0 {
		cfg.MaxNamesPerClient = defaultMaxNamesPerClient
	}
	if cfg.MaxTimestamps <= 0 {
		cfg.MaxTimestamps = defaultMaxTimestamps
	}
	return cfg
}
