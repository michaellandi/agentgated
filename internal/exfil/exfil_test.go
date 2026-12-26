package exfil

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func testDetector(t *testing.T, cfg Config) (*Detector, *time.Time) {
	t.Helper()
	d := New(cfg)
	now := time.Unix(1_700_000_000, 0)
	d.now = func() time.Time { return now }
	return d, &now
}

func hasReason(f Finding, reason string) bool {
	for _, r := range f.Reasons {
		if r == reason {
			return true
		}
	}
	return false
}

func TestNormalHostnamesAreNotAnomalous(t *testing.T) {
	d, _ := testDetector(t, Config{})
	names := []string{
		"api.anthropic.com.",
		"s3.us-east-1.amazonaws.com",
		"www.example.com",
		"mail.google.com",
		"cdn.cloudflare.com",
		"Example.COM",
	}
	for _, name := range names {
		f := d.Observe("192.0.2.1", name)
		if f.Anomalous() {
			t.Errorf("Observe(%q) reasons = %v, want none", name, f.Reasons)
		}
	}
}

func TestHighEntropyTunnelingLabels(t *testing.T) {
	d, _ := testDetector(t, Config{})
	cases := []struct {
		name  string
		query string
	}{
		{"hex", "7f3a9c2e1b8d4f06a5c7e9b1d3f0a2c4.tunnel.example.com"},
		{"base32", "n5sxi2dforpwql3ekq2u4xz5.tunnel.example.com"},
		{"base64", "YWJjZGVmZ2hpamtsbW5vcA.tunnel.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := d.Observe("192.0.2.10", tc.query)
			if !hasReason(f, ReasonHighEntropy) {
				t.Fatalf("Observe(%q) reasons = %v entropy=%.3f, want %s", tc.query, f.Reasons, f.Entropy, ReasonHighEntropy)
			}
			if f.Entropy < 3.5 {
				t.Errorf("entropy = %.3f, want >= 3.5", f.Entropy)
			}
		})
	}
}

func TestShortOrLowEntropyLabelsAreIgnored(t *testing.T) {
	d, _ := testDetector(t, Config{})
	f := d.Observe("192.0.2.1", "aaaaaaaaaaaaaaaa.example.com")
	if hasReason(f, ReasonHighEntropy) {
		t.Fatalf("repeated-character label flagged as high entropy: %+v", f)
	}
	f = d.Observe("192.0.2.1", "7f3a9c2e1b8d4f.example.com")
	if hasReason(f, ReasonHighEntropy) {
		t.Fatalf("15-char hex label flagged despite min length 16: %+v", f)
	}
}

func TestLongQueryAndLabel(t *testing.T) {
	d, _ := testDetector(t, Config{MaxQueryLength: 100, MaxLabelLength: 45})

	longLabel := strings.Repeat("a", 46)
	f := d.Observe("192.0.2.1", longLabel+".example.com")
	if !hasReason(f, ReasonLongLabel) {
		t.Fatalf("46-char label reasons = %v, want %s", f.Reasons, ReasonLongLabel)
	}

	okLabel := strings.Repeat("b", 45)
	f = d.Observe("192.0.2.1", okLabel+".example.com")
	if hasReason(f, ReasonLongLabel) {
		t.Fatalf("45-char label reasons = %v, want no %s", f.Reasons, ReasonLongLabel)
	}

	longName := strings.Repeat("c", 40) + "." + strings.Repeat("d", 40) + "." + strings.Repeat("e", 20) + ".example.com"
	if len(longName) <= 100 {
		t.Fatalf("fixture length = %d, want > 100", len(longName))
	}
	f = d.Observe("192.0.2.1", longName)
	if !hasReason(f, ReasonLongQuery) {
		t.Fatalf("long query reasons = %v, want %s", f.Reasons, ReasonLongQuery)
	}
}

func TestUniqueSubdomainBurst(t *testing.T) {
	d, now := testDetector(t, Config{
		UniqueWindow:    time.Minute,
		UniqueThreshold: 5,
		MaxTimestamps:   16,
	})

	var last Finding
	for i := 0; i < 4; i++ {
		last = d.Observe("192.0.2.8", fmt.Sprintf("host-%d.example.com", i))
		if hasReason(last, ReasonUniqueBurst) {
			t.Fatalf("burst fired after %d unique names, want threshold 5", i+1)
		}
		*now = now.Add(time.Second)
	}
	last = d.Observe("192.0.2.8", "host-4.example.com")
	if !hasReason(last, ReasonUniqueBurst) {
		t.Fatalf("5th unique name reasons = %v, want %s", last.Reasons, ReasonUniqueBurst)
	}
	if last.UniqueCount != 5 {
		t.Errorf("UniqueCount = %d, want 5", last.UniqueCount)
	}

	repeat := d.Observe("192.0.2.8", "host-4.example.com")
	if repeat.UniqueCount != 5 {
		t.Errorf("repeat UniqueCount = %d, want 5", repeat.UniqueCount)
	}

	other := d.Observe("192.0.2.9", "host-0.example.com")
	if hasReason(other, ReasonUniqueBurst) {
		t.Fatalf("other client inherited burst state: %v", other.Reasons)
	}

	*now = now.Add(2 * time.Minute)
	after := d.Observe("192.0.2.8", "fresh.example.com")
	if hasReason(after, ReasonUniqueBurst) {
		t.Fatalf("burst still firing after window expiry: %+v", after)
	}
	if after.UniqueCount != 1 {
		t.Errorf("UniqueCount after expiry = %d, want 1", after.UniqueCount)
	}
}

func TestPeriodicBeaconingVersusJitter(t *testing.T) {
	cfg := Config{
		BeaconWindow:     10 * time.Minute,
		BeaconMinSamples: 8,
		BeaconMaxCV:      0.2,
		UniqueThreshold:  1000,
	}

	periodic, now := testDetector(t, cfg)
	var last Finding
	for i := 0; i < 8; i++ {
		last = periodic.Observe("192.0.2.20", "checkin.example.com")
		*now = now.Add(30 * time.Second)
	}
	if !hasReason(last, ReasonBeaconing) {
		t.Fatalf("periodic queries reasons = %v cv=%.3f samples=%d, want %s", last.Reasons, last.BeaconCV, last.BeaconSamples, ReasonBeaconing)
	}
	if last.BeaconCV > 0.2 {
		t.Errorf("periodic CV = %.3f, want <= 0.2", last.BeaconCV)
	}

	jittery, jnow := testDetector(t, cfg)
	gaps := []time.Duration{2 * time.Second, 25 * time.Second, 3 * time.Second, 40 * time.Second, 5 * time.Second, 18 * time.Second, 4 * time.Second, 30 * time.Second}
	for i, gap := range gaps {
		last = jittery.Observe("192.0.2.21", "checkin.example.com")
		if i < len(gaps) {
			*jnow = jnow.Add(gap)
		}
	}
	if hasReason(last, ReasonBeaconing) {
		t.Fatalf("jittery queries flagged as beaconing: cv=%.3f samples=%d", last.BeaconCV, last.BeaconSamples)
	}
	if last.BeaconCV <= 0.2 {
		t.Errorf("jittery CV = %.3f, want > 0.2", last.BeaconCV)
	}
}

func TestBeaconingRequiresEnoughSamples(t *testing.T) {
	d, now := testDetector(t, Config{BeaconMinSamples: 8, UniqueThreshold: 1000})
	var last Finding
	for i := 0; i < 7; i++ {
		last = d.Observe("192.0.2.22", "checkin.example.com")
		*now = now.Add(30 * time.Second)
	}
	if hasReason(last, ReasonBeaconing) {
		t.Fatalf("beaconing fired with %d samples, want min 8", last.BeaconSamples)
	}
}

func TestMemoryBoundsAndEviction(t *testing.T) {
	d, now := testDetector(t, Config{
		MaxClients:        2,
		MaxNamesPerClient: 3,
		MaxTimestamps:     4,
		UniqueThreshold:   1000,
		BeaconMinSamples:  100,
		UniqueWindow:      time.Hour,
		BeaconWindow:      time.Hour,
	})

	d.Observe("192.0.2.1", "a.example.com")
	*now = now.Add(time.Second)
	d.Observe("192.0.2.2", "b.example.com")
	*now = now.Add(time.Second)
	d.Observe("192.0.2.3", "c.example.com")
	if d.ClientCount() != 2 {
		t.Fatalf("ClientCount = %d, want 2 after client eviction", d.ClientCount())
	}
	if d.NameCount("192.0.2.1") != 0 {
		t.Fatalf("oldest client was not evicted")
	}

	client := "192.0.2.3"
	for i := 0; i < 6; i++ {
		d.Observe(client, fmt.Sprintf("n%d.example.com", i))
		*now = now.Add(time.Second)
	}
	if got := d.NameCount(client); got != 3 {
		t.Fatalf("NameCount = %d, want cap 3", got)
	}

	d.mu.Lock()
	state := d.clients[client]
	ring := state.beacons["example.com"]
	n := 0
	if ring != nil {
		n = len(ring.times)
	}
	d.mu.Unlock()
	if n != 4 {
		t.Fatalf("beacon timestamps = %d, want cap 4", n)
	}
}

func TestConcurrentObserve(t *testing.T) {
	d := New(Config{MaxClients: 32, UniqueThreshold: 1000, BeaconMinSamples: 100})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			client := fmt.Sprintf("192.0.2.%d", id)
			for j := 0; j < 50; j++ {
				d.Observe(client, fmt.Sprintf("h%d-%d.example.com", id, j))
			}
		}(i)
	}
	wg.Wait()
	if d.ClientCount() == 0 || d.ClientCount() > 32 {
		t.Fatalf("ClientCount = %d, want 1..32", d.ClientCount())
	}
}

func TestNilDetectorObserve(t *testing.T) {
	var d *Detector
	if f := d.Observe("192.0.2.1", "example.com"); f.Anomalous() {
		t.Fatalf("nil detector finding = %+v, want empty", f)
	}
}

func TestShannonEntropy(t *testing.T) {
	if got := ShannonEntropy(""); got != 0 {
		t.Errorf("ShannonEntropy(\"\") = %v, want 0", got)
	}
	if got := ShannonEntropy("aaaa"); got != 0 {
		t.Errorf("ShannonEntropy(aaaa) = %v, want 0", got)
	}
	if ShannonEntropy("7f3a9c2e1b8d4f06") <= ShannonEntropy("anthropic") {
		t.Errorf("hex entropy should exceed a short dictionary label")
	}
}

func TestTwoPartPublicSuffixTail(t *testing.T) {
	d, _ := testDetector(t, Config{})
	f := d.Observe("192.0.2.1", "api.example.co.uk")
	if f.Anomalous() {
		t.Fatalf("api.example.co.uk reasons = %v, want none", f.Reasons)
	}
	f = d.Observe("192.0.2.1", "7f3a9c2e1b8d4f06a5c7e9b1d3f0a2c4.example.co.uk")
	if !hasReason(f, ReasonHighEntropy) {
		t.Fatalf("encoded label under example.co.uk reasons = %v, want %s", f.Reasons, ReasonHighEntropy)
	}
}
