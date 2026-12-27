package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultCacheBounds(t *testing.T) {
	cfg := Default()
	if !cfg.DNSCache {
		t.Error("Default().DNSCache = false, want true")
	}
	if cfg.DNSCacheMaxTTL != time.Hour {
		t.Errorf("Default().DNSCacheMaxTTL = %s, want 1h", cfg.DNSCacheMaxTTL)
	}
	if cfg.DNSCacheMaxEntries != 10000 {
		t.Errorf("Default().DNSCacheMaxEntries = %d, want 10000", cfg.DNSCacheMaxEntries)
	}
}

func TestValidateRejectsNegativeCacheMaxEntries(t *testing.T) {
	cfg := Default()
	cfg.DNSCacheMaxEntries = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() = nil, want error for negative dns_cache_max_entries")
	}
}

func TestLoadAppliesCacheMaxEntriesDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agentgated.yaml")
	if err := os.WriteFile(path, []byte("dns_listen: \":5353\"\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DNSCacheMaxEntries != 10000 {
		t.Errorf("DNSCacheMaxEntries = %d, want default 10000", cfg.DNSCacheMaxEntries)
	}
}

func TestLoadOverridesCacheMaxEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agentgated.yaml")
	if err := os.WriteFile(path, []byte("dns_cache_max_entries: 32\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DNSCacheMaxEntries != 32 {
		t.Errorf("DNSCacheMaxEntries = %d, want 32", cfg.DNSCacheMaxEntries)
	}
}

func TestDefaultExfilHeuristics(t *testing.T) {
	cfg := Default()
	if !cfg.DNSExfil {
		t.Error("Default().DNSExfil = false, want true")
	}
	if cfg.DNSExfilEntropyThreshold != 3.5 {
		t.Errorf("Default().DNSExfilEntropyThreshold = %v, want 3.5", cfg.DNSExfilEntropyThreshold)
	}
	if cfg.DNSExfilMinLabelLength != 16 {
		t.Errorf("Default().DNSExfilMinLabelLength = %d, want 16", cfg.DNSExfilMinLabelLength)
	}
	if cfg.DNSExfilMaxQueryLength != 100 {
		t.Errorf("Default().DNSExfilMaxQueryLength = %d, want 100", cfg.DNSExfilMaxQueryLength)
	}
	if cfg.DNSExfilMaxLabelLength != 45 {
		t.Errorf("Default().DNSExfilMaxLabelLength = %d, want 45", cfg.DNSExfilMaxLabelLength)
	}
	if cfg.DNSExfilUniqueWindow != time.Minute {
		t.Errorf("Default().DNSExfilUniqueWindow = %s, want 1m", cfg.DNSExfilUniqueWindow)
	}
	if cfg.DNSExfilUniqueThreshold != 50 {
		t.Errorf("Default().DNSExfilUniqueThreshold = %d, want 50", cfg.DNSExfilUniqueThreshold)
	}
	if cfg.DNSExfilBeaconWindow != 10*time.Minute {
		t.Errorf("Default().DNSExfilBeaconWindow = %s, want 10m", cfg.DNSExfilBeaconWindow)
	}
	if cfg.DNSExfilBeaconMinSamples != 8 {
		t.Errorf("Default().DNSExfilBeaconMinSamples = %d, want 8", cfg.DNSExfilBeaconMinSamples)
	}
	if cfg.DNSExfilBeaconMaxCV != 0.2 {
		t.Errorf("Default().DNSExfilBeaconMaxCV = %v, want 0.2", cfg.DNSExfilBeaconMaxCV)
	}
	if cfg.DNSExfilMaxClients != 1024 {
		t.Errorf("Default().DNSExfilMaxClients = %d, want 1024", cfg.DNSExfilMaxClients)
	}
	if cfg.DNSExfilMaxNamesPerClient != 256 {
		t.Errorf("Default().DNSExfilMaxNamesPerClient = %d, want 256", cfg.DNSExfilMaxNamesPerClient)
	}
	if cfg.DNSExfilMaxTimestamps != 16 {
		t.Errorf("Default().DNSExfilMaxTimestamps = %d, want 16", cfg.DNSExfilMaxTimestamps)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() = %v, want nil", err)
	}
}

func TestLoadAppliesExfilDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agentgated.yaml")
	if err := os.WriteFile(path, []byte("dns_listen: \":5353\"\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DNSExfil {
		t.Error("DNSExfil = false, want default true")
	}
	if cfg.DNSExfilUniqueThreshold != 50 {
		t.Errorf("DNSExfilUniqueThreshold = %d, want default 50", cfg.DNSExfilUniqueThreshold)
	}
}

func TestLoadDisablesExfil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agentgated.yaml")
	if err := os.WriteFile(path, []byte("dns_exfil: false\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DNSExfil {
		t.Error("DNSExfil = true, want false")
	}
}

func TestValidateRejectsInvalidExfilSettings(t *testing.T) {
	cfg := Default()
	cfg.DNSExfilEntropyThreshold = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() = nil, want error for zero dns_exfil_entropy_threshold")
	}

	cfg = Default()
	cfg.DNSExfilUniqueThreshold = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() = nil, want error for negative dns_exfil_unique_threshold")
	}

	cfg = Default()
	cfg.DNSExfilBeaconMinSamples = 2
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() = nil, want error for dns_exfil_beacon_min_samples < 3")
	}

	cfg = Default()
	cfg.DNSExfilMaxTimestamps = 4
	cfg.DNSExfilBeaconMinSamples = 8
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() = nil, want error when dns_exfil_max_timestamps < dns_exfil_beacon_min_samples")
	}

	cfg = Default()
	cfg.DNSExfil = false
	cfg.DNSExfilEntropyThreshold = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil when dns_exfil is disabled", err)
	}
}
