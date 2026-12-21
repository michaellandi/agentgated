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
