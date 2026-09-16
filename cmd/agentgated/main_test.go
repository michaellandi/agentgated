package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestValidateConfigOK(t *testing.T) {
	dir := t.TempDir()
	allowPath := filepath.Join(dir, "allow.txt")
	writeFile(t, allowPath, "example.com\n")

	cfgPath := filepath.Join(dir, "agentgated.yaml")
	writeFile(t, cfgPath, "allowlist_file: "+allowPath+"\ndenylist_file: \"\"\nconnect_denylist_file: \"\"\n")

	if err := validateConfig(cfgPath); err != nil {
		t.Fatalf("validateConfig() = %v, want nil", err)
	}
}

func TestValidateConfigMissingListFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agentgated.yaml")
	writeFile(t, cfgPath, "allowlist_file: "+filepath.Join(dir, "does-not-exist.txt")+"\ndenylist_file: \"\"\nconnect_denylist_file: \"\"\n")

	err := validateConfig(cfgPath)
	if err == nil {
		t.Fatal("validateConfig() = nil, want error for a missing allowlist_file")
	}
	if !strings.Contains(err.Error(), "allowlist_file") {
		t.Errorf("validateConfig() error = %q, want it to name allowlist_file", err)
	}
}

func TestValidateConfigInvalidFilterMode(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agentgated.yaml")
	writeFile(t, cfgPath, "filter_mode: bogus\n")

	if err := validateConfig(cfgPath); err == nil {
		t.Fatal("validateConfig() = nil, want error for an invalid filter_mode")
	}
}

func TestValidateConfigInvalidURLTemplate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agentgated.yaml")
	writeFile(t, cfgPath, "allowlist_file: \"\"\ndenylist_file: \"\"\nconnect_denylist_file: \"\"\n"+
		"allowlist_url_template: \"https://policy.internal/{bogus}\"\n")

	err := validateConfig(cfgPath)
	if err == nil {
		t.Fatal("validateConfig() = nil, want error for an unknown template placeholder")
	}
	if !strings.Contains(err.Error(), "allowlist_url_template") {
		t.Errorf("validateConfig() error = %q, want it to name allowlist_url_template", err)
	}
}

func TestValidateConfigMissingConfigFile(t *testing.T) {
	if err := validateConfig(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("validateConfig() = nil, want error for a missing config file")
	}
}
