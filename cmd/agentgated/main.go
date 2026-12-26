// Command agentgated is an egress control daemon for AI agents: it forwards
// DNS queries and proxies HTTP CONNECT tunnels while applying a shared
// static allow/deny list to both.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/miekg/dns"

	"github.com/michaellandi/agentgated/internal/cache"
	"github.com/michaellandi/agentgated/internal/config"
	"github.com/michaellandi/agentgated/internal/connectproxy"
	"github.com/michaellandi/agentgated/internal/filter"
	"github.com/michaellandi/agentgated/internal/proxy"
	"github.com/michaellandi/agentgated/internal/tenant"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/agentgated/agentgated.yaml", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	validate := flag.Bool("validate", false, "load the config and every list file it references, then exit — 0 if all load cleanly, 1 otherwise; binds no listener and sends no signal")
	flag.Parse()

	if *showVersion {
		fmt.Println("agentgated", version)
		return
	}

	if *validate {
		if err := validateConfig(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("config OK")
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	if err := run(*configPath, logger); err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}
}

func run(configPath string, logger *slog.Logger) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	if cfg.LogPath != "" {
		f, err := os.OpenFile(cfg.LogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			return fmt.Errorf("opening log path: %w", err)
		}
		defer f.Close()
		logger = slog.New(slog.NewTextHandler(f, nil))
	}

	allowList, err := filter.LoadList(cfg.AllowListFile)
	if err != nil {
		return fmt.Errorf("loading allow list: %w", err)
	}
	denyList, err := filter.LoadList(cfg.DenyListFile)
	if err != nil {
		return fmt.Errorf("loading deny list: %w", err)
	}

	f := filter.Filter{
		Mode:      filter.Mode(cfg.FilterMode),
		AllowList: allowList,
		DenyList:  denyList,
	}

	resolver, err := buildResolver(cfg, f, logger)
	if err != nil {
		return fmt.Errorf("configuring policy resolver: %w", err)
	}

	connectDenyList, err := filter.LoadList(cfg.ConnectDenyListFile)
	if err != nil {
		return fmt.Errorf("loading connect denylist: %w", err)
	}

	p := proxy.New(cfg, resolver, cache.NewWithMaxEntries(cfg.DNSCacheMaxTTL, cfg.DNSCacheMaxEntries), logger)
	cp := connectproxy.New(resolver, logger, connectproxy.Options{
		AllowedPorts:              cfg.ConnectAllowedPorts,
		DenyList:                  connectDenyList,
		BlockPrivateIPs:           cfg.ConnectBlockPrivateIPs,
		IdleTimeout:               cfg.ConnectIdleTimeout,
		MaxDuration:               cfg.ConnectMaxDuration,
		ResolveDenyListIPs:        cfg.ConnectDenyListResolveIPs,
		DenyListIPRefreshInterval: cfg.ConnectDenyListIPRefreshInterval,
	})

	logger.Info("starting agentgated",
		"version", version,
		"dns_listen", cfg.DNSListen,
		"dns_upstream", cfg.DNSUpstream,
		"filter_mode", cfg.FilterMode,
		"allowlist_entries", allowList.Len(),
		"denylist_entries", denyList.Len(),
		"connect_listen", cfg.ConnectListen,
		"connect_allowed_ports", cfg.ConnectAllowedPorts,
		"connect_denylist_entries", connectDenyList.Len(),
		"connect_denylist_resolve_ips", cfg.ConnectDenyListResolveIPs,
		"connect_block_private_ips", cfg.ConnectBlockPrivateIPs,
		"connect_idle_timeout", cfg.ConnectIdleTimeout,
		"connect_max_duration", cfg.ConnectMaxDuration,
		"multi_tenant", cfg.AllowListURLTemplate != "" || cfg.DenyListURLTemplate != "",
		"dns_exfil", cfg.DNSExfil,
	)

	go reloadOnSIGHUP(cfg, allowList, denyList, connectDenyList, logger)

	handler := dns.HandlerFunc(p.ServeDNS)
	udpServer := &dns.Server{Addr: cfg.DNSListen, Net: "udp", Handler: handler}
	tcpServer := &dns.Server{Addr: cfg.DNSListen, Net: "tcp", Handler: handler}

	errCh := make(chan error, 3)
	go func() { errCh <- udpServer.ListenAndServe() }()
	go func() { errCh <- tcpServer.ListenAndServe() }()
	if cfg.ConnectListen != "" {
		go func() { errCh <- cp.ListenAndServe(cfg.ConnectListen) }()
	}

	return <-errCh
}

// reloadOnSIGHUP re-reads allowlist_file, denylist_file, and
// connect_denylist_file from disk each time the process receives SIGHUP,
// swapping each List's contents in place (see filter.List.Reload) —
// mirroring `squid -k reconfigure`, so an admin who adds domains often
// doesn't have to restart the daemon (and drop in-flight DNS/CONNECT
// traffic) just to pick up an allowlist edit. Runs for the life of the
// process.
func reloadOnSIGHUP(cfg config.Config, allowList, denyList, connectDenyList *filter.List, logger *slog.Logger) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	for range sigCh {
		reloadList("allowlist_file", cfg.AllowListFile, allowList, logger)
		reloadList("denylist_file", cfg.DenyListFile, denyList, logger)
		reloadList("connect_denylist_file", cfg.ConnectDenyListFile, connectDenyList, logger)
	}
}

func reloadList(name, path string, l *filter.List, logger *slog.Logger) {
	if err := l.Reload(path); err != nil {
		logger.Error("reload failed, keeping previous list", "list", name, "path", path, "error", err)
		return
	}
	logger.Info("reloaded list", "list", name, "path", path, "entries", l.Len())
}

// validateConfig loads configPath and everything reloadOnSIGHUP re-reads —
// allowlist_file, denylist_file, connect_denylist_file — plus the two URL
// templates, returning the first error found. It binds no listener and
// sends no signal.
//
// `kill -HUP` on its own (what ExecReload runs) always exits 0: it only
// delivers a signal, it can't see whether the daemon's subsequent reload
// succeeded. Running `agentgated -validate` first and gating the signal on
// it — `agentgated -validate && kill -HUP <pid>` — mirrors `squid -k parse
// && reconfigure`, so a botched list edit fails the reload command itself
// instead of only showing up as a "reload failed" log line after the fact.
func validateConfig(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if _, err := filter.LoadList(cfg.AllowListFile); err != nil {
		return fmt.Errorf("allowlist_file: %w", err)
	}
	if _, err := filter.LoadList(cfg.DenyListFile); err != nil {
		return fmt.Errorf("denylist_file: %w", err)
	}
	if _, err := filter.LoadList(cfg.ConnectDenyListFile); err != nil {
		return fmt.Errorf("connect_denylist_file: %w", err)
	}
	if cfg.AllowListURLTemplate != "" {
		if _, err := tenant.ParseTemplate(cfg.AllowListURLTemplate); err != nil {
			return fmt.Errorf("allowlist_url_template: %w", err)
		}
	}
	if cfg.DenyListURLTemplate != "" {
		if _, err := tenant.ParseTemplate(cfg.DenyListURLTemplate); err != nil {
			return fmt.Errorf("denylist_url_template: %w", err)
		}
	}
	return nil
}

// buildResolver returns a StaticResolver using fallback directly when
// neither URL template is configured, or a DynamicResolver that fetches
// per-tenant lists (falling back to fallback) otherwise.
func buildResolver(cfg config.Config, fallback filter.Filter, logger *slog.Logger) (tenant.Resolver, error) {
	if cfg.AllowListURLTemplate == "" && cfg.DenyListURLTemplate == "" {
		return tenant.StaticResolver{Filter: fallback}, nil
	}

	var allowTemplate, denyTemplate *tenant.Template
	if cfg.AllowListURLTemplate != "" {
		t, err := tenant.ParseTemplate(cfg.AllowListURLTemplate)
		if err != nil {
			return nil, fmt.Errorf("parsing allowlist_url_template: %w", err)
		}
		allowTemplate = t
	}
	if cfg.DenyListURLTemplate != "" {
		t, err := tenant.ParseTemplate(cfg.DenyListURLTemplate)
		if err != nil {
			return nil, fmt.Errorf("parsing denylist_url_template: %w", err)
		}
		denyTemplate = t
	}

	return tenant.NewDynamicResolver(
		context.Background(),
		allowTemplate, denyTemplate,
		fallback,
		cfg.PolicyFetchTimeout, cfg.PolicyRefreshInterval,
		logger,
	), nil
}
