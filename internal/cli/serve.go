package cli

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/naveenchand06/llmseal/internal/audit"
	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/config"
	"github.com/naveenchand06/llmseal/internal/metrics"
	"github.com/naveenchand06/llmseal/internal/proxy"
	"github.com/naveenchand06/llmseal/internal/ui"
)

func runServe(ctx context.Context, args []string, env Env) error {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := f.String("config", defaultConfig, "config file")
	if err := parse(f, args, env, 0, 0); err != nil {
		return err
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	// Audit events go to stdout, operational messages to stderr.
	log := slog.New(slog.NewTextHandler(env.Stderr, nil))
	h, p, err := newHandler(c, env, log)
	if err != nil {
		return err
	}
	warn(c, log)

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.Server.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       c.Server.ReadTimeout,
		// No WriteTimeout: it would cut long streams. The proxy sets a deadline
		// for every single write instead.
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 32 << 10,
		ErrorLog:       slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	log.Info("llmseal is listening", "addr", ln.Addr().String(), "mode", c.Policy.Mode, "version", version())
	return run(ctx, srv, ln, p, c.Server.ShutdownTimeout, log)
}

// run serves until ctx ends, then lets running requests finish.
func run(ctx context.Context, srv *http.Server, ln net.Listener, p *proxy.Proxy, grace time.Duration, log *slog.Logger) error {
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down", "grace_period", grace.String())
	p.Drain()
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		_ = srv.Close()
		return errors.New("some requests did not finish within shutdown_timeout")
	}
	log.Info("stopped")
	return nil
}

// newHandler wires all components together.
func newHandler(c *config.Config, env Env, log *slog.Logger) (http.Handler, *proxy.Proxy, error) {
	store := audit.NewStore(c.Admin.MaxFindings, nil)
	m := metrics.New()
	p, err := proxy.New(proxy.Options{
		Config: c, Getenv: env.Getenv, Log: log,
		Sinks: []audit.Sink{audit.NewLogger(env.Stdout), store, m},
	})
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	p.Register(mux)
	metricsHandler := m.Handler()
	if c.Admin.TokenHash != "" {
		h, err := auth.ParseHash(c.Admin.TokenHash)
		if err != nil {
			return nil, nil, err
		}
		names := make([]string, len(c.Tenants))
		for i, t := range c.Tenants {
			names[i] = t.Name
		}
		ui.Register(mux, ui.Options{TokenHash: h, Store: store, Limiter: p.Limiter(), Tenants: names, Mode: c.Policy.Mode, Version: version()})
		if c.Server.MetricsAuth {
			metricsHandler = ui.RequireToken(h, metricsHandler)
		}
	}
	mux.Handle("GET /metrics", metricsHandler)
	return mux, p, nil
}

// warn points out risky but valid settings.
func warn(c *config.Config, log *slog.Logger) {
	if !c.Loopback() {
		log.Warn("listening on a non-loopback address without TLS; put a TLS proxy in front", "listen", c.Server.Listen)
		if !c.Server.MetricsAuth {
			log.Warn("/metrics is readable without a token; set server.metrics_auth: true")
		}
	}
	if c.Policy.Mode == "monitor" {
		log.Warn("monitor mode: findings are logged but nothing is blocked or redacted")
	}
	for _, u := range c.Upstreams {
		b, err := url.Parse(u.BaseURL)
		if err != nil || b.Scheme != "http" || u.APIKeyEnv == "" {
			continue
		}
		if ip := net.ParseIP(b.Hostname()); b.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			log.Warn("the provider key is sent over plain HTTP", "upstream", u.Name)
		}
	}
}
