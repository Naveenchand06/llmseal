// Package config loads and validates llmseal.yaml.
package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// Config is the content of llmseal.yaml.
type Config struct {
	Version   int        `yaml:"version"`
	Server    Server     `yaml:"server"`
	Admin     Admin      `yaml:"admin"`
	Upstreams []Upstream `yaml:"upstreams"`
	Tenants   []Tenant   `yaml:"tenants"`
	Detection Detection  `yaml:"detection"`
	Policy    Policy     `yaml:"policy"`
}

// Server holds listener settings and resource limits.
type Server struct {
	Listen                string        `yaml:"listen"`
	MaxBodyBytes          int64         `yaml:"max_body_bytes"`
	MaxResponseBytes      int64         `yaml:"max_response_bytes"`
	MaxConcurrentRequests int           `yaml:"max_concurrent_requests"`
	ReadTimeout           time.Duration `yaml:"read_timeout"`
	RequestTimeout        time.Duration `yaml:"request_timeout"`
	StreamTimeout         time.Duration `yaml:"stream_timeout"`
	StreamIdleTimeout     time.Duration `yaml:"stream_idle_timeout"`
	ShutdownTimeout       time.Duration `yaml:"shutdown_timeout"`
	MetricsAuth           bool          `yaml:"metrics_auth"`
}

// Admin protects the UI API. An empty hash disables the UI.
type Admin struct {
	TokenHash   string `yaml:"token_hash"`
	MaxFindings int    `yaml:"max_findings"`
}

// Upstream is one OpenAI-compatible provider.
type Upstream struct {
	Name      string   `yaml:"name"`
	BaseURL   string   `yaml:"base_url"`
	APIKeyEnv string   `yaml:"api_key_env"`
	Models    []string `yaml:"models"`
}

// Tenant is one calling application or team.
type Tenant struct {
	Name             string    `yaml:"name"`
	KeyHashes        []string  `yaml:"key_hashes"`
	AllowedModels    []string  `yaml:"allowed_models"`
	RateLimit        RateLimit `yaml:"rate_limit"`
	DailyTokenBudget int64     `yaml:"daily_token_budget"`
}

// RateLimit is a token bucket. Zero requests per minute means unlimited.
type RateLimit struct {
	RequestsPerMinute int `yaml:"requests_per_minute"`
	Burst             int `yaml:"burst"`
}

// Detection tunes the scanners.
type Detection struct {
	InjectionThreshold int         `yaml:"injection_threshold"`
	EntropyThreshold   float64     `yaml:"entropy_threshold"`
	StreamWindow       int         `yaml:"stream_window"`
	CustomPII          []CustomPII `yaml:"custom_pii"`
	DenyRules          []DenyRule  `yaml:"deny_rules"`
	Canaries           []Canary    `yaml:"canaries"`
}

// CustomPII is a user-defined identifier format.
type CustomPII struct {
	Name     string `yaml:"name"`
	Pattern  string `yaml:"pattern"`
	Severity string `yaml:"severity"`
}

// DenyRule is a custom keyword or regex rule.
type DenyRule struct {
	Name     string   `yaml:"name"`
	Keywords []string `yaml:"keywords"`
	Pattern  string   `yaml:"pattern"`
	Severity string   `yaml:"severity"`
}

// Canary is a marker planted in a system prompt.
type Canary struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// Policy is the policy section.
type Policy struct {
	Mode    string       `yaml:"mode"`
	Default PolicyAction `yaml:"default"`
	Rules   []PolicyRule `yaml:"rules"`
}

// PolicyAction holds the action per direction.
type PolicyAction struct {
	Input  string `yaml:"input"`
	Output string `yaml:"output"`
}

// PolicyRule assigns actions to a finding type or category.
type PolicyRule struct {
	Match        string `yaml:"match"`
	PolicyAction `yaml:",inline"`
}

// Default returns a config with every default filled in, but no upstreams or
// tenants. It is enough for the scan and test commands.
func Default() *Config {
	return &Config{
		Version: 1,
		Server: Server{
			Listen:                "127.0.0.1:8787",
			MaxBodyBytes:          2 << 20,
			MaxResponseBytes:      8 << 20,
			MaxConcurrentRequests: 128,
			ReadTimeout:           15 * time.Second,
			RequestTimeout:        2 * time.Minute,
			StreamTimeout:         10 * time.Minute,
			StreamIdleTimeout:     time.Minute,
			ShutdownTimeout:       20 * time.Second,
		},
		Admin: Admin{MaxFindings: 1000},
		Detection: Detection{
			InjectionThreshold: scan.DefaultInjectionThreshold,
			EntropyThreshold:   scan.DefaultEntropyThreshold,
			StreamWindow:       256,
		},
		Policy: Policy{
			Mode:    string(policy.Enforce),
			Default: PolicyAction{"log", "log"},
		},
	}
}

func defaultRules() []PolicyRule {
	return []PolicyRule{
		{"secret", PolicyAction{"block", "redact"}},
		{"secret.high_entropy", PolicyAction{"redact", "redact"}},
		{"pii", PolicyAction{"redact", "redact"}},
		{"injection", PolicyAction{"block", "allow"}},
		{"canary", PolicyAction{"allow", "block"}},
		{"deny", PolicyAction{"block", "block"}},
	}
}

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator chooses the path
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse decodes YAML on top of the defaults. Unknown fields are errors: a typo
// in a security setting must not be ignored silently.
func Parse(b []byte) (*Config, error) {
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(c.Policy.Rules) == 0 {
		c.Policy.Rules = defaultRules()
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_\-]{0,40}$`)

func (c *Config) validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.Version != 1 {
		bad("version must be 1")
	}
	c.validateServer(bad)
	if c.Admin.TokenHash != "" {
		if _, err := auth.ParseHash(c.Admin.TokenHash); err != nil {
			bad("admin.token_hash: %w", err)
		}
	}
	if c.Admin.MaxFindings < 1 || c.Admin.MaxFindings > 100_000 {
		bad("admin.max_findings must be between 1 and 100000")
	}
	if c.Server.MetricsAuth && c.Admin.TokenHash == "" {
		bad("server.metrics_auth needs admin.token_hash")
	}
	c.validateUpstreams(bad)
	c.validateTenants(bad)
	c.validateDetection(bad)
	if _, err := c.BuildPolicy(); err != nil {
		bad("policy: %w", err)
	}
	if _, err := c.BuildEngine(); err != nil {
		bad("detection: %w", err)
	}
	return errors.Join(errs...)
}

func (c *Config) validateServer(bad func(string, ...any)) {
	s := c.Server
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		bad("server.listen: %w", err)
	}
	if s.MaxBodyBytes < 1 || s.MaxBodyBytes > 64<<20 {
		bad("server.max_body_bytes must be between 1 and 64 MiB")
	}
	if s.MaxResponseBytes < 1 || s.MaxResponseBytes > 64<<20 {
		bad("server.max_response_bytes must be between 1 and 64 MiB")
	}
	if s.MaxConcurrentRequests < 1 {
		bad("server.max_concurrent_requests must be at least 1")
	}
	for name, d := range map[string]time.Duration{
		"read_timeout": s.ReadTimeout, "request_timeout": s.RequestTimeout, "stream_timeout": s.StreamTimeout,
		"stream_idle_timeout": s.StreamIdleTimeout, "shutdown_timeout": s.ShutdownTimeout,
	} {
		if d <= 0 {
			bad("server.%s must be positive", name)
		}
	}
}

func (c *Config) validateUpstreams(bad func(string, ...any)) {
	seen := map[string]bool{}
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if !nameRe.MatchString(u.Name) || seen[u.Name] {
			bad("upstreams[%d]: name must be unique and match %s", i, nameRe)
		}
		seen[u.Name] = true
		p, err := url.Parse(u.BaseURL)
		if err != nil || p.Host == "" || p.Scheme != "http" && p.Scheme != "https" || p.RawQuery != "" || p.Fragment != "" {
			bad("upstream %q: base_url must be an http(s) URL without a query", u.Name)
		} else if p.User != nil {
			bad("upstream %q: put credentials in api_key_env, not in base_url", u.Name)
		}
		u.BaseURL = strings.TrimRight(u.BaseURL, "/")
		if len(u.Models) == 0 {
			bad(`upstream %q: models is empty (use ["*"] for all)`, u.Name)
		}
	}
}

func (c *Config) validateTenants(bad func(string, ...any)) {
	seen := map[string]bool{}
	var keys auth.Keyring
	for i, t := range c.Tenants {
		if !auth.TenantNameRe.MatchString(t.Name) || seen[t.Name] {
			bad("tenants[%d]: name must be unique and match %s", i, auth.TenantNameRe)
		}
		seen[t.Name] = true
		if len(t.KeyHashes) == 0 {
			bad("tenant %q: key_hashes is empty (create one with: llmseal keygen %s)", t.Name, t.Name)
		}
		for _, s := range t.KeyHashes {
			h, err := auth.ParseHash(s)
			if err == nil {
				err = keys.Add(t.Name, h)
			}
			if err != nil {
				bad("tenant %q: key_hashes: %w", t.Name, err)
			}
		}
		if len(t.AllowedModels) == 0 {
			bad(`tenant %q: allowed_models is empty (use ["*"] for all)`, t.Name)
		}
		if t.RateLimit.RequestsPerMinute < 0 || t.RateLimit.Burst < 0 || t.DailyTokenBudget < 0 {
			bad("tenant %q: limits must not be negative", t.Name)
		}
	}
}

func (c *Config) validateDetection(bad func(string, ...any)) {
	d := c.Detection
	if d.InjectionThreshold < 1 || d.InjectionThreshold > 100 {
		bad("detection.injection_threshold must be between 1 and 100")
	}
	if d.EntropyThreshold < 1 || d.EntropyThreshold > 6 {
		bad("detection.entropy_threshold must be between 1 and 6")
	}
	if d.StreamWindow < 64 || d.StreamWindow > 8192 {
		bad("detection.stream_window must be between 64 and 8192")
	}
	seen := map[string]bool{}
	name := func(section, n string) {
		if !nameRe.MatchString(n) || seen[section+n] {
			bad("detection.%s: name %q must be unique and match %s", section, n, nameRe)
		}
		seen[section+n] = true
	}
	fits := func(section, n string, l int) {
		if 2*l > d.StreamWindow {
			bad("detection.%s %q is too long for stream_window %d (need at least %d)", section, n, d.StreamWindow, 2*l)
		}
	}
	sev := func(section, n, s string) {
		if _, ok := finding.ParseSeverity(s); s != "" && !ok {
			bad("detection.%s %q: unknown severity %q", section, n, s)
		}
	}
	for _, p := range d.CustomPII {
		name("custom_pii", p.Name)
		sev("custom_pii", p.Name, p.Severity)
	}
	for _, r := range d.DenyRules {
		name("deny_rules", r.Name)
		sev("deny_rules", r.Name, r.Severity)
		for _, k := range r.Keywords {
			fits("deny_rules", r.Name, len(k))
		}
	}
	for _, k := range d.Canaries {
		name("canaries", k.Name)
		fits("canaries", k.Name, len(k.Value))
	}
}

// knownMatches is the set of valid policy rule names.
func (c *Config) knownMatches() map[string]bool {
	known := map[string]bool{
		finding.CategorySecret: true, finding.CategoryPII: true, finding.CategoryInjection: true,
		finding.CategoryCanary: true, finding.CategoryDeny: true,
	}
	for _, list := range [][]string{scan.SecretTypes(), scan.PIITypes(), scan.InjectionTypes()} {
		for _, t := range list {
			known[t] = true
		}
	}
	for _, p := range c.Detection.CustomPII {
		known["pii."+p.Name] = true
	}
	for _, r := range c.Detection.DenyRules {
		known["deny."+r.Name] = true
	}
	for _, k := range c.Detection.Canaries {
		known["canary."+k.Name] = true
	}
	return known
}

// BuildPolicy creates the policy engine.
func (c *Config) BuildPolicy() (*policy.Policy, error) {
	known := c.knownMatches()
	convert := func(match string, a PolicyAction) (policy.Rule, error) {
		in, err := policy.ParseAction(a.Input)
		if err != nil {
			return policy.Rule{}, fmt.Errorf("rule %q: input: %w", match, err)
		}
		out, err := policy.ParseAction(a.Output)
		if err != nil {
			return policy.Rule{}, fmt.Errorf("rule %q: output: %w", match, err)
		}
		return policy.Rule{Match: match, Input: in, Output: out}, nil
	}
	fallback, err := convert("default", c.Policy.Default)
	if err != nil {
		return nil, err
	}
	rules := make([]policy.Rule, 0, len(c.Policy.Rules))
	for _, r := range c.Policy.Rules {
		if !known[r.Match] {
			return nil, fmt.Errorf("rule %q matches no finding type or category", r.Match)
		}
		pr, err := convert(r.Match, r.PolicyAction)
		if err != nil {
			return nil, err
		}
		rules = append(rules, pr)
	}
	return policy.New(policy.Mode(c.Policy.Mode), rules, fallback)
}

// BuildEngine creates the scan engine.
func (c *Config) BuildEngine() (*scan.Engine, error) {
	o := scan.Options{
		InjectionThreshold: c.Detection.InjectionThreshold,
		EntropyThreshold:   c.Detection.EntropyThreshold,
	}
	if p, err := c.BuildPolicy(); err == nil {
		// Skip the work on output when the policy ignores the result anyway.
		for _, t := range scan.InjectionTypes() {
			a, _ := p.ActionFor(scan.Output, t)
			o.InjectionOutput = o.InjectionOutput || a != policy.Allow
		}
	}
	for _, p := range c.Detection.CustomPII {
		sev, _ := finding.ParseSeverity(p.Severity)
		o.CustomPII = append(o.CustomPII, scan.CustomPattern{Name: p.Name, Pattern: p.Pattern, Severity: sev})
	}
	for _, r := range c.Detection.DenyRules {
		sev, _ := finding.ParseSeverity(r.Severity)
		o.DenyRules = append(o.DenyRules, scan.DenyRule{Name: r.Name, Keywords: r.Keywords, Pattern: r.Pattern, Severity: sev})
	}
	for _, k := range c.Detection.Canaries {
		o.Canaries = append(o.Canaries, scan.Canary{Name: k.Name, Value: k.Value})
	}
	return scan.New(o)
}

// Loopback reports whether the listen address is only reachable locally.
func (c *Config) Loopback() bool {
	host, _, _ := net.SplitHostPort(c.Server.Listen)
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// MatchModel reports whether model matches one of the patterns. "*" matches any
// run of characters, including "/".
func MatchModel(patterns []string, model string) bool {
	for _, p := range patterns {
		if glob(p, model) {
			return true
		}
	}
	return false
}

func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

//go:embed starter.yaml
var starter string

// Starter renders the config written by "llmseal init".
func Starter(gatewayKeyHash, adminTokenHash string) []byte {
	return []byte(strings.NewReplacer("{{GATEWAY_KEY_HASH}}", gatewayKeyHash, "{{ADMIN_TOKEN_HASH}}", adminTokenHash).Replace(starter))
}
