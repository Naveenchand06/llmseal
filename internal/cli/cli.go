// Package cli implements the llmseal commands.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/naveenchand06/llmseal"
	"github.com/naveenchand06/llmseal/internal/auth"
	"github.com/naveenchand06/llmseal/internal/config"
	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/redteam"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// Version is set at build time with -ldflags "-X ...cli.Version=v1.2.3".
var Version = "dev"

const defaultConfig = "llmseal.yaml"

// maxScanInput limits what "llmseal scan" reads.
const maxScanInput = 16 << 20

// Env is the process environment, replaceable in tests.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
}

func (e Env) out(format string, a ...any) { _, _ = fmt.Fprintf(e.Stdout, format, a...) }

const usage = `llmseal - security gateway for LLM APIs

Usage:
  llmseal init   [--config FILE] [--force]         write a starter config and create keys
  llmseal serve  [--config FILE]                   run the gateway
  llmseal scan   [--config FILE] [--direction input|output] (TEXT | --file FILE)
                                                   show findings and the policy decision
  llmseal test   [--config FILE] [--min-detection R] [--max-fp R]
                                                   run the red-team corpus against the policy
  llmseal keygen TENANT                            create a gateway key for a tenant
  llmseal version                                  print the version

The default config file is ` + defaultConfig + `.
`

// errUsage marks errors caused by wrong arguments (exit code 2).
var errUsage = errors.New("usage error")

// errRegression is returned by "llmseal test" (exit code 1).
var errRegression = errors.New("the policy does worse than the baseline")

// Run executes one command and returns the exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if len(args) == 0 {
		_, _ = io.WriteString(env.Stderr, usage)
		return 2
	}
	commands := map[string]func(context.Context, []string, Env) error{
		"init": runInit, "serve": runServe, "scan": runScan, "test": runTest, "keygen": runKeygen,
		"version": func(context.Context, []string, Env) error {
			env.out("llmseal %s (%s, %s/%s)\n", version(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return nil
		},
		"help": func(context.Context, []string, Env) error { env.out("%s", usage); return nil },
	}
	commands["-h"], commands["--help"], commands["--version"] = commands["help"], commands["help"], commands["version"]
	cmd, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(env.Stderr, "llmseal: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	switch err := cmd(ctx, args[1:], env); {
	case err == nil || errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		_, _ = fmt.Fprintf(env.Stderr, "llmseal %s: %v\n", args[0], err)
		return 2
	default:
		_, _ = fmt.Fprintf(env.Stderr, "llmseal %s: %v\n", args[0], err)
		return 1
	}
}

func version() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}

// parse parses flags and checks the number of positional arguments.
func parse(f *flag.FlagSet, args []string, env Env, minArgs, maxArgs int) error {
	f.SetOutput(env.Stderr)
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	if n := f.NArg(); n < minArgs || n > maxArgs {
		return fmt.Errorf("%w: unexpected number of arguments (flags go before the text)", errUsage)
	}
	return nil
}

func runInit(_ context.Context, args []string, env Env) error {
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	path := f.String("config", defaultConfig, "file to write")
	force := f.Bool("force", false, "overwrite an existing file")
	if err := parse(f, args, env, 0, 0); err != nil {
		return err
	}
	key, err := auth.NewGatewayKey("default")
	if err != nil {
		return err
	}
	token, err := auth.NewAdminToken()
	if err != nil {
		return err
	}
	mode := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		mode = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	file, err := os.OpenFile(*path, mode, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists (use --force to overwrite it and replace its keys)", *path)
	}
	if err != nil {
		return err
	}
	_, err = file.Write(config.Starter(auth.HashKey(key).String(), auth.HashKey(token).String()))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	env.out(`Wrote %s

Gateway key for tenant "default" (apps use this instead of a provider key):
  %s
Admin token for the UI at /ui:
  %s

Both are shown only once; the config stores their hashes. Next:
  export OPENAI_API_KEY=...      # the real provider key, only for llmseal
  llmseal serve
`, *path, key, token)
	return nil
}

func runKeygen(_ context.Context, args []string, env Env) error {
	f := flag.NewFlagSet("keygen", flag.ContinueOnError)
	if err := parse(f, args, env, 1, 1); err != nil {
		return err
	}
	key, err := auth.NewGatewayKey(f.Arg(0))
	if err != nil {
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	env.out("Key (shown only once):\n  %s\nAdd its hash to key_hashes of tenant %q:\n  - \"%s\"\n", key, f.Arg(0), auth.HashKey(key))
	return nil
}

// loadOrDefault loads the config. When the default file does not exist, scan
// and test fall back to the built-in policy.
func loadOrDefault(path string, env Env) (*config.Config, error) {
	c, err := config.Load(path)
	if errors.Is(err, fs.ErrNotExist) && path == defaultConfig {
		_, _ = fmt.Fprintf(env.Stderr, "No %s found, using the built-in default policy.\n", defaultConfig)
		return config.Parse(nil)
	}
	return c, err
}

func build(c *config.Config) (*scan.Engine, *policy.Policy, error) {
	e, err := c.BuildEngine()
	if err != nil {
		return nil, nil, err
	}
	p, err := c.BuildPolicy()
	return e, p, err
}

func runScan(_ context.Context, args []string, env Env) error {
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	path := f.String("config", defaultConfig, "config file")
	file := f.String("file", "", `file to scan ("-" for standard input)`)
	direction := f.String("direction", "input", "input or output")
	if err := parse(f, args, env, 0, 1); err != nil {
		return err
	}
	if (*file == "") == (f.NArg() == 0) {
		return fmt.Errorf("%w: pass either a text or --file", errUsage)
	}
	dir := scan.Input
	switch *direction {
	case "input":
	case "output":
		dir = scan.Output
	default:
		return fmt.Errorf("%w: --direction must be input or output", errUsage)
	}
	text := f.Arg(0)
	if *file != "" {
		b, err := readFile(*file, env)
		if err != nil {
			return err
		}
		text = string(b)
	}
	c, err := loadOrDefault(*path, env)
	if err != nil {
		return err
	}
	e, p, err := build(c)
	if err != nil {
		return err
	}
	found, err := e.ScanText(dir, text)
	if err != nil {
		return err
	}
	d := p.Evaluate(dir, found)
	for _, x := range d.Findings {
		line := 1 + strings.Count(text[:x.Start], "\n")
		env.out("%-28s severity=%-8s action=%-6s rule=%s line=%d bytes=%d-%d preview=%s", x.Type, x.Severity, x.Action, x.Rule, line, x.Start, x.End, x.Preview)
		if x.Score > 0 {
			env.out(" score=%d", x.Score)
		}
		env.out("\n")
	}
	env.out("Findings: %d\nDecision: %s", len(d.Findings), d.Would)
	if p.Mode() == policy.Monitor {
		env.out(" (monitor mode: not applied)")
	}
	env.out("\n")
	if d.Would == policy.Redact {
		env.out("Redacted text:\n%s\n", policy.RedactText(text, d.Findings))
	}
	return nil
}

func readFile(path string, env Env) ([]byte, error) {
	r := env.Stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 -- the user names the file to scan
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxScanInput+1))
	if err == nil && len(b) > maxScanInput {
		return nil, fmt.Errorf("the input is larger than %d MiB", maxScanInput>>20)
	}
	return b, err
}

func runTest(_ context.Context, args []string, env Env) error {
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	path := f.String("config", defaultConfig, "config file")
	minDetection := f.Float64("min-detection", -1, "minimum detection rate, 0-1 (default: bundled baseline)")
	maxFP := f.Float64("max-fp", -1, "maximum false-positive rate, 0-1 (default: bundled baseline)")
	if err := parse(f, args, env, 0, 0); err != nil {
		return err
	}
	c, err := loadOrDefault(*path, env)
	if err != nil {
		return err
	}
	e, p, err := build(c)
	if err != nil {
		return err
	}
	suite, err := redteam.Load(llmseal.RedTeam, "testdata/redteam")
	if err != nil {
		return err
	}
	b := suite.Baseline
	if *minDetection >= 0 {
		b.MinDetection = *minDetection
	}
	if *maxFP >= 0 {
		b.MaxFalsePositive = *maxFP
	}
	r, err := suite.Run(e, p)
	if err != nil {
		return err
	}
	r.Print(env.Stdout)
	if problems := r.Check(b); len(problems) > 0 {
		env.out("\nFAIL: %s\n", strings.Join(problems, "; "))
		return errRegression
	}
	env.out("\nPASS: detection %.1f%% (minimum %.1f%%), false positives %.1f%% (maximum %.1f%%)\n",
		100*r.DetectionRate(), 100*b.MinDetection, 100*r.FalsePositiveRate(), 100*b.MaxFalsePositive)
	return nil
}
