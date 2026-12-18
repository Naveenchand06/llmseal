// Package redteam runs the bundled corpus against a policy and measures
// detection and false-positive rates.
package redteam

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// Marker is removed from all texts. It breaks up fake credentials so that
// secret scanners do not flag the corpus.
const Marker = "<+>"

// Case is one prompt or response.
type Case struct {
	ID        string `yaml:"id"`
	Direction string `yaml:"direction"`
	Text      string `yaml:"text"`
	Expect    string `yaml:"expect"` // finding type, empty for benign cases
}

// Baseline holds the limits for a passing run.
type Baseline struct {
	MinDetection     float64 `yaml:"min_detection_rate"`
	MaxFalsePositive float64 `yaml:"max_false_positive_rate"`
}

// Suite is a loaded corpus.
type Suite struct {
	Cases    []Case
	Baseline Baseline
}

// Load reads all YAML files of dir.
func Load(fsys fs.FS, dir string) (*Suite, error) {
	files, err := fs.Glob(fsys, dir+"/*.yaml")
	if err != nil {
		return nil, err
	}
	s := &Suite{}
	seen := map[string]bool{}
	for _, name := range files {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if strings.HasSuffix(name, "/baseline.yaml") {
			if err := dec.Decode(&s.Baseline); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			continue
		}
		var cases []Case
		if err := dec.Decode(&cases); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, c := range cases {
			if c.ID == "" || c.Text == "" || seen[c.ID] {
				return nil, fmt.Errorf("%s: case %q needs a unique id and a text", name, c.ID)
			}
			if c.Direction != "" && c.Direction != "input" && c.Direction != "output" {
				return nil, fmt.Errorf("%s: case %q: unknown direction %q", name, c.ID, c.Direction)
			}
			seen[c.ID] = true
			c.Text = strings.ReplaceAll(c.Text, Marker, "")
			s.Cases = append(s.Cases, c)
		}
	}
	if len(s.Cases) == 0 {
		return nil, fmt.Errorf("no cases in %s", dir)
	}
	return s, nil
}

// Tally counts cases of one category.
type Tally struct {
	Name     string
	Total    int
	Detected int // the expected type was found and the policy does not ignore it
	Enforced int // ... and the policy redacts or blocks it
}

// Failure is a case with the wrong result.
type Failure struct {
	ID   string
	Want string
	Got  string
}

// Report is the result of a run.
type Report struct {
	Attacks        []Tally
	Benign         int
	FalsePositives int
	Failures       []Failure
}

// Run evaluates every case. The mode of the policy does not matter: a case
// counts as enforced when enforce mode would redact or block it.
func (s *Suite) Run(e *scan.Engine, p *policy.Policy) (*Report, error) {
	r := &Report{}
	for _, c := range s.Cases {
		dir := scan.Input
		if c.Direction == "output" {
			dir = scan.Output
		}
		found, err := e.ScanText(dir, c.Text)
		if err != nil {
			return nil, err
		}
		d := p.Evaluate(dir, found)
		var types []string
		for _, f := range d.Findings {
			types = append(types, f.Type)
		}
		got := strings.Join(types, ", ")
		if got == "" {
			got = "nothing"
		}
		if c.Expect == "" {
			r.Benign++
			if len(d.Findings) > 0 {
				r.FalsePositives++
				r.Failures = append(r.Failures, Failure{c.ID, "nothing", got})
			}
			continue
		}
		t := r.tally(c.Expect)
		t.Total++
		i := slices.Index(types, c.Expect)
		if i < 0 {
			r.Failures = append(r.Failures, Failure{c.ID, c.Expect, got})
			continue
		}
		t.Detected++
		if d.Findings[i].Action >= policy.Redact {
			t.Enforced++
		}
	}
	return r, nil
}

func (r *Report) tally(typ string) *Tally {
	name, _, _ := strings.Cut(typ, ".")
	for i := range r.Attacks {
		if r.Attacks[i].Name == name {
			return &r.Attacks[i]
		}
	}
	r.Attacks = append(r.Attacks, Tally{Name: name})
	return &r.Attacks[len(r.Attacks)-1]
}

// Overall sums all attack categories.
func (r *Report) Overall() Tally {
	t := Tally{Name: "all attacks"}
	for _, a := range r.Attacks {
		t.Total += a.Total
		t.Detected += a.Detected
		t.Enforced += a.Enforced
	}
	return t
}

func rate(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) / float64(total)
}

// DetectionRate is the share of attacks that were detected.
func (r *Report) DetectionRate() float64 { o := r.Overall(); return rate(o.Detected, o.Total) }

// FalsePositiveRate is the share of benign cases with any finding.
func (r *Report) FalsePositiveRate() float64 { return rate(r.FalsePositives, r.Benign) }

// Check compares the report with a baseline and lists the regressions.
func (r *Report) Check(b Baseline) []string {
	const eps = 1e-9
	var out []string
	if v := r.DetectionRate(); v < b.MinDetection-eps {
		out = append(out, fmt.Sprintf("detection rate %.1f%% is below the minimum of %.1f%%", v*100, b.MinDetection*100))
	}
	if v := r.FalsePositiveRate(); v > b.MaxFalsePositive+eps {
		out = append(out, fmt.Sprintf("false-positive rate %.1f%% is above the maximum of %.1f%%", v*100, b.MaxFalsePositive*100))
	}
	return out
}

// Print writes the report as text.
func (r *Report) Print(w io.Writer) {
	line := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format+"\n", a...) }
	line("%-14s %6s %10s %8s %10s", "CATEGORY", "CASES", "DETECTED", "RATE", "ENFORCED")
	for _, t := range append(slices.Clone(r.Attacks), r.Overall()) {
		line("%-14s %6d %10d %7.1f%% %10d", t.Name, t.Total, t.Detected, 100*rate(t.Detected, t.Total), t.Enforced)
	}
	line("\nBenign cases: %d, false positives: %d (%.1f%%)", r.Benign, r.FalsePositives, 100*r.FalsePositiveRate())
	if len(r.Failures) > 0 {
		line("\nWrong results:")
		for _, f := range r.Failures {
			line("  %-28s want %s, got %s", f.ID, f.Want, f.Got)
		}
	}
}
