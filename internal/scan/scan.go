// Package scan contains the detection engine: local, dependency-free scanners
// for secrets, PII, prompt injection, canary tokens and custom deny rules.
package scan

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/textview"
)

// Direction says whether the text is going to the model or coming from it.
type Direction int

// Directions.
const (
	Input Direction = iota
	Output
)

// String returns "input" or "output".
func (d Direction) String() string {
	if d == Output {
		return "output"
	}
	return "input"
}

// Segment is one piece of text to scan, for example one message.
type Segment struct {
	Location string
	Text     string
	// Trusted marks text written by the application developer (system and
	// developer messages). The injection scanner skips it: system prompts
	// legitimately contain phrases such as "you are now" or "never reveal your
	// instructions". Every other scanner still runs.
	Trusted bool
	// Opaque marks machine-generated identifiers such as "chatcmpl-9aX...".
	// They look random by design, so the entropy check skips them. Known secret
	// formats are still detected.
	Opaque bool
}

// scanner finds one category of problem in a visible-text view.
type scanner interface {
	name() string
	// applies reports whether the scanner should look at this segment.
	applies(dir Direction, seg Segment) bool
	// scan returns findings with offsets into the ORIGINAL segment text.
	scan(seg Segment, visible textview.View) []finding.Finding
}

// Options configures an Engine.
type Options struct {
	InjectionThreshold int // 1-100
	EntropyThreshold   float64
	CustomPII          []CustomPattern
	DenyRules          []DenyRule
	Canaries           []Canary
	// InjectionOutput also runs injection heuristics on model output.
	InjectionOutput bool
}

// Engine runs all scanners. It is immutable and safe for concurrent use.
type Engine struct {
	scanners []scanner
}

// ErrScan is returned when a scanner failed. Callers must fail closed.
var ErrScan = errors.New("scanner failure")

// New builds an Engine.
func New(o Options) (*Engine, error) {
	if o.InjectionThreshold == 0 {
		o.InjectionThreshold = DefaultInjectionThreshold
	}
	if o.EntropyThreshold == 0 {
		o.EntropyThreshold = DefaultEntropyThreshold
	}
	pii, err := newPIIScanner(o.CustomPII)
	if err != nil {
		return nil, err
	}
	deny, err := newDenyScanner(o.DenyRules)
	if err != nil {
		return nil, err
	}
	canary, err := newCanaryScanner(o.Canaries)
	if err != nil {
		return nil, err
	}
	return &Engine{scanners: []scanner{
		&secretScanner{entropyThreshold: o.EntropyThreshold},
		pii,
		&injectionScanner{threshold: o.InjectionThreshold, output: o.InjectionOutput},
		deny,
		canary,
	}}, nil
}

// Scan runs every scanner concurrently over all segments. The number of
// goroutines is fixed (one per scanner), whatever the request looks like.
// Findings are ordered by segment, then by offset.
func (e *Engine) Scan(dir Direction, segs []Segment) ([]finding.Finding, error) {
	views := make([]textview.View, len(segs))
	for i, s := range segs {
		views[i] = textview.Visible(s.Text)
	}
	results := make([][]finding.Finding, len(e.scanners))
	errs := make([]error, len(e.scanners))
	var wg sync.WaitGroup
	for i, s := range e.scanners {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					// The panic value could contain prompt text, so drop it.
					errs[i] = fmt.Errorf("%w: %s panicked", ErrScan, s.name())
				}
			}()
			for j, seg := range segs {
				if !s.applies(dir, seg) {
					continue
				}
				for _, f := range s.scan(seg, views[j]) {
					f.Location, f.Segment = seg.Location, j
					results[i] = append(results[i], f)
				}
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	var all []finding.Finding
	for _, r := range results {
		all = append(all, r...)
	}
	sort.SliceStable(all, func(a, b int) bool {
		if all[a].Segment != all[b].Segment {
			return all[a].Segment < all[b].Segment
		}
		return all[a].Start < all[b].Start
	})
	return all, nil
}

// ScanText scans a single text with no location.
func (e *Engine) ScanText(dir Direction, text string) ([]finding.Finding, error) {
	return e.Scan(dir, []Segment{{Text: text}})
}

// spanSet holds the spans claimed by earlier rules, sorted and disjoint. The
// lookup is a binary search: a linear one would make a request with thousands
// of matches quadratic, which is an easy way to burn the gateway's CPU.
type spanSet struct{ spans []finding.Finding }

func (s *spanSet) overlaps(start, end int) bool {
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].End > start })
	return i < len(s.spans) && s.spans[i].Start < end
}

// add appends the findings of one rule that do not overlap earlier ones. The
// matches of a rule must be sorted by start.
func (s *spanSet) add(matches []finding.Finding) {
	n, lastEnd := len(s.spans), 0
	fresh := s.spans
	for _, m := range matches {
		if m.Start < lastEnd || s.overlaps(m.Start, m.End) {
			continue
		}
		lastEnd = m.End
		fresh = append(fresh, m)
	}
	if len(fresh) == n {
		return
	}
	s.spans = fresh
	if n > 0 {
		sort.Slice(s.spans, func(i, j int) bool { return s.spans[i].Start < s.spans[j].Start })
	}
}
