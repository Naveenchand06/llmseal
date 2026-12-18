package scan

import (
	"fmt"
	"strings"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/textview"
)

// Canary is a unique string planted in a system prompt. It has no reason to
// appear in model output, so when it does the system prompt leaked.
type Canary struct {
	Name  string
	Value string
}

const minCanaryLen = 8

type canaryScanner struct{ canaries []Canary }

func newCanaryScanner(cs []Canary) (*canaryScanner, error) {
	s := &canaryScanner{}
	for _, c := range cs {
		n := alnumOnly(c.Value)
		if len(n.text) < minCanaryLen {
			return nil, fmt.Errorf("canary %q needs at least %d letters or digits", c.Name, minCanaryLen)
		}
		s.canaries = append(s.canaries, Canary{Name: c.Name, Value: n.text})
	}
	return s, nil
}

func (*canaryScanner) name() string { return finding.CategoryCanary }

// applies is true only for output: the canary is expected in the request.
func (s *canaryScanner) applies(dir Direction, _ Segment) bool {
	return dir == Output && len(s.canaries) > 0
}

// scan compares letters and digits only, ignoring case, so that a canary
// printed with extra spaces, dashes or different case is still recognised.
func (s *canaryScanner) scan(seg Segment, _ textview.View) []finding.Finding {
	var out []finding.Finding
	t := alnumOnly(seg.Text)
	for _, c := range s.canaries {
		for from := 0; ; {
			i := strings.Index(t.text[from:], c.Value)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(c.Value)
			out = append(out, finding.Finding{
				Type: "canary." + c.Name, Severity: finding.Critical,
				Start: t.offs[start], End: t.offs[end-1] + 1, Preview: maskAll(c.Value),
			})
			from = end
		}
	}
	return out
}

type alnumText struct {
	text string
	offs []int
}

func alnumOnly(s string) alnumText {
	b := make([]byte, 0, len(s))
	offs := make([]int, 0, len(s))
	for i := range len(s) {
		if c := s[i]; isAlnum(c) {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b = append(b, c)
			offs = append(offs, i)
		}
	}
	return alnumText{string(b), offs}
}
