package scan

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/textview"
)

// DenyRule is a custom rule: case-insensitive whole-word keywords, a regex, or
// both.
type DenyRule struct {
	Name     string
	Keywords []string
	Pattern  string
	Severity finding.Severity
}

type denyScanner struct{ rules []compiledPattern }

func newDenyScanner(rules []DenyRule) (*denyScanner, error) {
	d := &denyScanner{}
	for _, r := range rules {
		var alts []string
		for _, k := range r.Keywords {
			k = strings.TrimSpace(k)
			if k == "" {
				return nil, fmt.Errorf("deny rule %q has an empty keyword", r.Name)
			}
			alts = append(alts, keywordPattern(k))
		}
		if r.Pattern != "" {
			alts = append(alts, "(?:"+r.Pattern+")")
		}
		if len(alts) == 0 {
			return nil, fmt.Errorf("deny rule %q needs keywords or a pattern", r.Name)
		}
		re, err := regexp.Compile(strings.Join(alts, "|"))
		if err != nil {
			return nil, fmt.Errorf("deny rule %q: %w", r.Name, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("deny rule %q matches the empty string", r.Name)
		}
		d.rules = append(d.rules, compiledPattern{"deny." + r.Name, defaultSeverity(r.Severity, finding.High), re})
	}
	return d, nil
}

// keywordPattern matches k as a whole word, in any case, with flexible spacing.
func keywordPattern(k string) string {
	fields := strings.Fields(k)
	for i := range fields {
		fields[i] = regexp.QuoteMeta(fields[i])
	}
	p := strings.Join(fields, `\s+`)
	// \b only works next to ASCII word characters.
	if first, _ := utf8.DecodeRuneInString(k); first < 0x80 && (unicode.IsLetter(first) || unicode.IsDigit(first)) {
		p = `\b` + p
	}
	if last, _ := utf8.DecodeLastRuneInString(k); last < 0x80 && (unicode.IsLetter(last) || unicode.IsDigit(last)) {
		p += `\b`
	}
	return "(?i:" + p + ")"
}

func (*denyScanner) name() string                      { return finding.CategoryDeny }
func (d *denyScanner) applies(Direction, Segment) bool { return len(d.rules) > 0 }

func (d *denyScanner) scan(_ Segment, v textview.View) []finding.Finding {
	var out []finding.Finding
	for _, r := range d.rules {
		for _, loc := range r.re.FindAllStringIndex(v.Text, -1) {
			if loc[0] == loc[1] {
				continue
			}
			out = append(out, finding.Finding{
				Type: r.typ, Severity: r.severity,
				Start: loc[0], End: loc[1], Preview: maskAll(v.Text[loc[0]:loc[1]]),
			})
		}
	}
	return mapSpans(out, v)
}
