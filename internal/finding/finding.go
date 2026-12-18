// Package finding defines the result type shared by every scanner.
package finding

import "strings"

// Categories. A finding type is always "<category>.<name>".
const (
	CategorySecret    = "secret"
	CategoryPII       = "pii"
	CategoryInjection = "injection"
	CategoryCanary    = "canary"
	CategoryDeny      = "deny"
)

// Severity ranks how serious a finding is.
type Severity int

// Severities, lowest first so they can be compared with < and >.
const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

// String returns the lower-case severity name.
func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	default:
		return "unknown"
	}
}

// ParseSeverity converts a config string to a Severity.
func ParseSeverity(s string) (Severity, bool) {
	for _, v := range []Severity{Low, Medium, High, Critical} {
		if v.String() == s {
			return v, true
		}
	}
	return 0, false
}

// Finding is one detection. It deliberately has no field for the raw matched
// text: only offsets (used for redaction) and a masked preview ever leave a
// scanner, so a finding is always safe to log.
type Finding struct {
	Type     string   // e.g. "secret.aws_access_key"
	Severity Severity //
	Location string   // e.g. "messages[2].content"
	Segment  int      // index of the scanned segment, used to apply redactions
	Start    int      // byte offset of the match in the scanned text
	End      int      // byte offset just past the match
	Preview  string   // masked preview, safe to log
	Score    int      // 0-100, only set by the injection scanner
}

// Category returns the part of Type before the first dot.
func (f Finding) Category() string {
	c, _, _ := strings.Cut(f.Type, ".")
	return c
}

// Placeholder is the text that replaces the match when it is redacted.
func (f Finding) Placeholder() string {
	_, name, ok := strings.Cut(f.Type, ".")
	if !ok {
		name = f.Type
	}
	return "[REDACTED:" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "]"
}
