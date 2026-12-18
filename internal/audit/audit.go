// Package audit defines the per-request audit event, writes it as JSON lines
// and keeps a bounded in-memory history for the UI.
//
// Events carry no prompt or response text. The only content-derived strings
// are the masked previews produced by the scanners.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/naveenchand06/llmseal/internal/policy"
	"github.com/naveenchand06/llmseal/internal/scan"
)

// Outcomes of a request.
const (
	ActionAllow    = "allow"    // forwarded unchanged (findings may be logged)
	ActionRedact   = "redact"   // forwarded with replacements
	ActionBlock    = "block"    // stopped by the policy
	ActionRejected = "rejected" // refused before scanning: auth, limits, bad request
	ActionError    = "error"    // upstream or internal failure
)

// MaxFindingsPerEvent bounds the size of one event.
const MaxFindingsPerEvent = 50

// Event is one audit record.
type Event struct {
	Time             time.Time `json:"time"`
	Event            string    `json:"event"`
	RequestID        string    `json:"request_id"`
	Tenant           string    `json:"tenant,omitempty"`
	Method           string    `json:"method"`
	Path             string    `json:"path"`
	Model            string    `json:"model,omitempty"`
	Upstream         string    `json:"upstream,omitempty"`
	Stream           bool      `json:"stream"`
	Mode             string    `json:"mode"`
	Status           int       `json:"status"`
	Action           string    `json:"action"`
	WouldAction      string    `json:"would_action,omitempty"` // monitor mode only
	Reason           string    `json:"reason,omitempty"`       // error code sent to the client
	PromptTokens     int64     `json:"prompt_tokens"`
	CompletionTokens int64     `json:"completion_tokens"`
	TokensEstimated  bool      `json:"tokens_estimated,omitempty"`
	LatencyMS        float64   `json:"latency_ms"`
	UpstreamMS       float64   `json:"upstream_ms"`
	OverheadMS       float64   `json:"overhead_ms"`
	Findings         []Finding `json:"findings"`
	FindingsDropped  int       `json:"findings_dropped,omitempty"`
}

// Finding is the logged form of a finding.
type Finding struct {
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	Direction string `json:"direction"`
	Location  string `json:"location"`
	Preview   string `json:"preview"`
	Score     int    `json:"score,omitempty"`
	Action    string `json:"action"` // the action the policy chose for it
	Rule      string `json:"rule"`
}

// AddFindings appends findings up to MaxFindingsPerEvent.
func (e *Event) AddFindings(dir scan.Direction, fs []policy.Applied) {
	for _, f := range fs {
		if len(e.Findings) >= MaxFindingsPerEvent {
			e.FindingsDropped++
			continue
		}
		e.Findings = append(e.Findings, Finding{
			Type: f.Type, Severity: f.Severity.String(), Direction: dir.String(), Location: f.Location,
			Preview: f.Preview, Score: f.Score, Action: f.Action.String(), Rule: f.Rule,
		})
	}
}

// Sink receives finished events.
type Sink interface{ Record(e *Event) }

// Logger writes events as JSON lines.
type Logger struct {
	mu  sync.Mutex
	enc *json.Encoder
}

// NewLogger returns a Logger that writes to w.
func NewLogger(w io.Writer) *Logger {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &Logger{enc: enc}
}

// Record writes one line.
func (l *Logger) Record(e *Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = l.enc.Encode(e) // nowhere to report a failing stdout
}
