package scan

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/textview"
)

// secretRule is one known secret format.
type secretRule struct {
	typ      string
	severity finding.Severity
	// hints are literal substrings. The regex only runs when one is present,
	// which keeps the common case (no secret) fast.
	hints []string
	re    *regexp.Regexp
	// valid rejects look-alikes after the regex matched. m holds the submatches.
	valid func(m []string) bool
	// preview returns the masked preview.
	preview func(m string) string
}

const privateKeyType = "secret.private_key"

var secretRules = []secretRule{
	{
		// 4-letter key-type prefix followed by 16 upper-case characters.
		typ: "secret.aws_access_key", severity: finding.Critical,
		hints:   []string{"AKIA", "ASIA", "ABIA", "ACCA"},
		re:      regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b`),
		valid:   func(m []string) bool { return !strings.HasSuffix(m[0], "EXAMPLE") && hasDigit(m[0]) },
		preview: func(m string) string { return maskPrefix(m[:4], m) },
	},
	{
		typ: "secret.github_token", severity: finding.Critical,
		hints:   []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		re:      regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b`),
		valid:   func(m []string) bool { return distinct(m[0][4:]) >= 10 },
		preview: func(m string) string { return maskPrefix(m[:strings.LastIndexByte(m[:11], '_')+1], m) },
	},
	{
		typ: "secret.anthropic_key", severity: finding.Critical,
		hints:   []string{"sk-ant-"},
		re:      regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,255}`),
		valid:   func(m []string) bool { return keyBody(m[0][7:]) },
		preview: func(m string) string { return maskPrefix("sk-ant-", m) },
	},
	{
		// OpenAI and the many providers that copied the "sk-" format.
		typ: "secret.openai_key", severity: finding.Critical,
		hints:   []string{"sk-"},
		re:      regexp.MustCompile(`\bsk-(?:(?:proj|svcacct|admin|or-v1|None)-[A-Za-z0-9_\-]{20,255}|[A-Za-z0-9]{20,255})`),
		valid:   func(m []string) bool { return keyBody(m[0][3:]) },
		preview: func(m string) string { return maskPrefix("sk-", m) },
	},
	{
		typ: "secret.slack_token", severity: finding.Critical,
		hints:   []string{"xox", "xapp-", "hooks.slack.com/"},
		re:      regexp.MustCompile(`\b(?:xox[abeoprs]-[A-Za-z0-9\-]{10,255}|xapp-[0-9]-[A-Za-z0-9\-]{20,255}|hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/]{20,128})`),
		valid:   func(m []string) bool { return hasDigit(m[0]) && distinct(m[0]) >= 10 },
		preview: func(m string) string { return maskPrefix(m[:4], m) },
	},
	{
		// The whole block. Without an END marker everything up to the end of the
		// text is treated as key material.
		typ: privateKeyType, severity: finding.Critical,
		hints:   []string{"PRIVATE KEY"},
		re:      regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----|\z)`),
		valid:   func(m []string) bool { return hasKeyMaterial(m[0]) },
		preview: func(m string) string { return maskPrefix("-----BEGIN PRIVATE KEY-----", m) },
	},
	{
		typ: "secret.jwt", severity: finding.High,
		hints:   []string{"eyJ"},
		re:      regexp.MustCompile(`\b(eyJ[A-Za-z0-9_\-]{8,})\.(eyJ[A-Za-z0-9_\-]{4,})\.([A-Za-z0-9_\-]{16,})`),
		valid:   func(m []string) bool { return isJWTHeader(m[1]) },
		preview: func(m string) string { return maskPrefix("eyJ", m) },
	},
	{
		// scheme://user:password@host
		typ: "secret.db_connection_string", severity: finding.Critical,
		hints:   []string{"://"},
		re:      regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb)(?:\+[a-z0-9]{2,12})?)://([^\s:@/"'<>` + "`" + `]{0,128}):([^\s/"'` + "`" + `]{1,256})@([^\s/:"'<>,;` + "`" + `]{1,253})[^\s"'<>,;` + "`" + `)\]}]{0,512}`),
		valid:   func(m []string) bool { return !placeholderPassword(m[3], m[4]) },
		preview: func(m string) string { return maskPrefix(strings.ToLower(m[:strings.Index(m, "://")+3]), m) },
	},
	{
		// ADO.NET / JDBC style: Server=...;Password=...;
		typ: "secret.db_connection_string", severity: finding.Critical,
		hints:   []string{"assword=", "ASSWORD=", "wd=", "WD="},
		re:      regexp.MustCompile(`(?i)\b(?:server|host|data source)=([^;\s]{1,253});[^\n]{0,256}?\b(?:password|pwd)=([^;\s"']{4,128})`),
		valid:   func(m []string) bool { return !placeholderPassword(m[2], m[1]) },
		preview: maskAll,
	},
	{
		typ: "secret.llmseal_key", severity: finding.Critical,
		hints:   []string{"lseal_"},
		re:      regexp.MustCompile(`\blseal_[a-z0-9\-]{1,32}_[A-Za-z0-9]{43}\b`),
		preview: func(m string) string { return maskPrefix("lseal_", m) },
	},
}

// SecretTypes lists every type the secret scanner can return.
func SecretTypes() []string {
	out := []string{highEntropyType}
	seen := map[string]bool{}
	for _, r := range secretRules {
		if !seen[r.typ] {
			seen[r.typ] = true
			out = append(out, r.typ)
		}
	}
	return out
}

const highEntropyType = "secret.high_entropy"

type secretScanner struct{ entropyThreshold float64 }

func (*secretScanner) name() string                    { return finding.CategorySecret }
func (*secretScanner) applies(Direction, Segment) bool { return true }

func (s *secretScanner) scan(seg Segment, v textview.View) []finding.Finding {
	found := spanSet{matchSecrets(v.Text)}
	var random []finding.Finding
	for _, loc := range tokens(v.Text) {
		if found.overlaps(loc[0], loc[1]) {
			continue
		}
		token := v.Text[loc[0]:loc[1]]
		// A secret hidden behind one layer of base64 or hex.
		if decoded, ok := decodeText(token); ok {
			if inner := matchSecrets(decoded); len(inner) > 0 {
				f := inner[0]
				f.Start, f.End = loc[0], loc[1]
				f.Preview = "encoded " + f.Preview
				random = append(random, f)
				continue
			}
		}
		if !seg.Opaque && looksRandom(token, v.Text[max(0, loc[0]-contextLookBehind):loc[0]], s.entropyThreshold) {
			random = append(random, finding.Finding{
				Type: highEntropyType, Severity: finding.Medium,
				Start: loc[0], End: loc[1], Preview: maskAll(token),
			})
		}
	}
	found.add(random)
	return mapSpans(found.spans, v)
}

// matchSecrets runs the known formats over text. Offsets are relative to text.
func matchSecrets(text string) []finding.Finding {
	var out spanSet
	for i := range secretRules {
		r := &secretRules[i]
		if !containsAny(text, r.hints) {
			continue
		}
		var matches []finding.Finding
		for _, loc := range r.re.FindAllStringSubmatchIndex(text, -1) {
			m := submatches(text, loc)
			if r.valid != nil && !r.valid(m) {
				continue
			}
			matches = append(matches, finding.Finding{
				Type: r.typ, Severity: r.severity,
				Start: loc[0], End: loc[1], Preview: r.preview(m[0]),
			})
		}
		out.add(matches) // drops overlaps: sk-ant-... also matches the sk- rule
	}
	return out.spans
}

func submatches(text string, loc []int) []string {
	m := make([]string, len(loc)/2)
	for i := range m {
		if loc[2*i] >= 0 {
			m[i] = text[loc[2*i]:loc[2*i+1]]
		}
	}
	return m
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

// distinct counts distinct bytes. It rejects fillers such as "ghp_xxxxxxxx".
func distinct(s string) int {
	var seen [256]bool
	n := 0
	for i := range len(s) {
		if !seen[s[i]] {
			seen[s[i]] = true
			n++
		}
	}
	return n
}

// keyBody rejects slugs ("sk-proj-my-project-name") and fillers ("sk-xxxxxxx").
func keyBody(s string) bool {
	return hasDigit(s) && distinct(s) >= 10 && !looksLikeWords(s)
}

// hasKeyMaterial reports whether a long base64 run follows directly after the
// BEGIN line (encrypted keys have two short header lines first). Text that only
// mentions the BEGIN line is not a finding, whatever comes later.
func hasKeyMaterial(block string) bool {
	_, body, ok := strings.Cut(block[11:], "-----")
	if !ok {
		return false
	}
	body = body[:min(len(body), 160)]
	best, run := 0, 0
	for i := range len(body) {
		b := body[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '+' || b == '/' || b == '=' {
			run++
			best = max(best, run)
		} else {
			run = 0
		}
	}
	return best >= 24
}

func isJWTHeader(s string) bool {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	var h struct {
		Alg string `json:"alg"`
	}
	return json.Unmarshal(b, &h) == nil && h.Alg != ""
}

// placeholderPassword recognises documentation examples. Template markers are
// always placeholders; generic words only together with a documentation host,
// because "password" is also a common real password.
func placeholderPassword(pw, host string) bool {
	if strings.ContainsAny(pw, "<>{}$") && (strings.HasPrefix(pw, "<") || strings.HasPrefix(pw, "$") || strings.HasPrefix(pw, "{")) {
		return true
	}
	if strings.Trim(pw, "*") == "" || strings.Trim(strings.ToLower(pw), "x") == "" {
		return true
	}
	switch strings.ToLower(pw) {
	case "password", "passwd", "pass", "pwd", "secret", "your_password", "yourpassword", "mypassword":
	default:
		return false
	}
	h := strings.ToLower(host)
	return h == "localhost" || h == "127.0.0.1" || h == "host" || h == "hostname" || h == "db" ||
		h == "example.com" || strings.HasSuffix(h, ".example.com")
}
