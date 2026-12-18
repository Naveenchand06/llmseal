package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/textview"
)

// CustomPattern is a user-defined PII pattern, e.g. an employee ID.
type CustomPattern struct {
	Name     string
	Pattern  string
	Severity finding.Severity
}

type compiledPattern struct {
	typ      string
	severity finding.Severity
	re       *regexp.Regexp
}

type piiScanner struct{ custom []compiledPattern }

func newPIIScanner(custom []CustomPattern) (*piiScanner, error) {
	p := &piiScanner{}
	for _, c := range custom {
		re, err := regexp.Compile(c.Pattern)
		if err != nil {
			return nil, fmt.Errorf("custom PII pattern %q: %w", c.Name, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("custom PII pattern %q matches the empty string", c.Name)
		}
		p.custom = append(p.custom, compiledPattern{"pii." + c.Name, defaultSeverity(c.Severity, finding.Medium), re})
	}
	return p, nil
}

func defaultSeverity(s, def finding.Severity) finding.Severity {
	if s == 0 {
		return def
	}
	return s
}

var (
	emailRe = regexp.MustCompile(`\b[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24}\b`)
	cardRe  = regexp.MustCompile(`\b[2-6][0-9](?:[ \-]?[0-9]){11,17}\b`)
	ibanRe  = regexp.MustCompile(`\b[A-Za-z]{2}[0-9]{2} ?[A-Za-z0-9]{4}`)
	// International numbers with a leading +.
	phoneIntlRe = regexp.MustCompile(`\+[1-9][0-9]{0,2}[ .\-]?(?:\([0-9]{1,4}\)[ .\-]?)?[0-9]{1,5}(?:[ .\-]?[0-9]{2,5}){1,4}\b`)
	// North American format with separators: (415) 555-0132, 415-555-0132.
	phoneNANPRe = regexp.MustCompile(`(?:\([2-9][0-9]{2}\) ?|\b[2-9][0-9]{2}[.\- ])[2-9][0-9]{2}[.\- ][0-9]{4}\b`)
	// Bare digits, accepted only right after a word such as "phone" or "call".
	phoneContextRe = regexp.MustCompile(`(?i)\b(?:phone|mobile|cell|tel|telephone|whatsapp|call(?: me)?(?: at| on)?|contact number)(?: number| no\.?)?(?: is)?[ :#=]{1,3}([0-9][0-9 .\-]{7,14}[0-9])\b`)
)

// PIITypes lists the built-in PII types.
func PIITypes() []string {
	return []string{"pii.email", "pii.phone", "pii.credit_card", "pii.iban"}
}

func (*piiScanner) name() string                    { return finding.CategoryPII }
func (*piiScanner) applies(Direction, Segment) bool { return true }

func (p *piiScanner) scan(_ Segment, v textview.View) []finding.Finding {
	t := v.Text
	var out spanSet
	var batch []finding.Finding
	add := func(typ string, sev finding.Severity, start, end int, preview string) {
		batch = append(batch, finding.Finding{Type: typ, Severity: sev, Start: start, End: end, Preview: preview})
	}
	// next ends the matches of one pattern; earlier patterns win overlaps.
	next := func() { out.add(batch); batch = batch[:0] }
	// Custom patterns first: the operator's own rules win over the built-ins.
	for _, c := range p.custom {
		for _, loc := range c.re.FindAllStringIndex(t, -1) {
			if loc[0] < loc[1] {
				add(c.typ, c.severity, loc[0], loc[1], maskAll(t[loc[0]:loc[1]]))
			}
		}
		next()
	}
	if strings.IndexByte(t, '@') >= 0 {
		for _, loc := range emailRe.FindAllStringIndex(t, -1) {
			m := t[loc[0]:loc[1]]
			if strings.HasPrefix(m, "git@") || inURLUserinfo(t, loc[0]) {
				continue // SSH remote or scheme://user:password@host, not a person
			}
			add("pii.email", finding.Medium, loc[0], loc[1], maskEmail(m))
		}
		next()
	}
	if !strings.ContainsAny(t, "0123456789") {
		return mapSpans(out.spans, v)
	}
	// Numbers with a checksum come before phones, the loosest pattern.
	for _, loc := range cardRe.FindAllStringIndex(t, -1) {
		m := t[loc[0]:loc[1]]
		if d := digits(m); validCard(d) && !partOfLargerNumber(t, loc[0], loc[1]) {
			add("pii.credit_card", finding.High, loc[0], loc[1], maskTail(d, 4))
		}
	}
	next()
	for _, loc := range ibanRe.FindAllStringIndex(t, -1) {
		if end, ok := ibanEnd(t, loc[0]); ok {
			add("pii.iban", finding.High, loc[0], end, maskPrefix(strings.ToUpper(t[loc[0]:loc[0]+2]), t[loc[0]:end]))
		}
	}
	next()
	if !hasDigitRun(t, 8) { // no phone number has fewer digits
		next()
		return mapSpans(out.spans, v)
	}
	for _, loc := range phoneIntlRe.FindAllStringIndex(t, -1) {
		if n := len(digits(t[loc[0]:loc[1]])); n >= 8 && n <= 15 && !partOfLargerNumber(t, loc[0], loc[1]) {
			add("pii.phone", finding.Medium, loc[0], loc[1], maskTail(digits(t[loc[0]:loc[1]]), 2))
		}
	}
	next()
	for _, loc := range phoneNANPRe.FindAllStringIndex(t, -1) {
		if !partOfLargerNumber(t, loc[0], loc[1]) {
			add("pii.phone", finding.Medium, loc[0], loc[1], maskTail(digits(t[loc[0]:loc[1]]), 2))
		}
	}
	next()
	for _, loc := range phoneContextRe.FindAllStringSubmatchIndex(t, -1) {
		if n := len(digits(t[loc[2]:loc[3]])); n >= 9 && n <= 15 {
			add("pii.phone", finding.Medium, loc[2], loc[3], maskTail(digits(t[loc[2]:loc[3]]), 2))
		}
	}
	next()
	return mapSpans(out.spans, v)
}

// inURLUserinfo reports whether start is inside the user:password part of a
// URL. Without this check the preview of the "email" would show the first
// letter of the password.
func inURLUserinfo(t string, start int) bool {
	if start == 0 || t[start-1] != ':' && t[start-1] != '/' {
		return false
	}
	run := t[max(0, start-256):start]
	if i := strings.LastIndexAny(run, " \t\r\n\"'<>"); i >= 0 {
		run = run[i+1:]
	}
	i := strings.LastIndex(run, "://")
	return i >= 0 && !strings.Contains(run[i+3:], "/")
}

func mapSpans(fs []finding.Finding, v textview.View) []finding.Finding {
	for i := range fs {
		fs[i].Start, fs[i].End = v.Span(fs[i].Start, fs[i].End)
	}
	return fs
}

// hasDigitRun reports whether t has n digits in a row, where single digits may
// be separated by up to three non-digit characters, as in "(415) 555-0132". It
// saves running the phone patterns on ordinary prose.
func hasDigitRun(t string, n int) bool {
	count, gap := 0, 0
	for i := range len(t) {
		if t[i] >= '0' && t[i] <= '9' {
			count++
			gap = 0
			if count >= n {
				return true
			}
		} else if gap++; gap > 3 {
			count = 0
		}
	}
	return false
}

// partOfLargerNumber reports whether the match touches more digits through a
// '.', '-' or '/', as in 1.415-555-0132.7 or a long serial number.
func partOfLargerNumber(t string, start, end int) bool {
	isDigit := func(i int) bool { return i >= 0 && i < len(t) && t[i] >= '0' && t[i] <= '9' }
	isSep := func(i int) bool { return i >= 0 && i < len(t) && strings.IndexByte(".-/_", t[i]) >= 0 }
	return isSep(start-1) && isDigit(start-2) || isSep(end) && isDigit(end+1)
}

func digits(s string) string {
	b := make([]byte, 0, len(s))
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			b = append(b, s[i])
		}
	}
	return string(b)
}

// validCard checks length, issuer prefix and the Luhn checksum.
func validCard(d string) bool {
	if distinct(d) < 2 { // 0000 0000 0000 0000 and similar fillers
		return false
	}
	n := len(d)
	ok := false
	switch p2, p4 := atoi(d[:2]), atoi(d[:4]); {
	case d[0] == '4': // Visa
		ok = n == 13 || n == 16 || n == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		ok = n == 16
	case p2 == 34 || p2 == 37: // American Express
		ok = n == 15
	case p2 == 36 || p2 == 38 || p2 == 30: // Diners Club
		ok = n == 14
	case p2 == 35: // JCB
		ok = n == 16
	case p2 == 60, p2 == 62, p2 == 64, p2 == 65, p2 == 81, p2 == 82: // Discover, UnionPay, RuPay
		ok = n >= 16 && n <= 19
	}
	return ok && luhn(d)
}

func atoi(s string) int {
	n := 0
	for i := range len(s) {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// luhn implements the Luhn checksum over a string of digits: from the right,
// double every second digit (subtracting 9 when the result has two digits) and
// require the sum to be a multiple of 10.
func luhn(d string) bool {
	sum := 0
	for i := range len(d) {
		v := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return len(d) > 0 && sum%10 == 0
}

// ibanLengths is the fixed IBAN length per country.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
	"BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
	"ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
	"HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
	"LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22,
	"MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25,
	"QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25,
	"SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}

// ibanEnd walks from start, collecting exactly the number of characters the
// country uses (single spaces allowed), and verifies the checksum.
func ibanEnd(t string, start int) (int, bool) {
	want, ok := ibanLengths[strings.ToUpper(t[start:start+2])]
	if !ok {
		return 0, false
	}
	compact := make([]byte, 0, want)
	i := start
	for ; i < len(t) && len(compact) < want; i++ {
		switch c := t[i]; {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z':
			compact = append(compact, c)
		case c >= 'a' && c <= 'z':
			compact = append(compact, c-'a'+'A')
		case c == ' ' && t[i-1] != ' ':
		default:
			return 0, false
		}
	}
	if len(compact) < want || i < len(t) && isAlnum(t[i]) {
		return 0, false
	}
	return i, ibanMod97(string(compact)) == 1
}

// ibanMod97 moves the first four characters to the end, replaces letters with
// numbers (A=10 ... Z=35) and returns the value modulo 97. Valid IBANs give 1.
func ibanMod97(s string) int {
	r := 0
	for i := range len(s) {
		c := s[(i+4)%len(s)]
		if c >= 'A' {
			r = (r*100 + int(c-'A') + 10) % 97
		} else {
			r = (r*10 + int(c-'0')) % 97
		}
	}
	return r
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}
