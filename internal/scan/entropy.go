package scan

import (
	"encoding/base64"
	"encoding/hex"
	"math"
	"regexp"
	"strings"
	"unicode/utf8"
)

// DefaultEntropyThreshold is the Shannon entropy, in bits per character, above
// which an unknown token with no nearby keyword is treated as a secret.
// Random base64 of 32+ characters scores about 4.5-5.5, English words and
// identifiers about 3-4, and hexadecimal can never exceed 4.0.
const DefaultEntropyThreshold = 4.3

const (
	entropyMinLen     = 32  // minimum length without a keyword
	entropyMaxLen     = 512 // longer runs are file blobs, not keys
	contextMinLen     = 12  // minimum length next to "api_key=", "token:", ...
	contextThreshold  = 3.0
	contextLookBehind = 48
)

var (
	// A keyword followed by an assignment, immediately before the token.
	contextRe = regexp.MustCompile(`(?i)(?:api[_\- ]?key|access[_\- ]?key|secret|token|passw(?:or)?d|pwd|credentials?|private[_\- ]?key|client[_\- ]?secret|auth(?:orization)?|bearer|basic)[a-z0-9_\-]{0,20}["'` + "`" + `]?\s{0,3}(?:[:=]|=>|\bis\b|\s)\s{0,3}(?:bearer\s|basic\s)?["'` + "`" + `]?$`)
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	digestRe  = regexp.MustCompile(`(?i)(?:sha-?(?:1|224|256|384|512)|md5|integrity|checksum|digest|commit)["']?\s{0,2}[-:=@ ]\s{0,2}["']?$`)
)

// tokens returns the spans of runs of 12 or more base64/identifier characters,
// with up to two '=' of padding: [A-Za-z0-9+/_-]{12,}={0,2}. Written by hand
// because it runs over every byte of every text.
func tokens(s string) [][2]int {
	var out [][2]int
	for i := 0; i < len(s); {
		start := i
		for i < len(s) && isTokenByte(s[i]) {
			i++
		}
		if i-start < 12 {
			i++
			continue
		}
		for pad := 0; pad < 2 && i < len(s) && s[i] == '='; pad++ {
			i++
		}
		out = append(out, [2]int{start, i})
	}
	return out
}

func isTokenByte(b byte) bool {
	return isAlnum(b) || b == '+' || b == '/' || b == '_' || b == '-'
}

// shannon returns the entropy of s in bits per byte.
func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

type charClasses struct{ lower, upper, digit, sep int }

func classify(s string) (c charClasses) {
	for i := range len(s) {
		switch b := s[i]; {
		case b >= 'a' && b <= 'z':
			c.lower++
		case b >= 'A' && b <= 'Z':
			c.upper++
		case b >= '0' && b <= '9':
			c.digit++
		default:
			c.sep++
		}
	}
	return c
}

// looksRandom decides whether token is a likely secret. before is the text
// just in front of it.
func looksRandom(token, before string, threshold float64) bool {
	trimmed := strings.TrimRight(token, "=")
	c := classify(trimmed)
	if c.digit == 0 {
		// Identifiers and long words have no digits. A random 32-character
		// base62 token without a digit has a probability of about 0.3%.
		return false
	}
	if len(trimmed) > entropyMaxLen || uuidRe.MatchString(trimmed) || digestRe.MatchString(before) {
		return false
	}
	if contextRe.MatchString(before) {
		return len(trimmed) >= contextMinLen && c.lower+c.upper > 0 &&
			!looksLikeWords(trimmed) && shannon(trimmed) >= contextThreshold
	}
	if len(trimmed) < entropyMinLen || c.lower == 0 || c.upper == 0 {
		return false
	}
	if hexRe.MatchString(trimmed) || looksLikeWords(trimmed) {
		return false
	}
	if _, ok := decodeText(token); ok {
		return false // encoded readable text; its content is scanned separately
	}
	return shannon(trimmed) >= threshold
}

// looksLikeWords reports whether the token is mostly dictionary-like parts
// joined by separators, such as a file path, slug or snake_case identifier.
func looksLikeWords(s string) bool {
	parts := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune("/_-+", r) })
	if len(parts) < 2 {
		return false
	}
	wordy := 0
	for _, p := range parts {
		c := classify(p)
		// "handlers", "Config", "v2" and "2024" are wordy; "aB3xQ9" is not.
		if c.digit == 0 || c.lower+c.upper == 0 || len(p) <= 3 {
			wordy += len(p)
		}
	}
	return float64(wordy) >= 0.7*float64(len(s)-len(parts)+1)
}

// decodeText decodes s as base64 or hex and returns the result when it is
// readable text.
func decodeText(s string) (string, bool) {
	trimmed := strings.TrimRight(s, "=")
	if len(trimmed) < 16 {
		return "", false
	}
	if len(trimmed)%2 == 0 && hexRe.MatchString(trimmed) {
		if b, err := hex.DecodeString(trimmed); err == nil && readable(b) {
			return string(b), true
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil && readable(b) {
			return string(b), true
		}
	}
	return "", false
}

func readable(b []byte) bool {
	if len(b) < 8 || !utf8.Valid(b) {
		return false
	}
	ok := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\t' || c == '\r' {
			ok++
		}
	}
	return float64(ok) >= 0.9*float64(len(b))
}
