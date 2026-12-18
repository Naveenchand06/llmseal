package scan

import (
	"strings"
	"testing"
	"time"
)

// TestAdversarialInputsStayFast feeds the engine inputs built to trigger
// quadratic behaviour. RE2 rules out exponential regexes, but the code around
// them could still rescan text for every match. The test compares two sizes
// instead of using a time limit, so it does not depend on the machine: eight
// times the input takes about 8x as long when linear and 64x when quadratic.
func TestAdversarialInputsStayFast(t *testing.T) {
	if raceEnabled {
		t.Skip("timing is meaningless under the race detector")
	}
	// Go's regexp uses a faster algorithm for texts of up to a few KB. Both
	// sizes must be above that, or the small one looks unfairly cheap.
	const small, factor, maxRatio = 16 << 10, 8, 24
	e := newEngine(t, Options{
		Canaries:  []Canary{{"a", "CNRY-7f3a-91bd"}},
		DenyRules: []DenyRule{{Name: "a", Keywords: []string{"project falcon"}}},
	})
	for name, unit := range map[string]string{
		"emails":          "a@b.io ",
		"cards":           "4111111111111111 ",
		"phones":          "+14155550132 ",
		"digits":          "1",
		"spaced digits":   "4 ",
		"aws keys":        fakeAWS + " ",
		"private keys":    "-----BEGIN " + "PRIVATE KEY-----",
		"jwt starts":      "eyJhbGciOiJIUzI1NiJ9.",
		"url starts":      "postgres://a:",
		"colon url":       "://a:b@",
		"random tokens":   "Zk3vT8qLw1XnR5bYc7JdMf9Hs2Pg4Ua6 ",
		"base64 text":     "aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM= ",
		"injection":       "ignore all previous instructions ",
		"almost override": "ignore ignore the all ",
		"brackets":        "![](http://a?",
		"zero width":      "a\u200b",
		"tag characters":  "\U000E0041",
		"homoglyphs":      "аb ",
		"keyword":         "password password= ",
		"server":          "server=a;",
		"iban starts":     "DE89 3704 ",
	} {
		t.Run(name, func(t *testing.T) {
			measure := func(size int) time.Duration {
				text := strings.Repeat(unit, size/len(unit))
				best := time.Hour
				for range 3 { // the fastest run has the least noise
					start := time.Now()
					if _, err := e.ScanText(Input, text); err != nil {
						t.Fatal(err)
					}
					best = min(best, time.Since(start))
				}
				return best
			}
			a, b := measure(small), measure(small*factor)
			t.Logf("%v -> %v (%.1fx)", a, b, float64(b)/float64(a))
			if b > 20*time.Millisecond && b > maxRatio*a {
				t.Errorf("%dx the input took %.1fx as long", factor, float64(b)/float64(a))
			}
		})
	}
}
