package scan

import (
	"testing"

	"github.com/naveenchand06/llmseal/internal/finding"
)

func TestPII(t *testing.T) {
	e := newEngine(t, Options{CustomPII: []CustomPattern{{Name: "employee_id", Pattern: `\bEMP-[0-9]{6}\b`}}})
	runCases(t, e, Input, []scanCase{
		{"email", "mail jane.roe+news@corp.example.org now", "pii.email", "jane.roe+news@corp.example.org"},
		{"email in brackets", "<a@b.io>", "pii.email", "a@b.io"},
		{"email with zero width", "jane\u200b@corp.org", "pii.email", "jane\u200b@corp.org"},
		{"not email: no tld", "user@localhost", "", ""},
		{"not email: git remote", "git@github.com:acme/repo.git", "", ""},
		{"not email: package version", "react@18.2.0 and lodash@4.17.21", "", ""},
		{"not email: decorator", "@app.route('/x')", "", ""},

		{"phone us", "call 415-555-0132 today", "pii.phone", "415-555-0132"},
		{"phone us parens", "(415) 555-0132", "pii.phone", "(415) 555-0132"},
		{"phone intl uk", "+44 20 7946 0958", "pii.phone", "+44 20 7946 0958"},
		{"phone intl india", "+91 98765 43210", "pii.phone", "+91 98765 43210"},
		{"phone intl compact", "+14155550132", "pii.phone", "+14155550132"},
		{"phone with context word", "my phone number is 9876543210", "pii.phone", "9876543210"},
		{"not phone: bare digits", "order 9876543210 shipped", "", ""},
		{"not phone: date", "2024-01-15 10:30:00", "", ""},
		{"not phone: ip", "192.168.100.200", "", ""},
		{"not phone: version", "version 1.22.333.4444", "", ""},
		{"not phone: timestamp", "1718000000", "", ""},
		{"not phone: small sum", "x = a +1234", "", ""},
		{"not phone: area code starts with 1", "123-456-7890", "", ""},

		{"visa", "card 4111 1111 1111 1111 exp", "pii.credit_card", "4111 1111 1111 1111"},
		{"visa dashes", "4111-1111-1111-1111", "pii.credit_card", "4111-1111-1111-1111"},
		{"mastercard", "5555555555554444", "pii.credit_card", "5555555555554444"},
		{"mastercard 2-series", "2223003122003222", "pii.credit_card", "2223003122003222"},
		{"amex", "378282246310005", "pii.credit_card", "378282246310005"},
		{"not card: luhn fails", "4111 1111 1111 1112", "", ""},
		{"not card: unknown issuer", "9999999999999995", "", ""},
		{"not card: filler", "4444444444444444", "", ""},
		{"not email: url userinfo", "https://svc:t0ken@git.corp.org/x", "", ""},
		{"email after url path", "https://corp.org/u/jane@corp.org", "pii.email", "jane@corp.org"},
		{"not card: wrong amex length", "3782822463100050", "", ""},

		{"iban de", "IBAN DE89 3704 0044 0532 0130 00 thanks", "pii.iban", "DE89 3704 0044 0532 0130 00"},
		{"iban gb compact", "GB82WEST12345698765432", "pii.iban", "GB82WEST12345698765432"},
		{"iban followed by upper-case word", "DE89 3704 0044 0532 0130 00 PLEASE", "pii.iban", "DE89 3704 0044 0532 0130 00"},
		{"not iban: checksum", "DE88 3704 0044 0532 0130 00", "", ""},
		{"not iban: country", "ZZ89 3704 0044 0532 0130 00", "", ""},
		{"not iban: too short", "DE89 3704 0044", "", ""},

		{"custom id", "badge EMP-004211", "pii.employee_id", "EMP-004211"},
		{"not custom id", "badge EMP-42", "", ""},
	})
}

func TestLuhnAndMod97(t *testing.T) {
	for s, want := range map[string]bool{"79927398713": true, "79927398710": false, "0": true, "": false} {
		if luhn(s) != want {
			t.Errorf("luhn(%q) != %v", s, want)
		}
	}
	if ibanMod97("GB82WEST12345698765432") != 1 || ibanMod97("GB83WEST12345698765432") == 1 {
		t.Error("mod 97 wrong")
	}
}

func TestPIIPreviews(t *testing.T) {
	e := newEngine(t, Options{})
	for text, want := range map[string]string{
		"jane.roe@corp.org":           "j****@****.org",
		"4111 1111 1111 1111":         "****1111",
		"415-555-0132":                "****32",
		"DE89 3704 0044 0532 0130 00": "DE****(27 chars)",
	} {
		if fs := scanText(t, e, Input, text); len(fs) != 1 || fs[0].Preview != want {
			t.Errorf("got %+v, want preview %q", fs, want)
		}
	}
}

func TestBadCustomPatterns(t *testing.T) {
	for _, o := range []Options{
		{CustomPII: []CustomPattern{{Name: "x", Pattern: "("}}},
		{CustomPII: []CustomPattern{{Name: "x", Pattern: "a*"}}},
		{DenyRules: []DenyRule{{Name: "x", Pattern: "("}}},
		{DenyRules: []DenyRule{{Name: "x", Pattern: "a*"}}},
		{DenyRules: []DenyRule{{Name: "x"}}},
		{DenyRules: []DenyRule{{Name: "x", Keywords: []string{" "}}}},
		{Canaries: []Canary{{Name: "x", Value: "ab-cd"}}},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("no error for %+v", o)
		}
	}
}

func TestDenyRules(t *testing.T) {
	e := newEngine(t, Options{DenyRules: []DenyRule{
		{Name: "codename", Keywords: []string{"Project Falcon", "C++"}, Severity: finding.Critical},
		{Name: "ticket", Pattern: `\bSEC-[0-9]+\b`},
	}})
	runCases(t, e, Input, []scanCase{
		{"keyword", "about project  FALCON please", "deny.codename", "project  FALCON"},
		{"keyword with symbols", "I like C++ a lot", "deny.codename", "C++"},
		{"pattern", "see SEC-12", "deny.ticket", "SEC-12"},
		{"whole word only", "projects falconry", "", ""},
	})
}
