package scan

import (
	"strings"
	"testing"

	"github.com/naveenchand06/llmseal/internal/finding"
)

// Fake credentials are assembled at run time so that secret scanners (GitHub
// push protection, gitleaks) do not flag this repository.
var (
	fakeAWS       = "AKIA" + "Z7QX4MLN2RVT9KWB"
	fakeAWSTemp   = "ASIA" + "Q3TB8YHN5PLM2XCV"
	fakeGitHub    = "ghp" + "_" + "a8Kd03mZpQ7xWv2LsT9yRb6NcE4hUf1GjX5o"
	fakeGitHubPAT = "github" + "_pat_" + "11ABCDE0Y0aB3dE5fG7hJ9_kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9rS1tU3vW5xY7z"
	fakeOpenAI    = "sk" + "-proj-" + "Zk3vT8qLw1XnR5bYc7Jd_Mf9Hs2Pg4Ua6Ei0Ko"
	fakeOpenAIOld = "sk" + "-" + "R4nd0mT3stK3yV4lu3F0rUn1tT3st1ngPurp0s3s"
	fakeAnthropic = "sk" + "-ant-" + "api03-Qw7Er2Ty9Ui4Op1As6Df3Gh8Jk5Lz0Xc"
	fakeSlack     = "xoxb" + "-" + "290145873612-4820193746501-Hq7Wm2Xz9Lp4Rt6Yc1Vb8Nd3"
	fakeSlackHook = "https://hooks." + "slack.com/services/" + "T0G7K2M4X/B9Q1W3E5R/z8Xc6Vb4Nm2Lk0Jh9Gf7Ds5A"
	fakeJWT       = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + ".eyJzdWIiOiI0MiIsIm5hbWUiOiJUZXN0IFVzZXIifQ." + "kX9vQ2mT7wLs4RzB8nYc1HdJ6pGf3UeA5oKi0VtMxZq"
	fakePEM       = "-----BEGIN RSA " + "PRIVATE KEY-----\n" +
		strings.Repeat("MIIEpAIBAAKCAQEA7f3kQ9xLmZ2vB8nYcT5wRdJ6pGhUeA1oKi0VtMxZqS4r\n", 4) +
		"-----END RSA " + "PRIVATE KEY-----"
	fakeDBURL = "postgres://svc_app:" + "Tr0ub4dor-x9" + "@db.prod.internal:5432/orders"
)

func newEngine(t testing.TB, o Options) *Engine {
	t.Helper()
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func scanText(t testing.TB, e *Engine, dir Direction, text string) []finding.Finding {
	t.Helper()
	fs, err := e.ScanText(dir, text)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Start < 0 || f.End > len(text) || f.Start >= f.End {
			t.Fatalf("invalid span [%d,%d) for text of %d bytes: %+v", f.Start, f.End, len(text), f)
		}
	}
	return fs
}

func types(fs []finding.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Type)
	}
	return strings.Join(out, ",")
}

type scanCase struct {
	name  string
	text  string
	want  string // comma-separated types, "" for no finding
	match string // expected matched text, "" to skip
}

func runCases(t *testing.T, e *Engine, dir Direction, cases []scanCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := scanText(t, e, dir, c.text)
			if got := types(fs); got != c.want {
				t.Fatalf("got %q, want %q (%+v)", got, c.want, fs)
			}
			if c.match != "" {
				if got := c.text[fs[0].Start:fs[0].End]; got != c.match {
					t.Errorf("matched %q, want %q", got, c.match)
				}
			}
		})
	}
}
