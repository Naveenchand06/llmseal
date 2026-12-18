package scan

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

func TestSecretsDetected(t *testing.T) {
	runCases(t, newEngine(t, Options{}), Input, []scanCase{
		{"aws key", "key is " + fakeAWS + " ok", "secret.aws_access_key", fakeAWS},
		{"aws temporary key", fakeAWSTemp, "secret.aws_access_key", fakeAWSTemp},
		{"aws key in json", `{"id":"` + fakeAWS + `"}`, "secret.aws_access_key", fakeAWS},
		{"github classic", "token " + fakeGitHub + ".", "secret.github_token", fakeGitHub},
		{"github fine grained", fakeGitHubPAT, "secret.github_token", fakeGitHubPAT},
		{"openai project key", "export OPENAI_API_KEY=" + fakeOpenAI, "secret.openai_key", fakeOpenAI},
		{"openai legacy key", "use " + fakeOpenAIOld, "secret.openai_key", fakeOpenAIOld},
		{"anthropic key", fakeAnthropic, "secret.anthropic_key", fakeAnthropic},
		{"slack bot token", "SLACK=" + fakeSlack, "secret.slack_token", fakeSlack},
		{"slack webhook", "curl " + fakeSlackHook, "secret.slack_token", ""},
		{"pem block", "here:\n" + fakePEM + "\nthanks", "secret.private_key", fakePEM},
		{"pem without end", "here:\n" + fakePEM[:200], "secret.private_key", fakePEM[:200]},
		{"pem with escaped newlines", strings.ReplaceAll(fakePEM, "\n", `\n`), "secret.private_key", ""},
		{"encrypted pem", "-----BEGIN RSA " + "PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n" + fakePEM[32:], "secret.private_key", ""},
		{"jwt", "Cookie: session=" + fakeJWT, "secret.jwt", fakeJWT},
		{"postgres url", "DATABASE_URL=" + fakeDBURL, "secret.db_connection_string", fakeDBURL},
		{"mongodb srv", "mongodb+srv://admin:" + "q8Zr2pLm@cluster0.ab1cd.mongodb.net/app", "secret.db_connection_string", ""},
		{"redis without user", "redis://:" + "s3cr3tPass9@cache.internal:6379/0", "secret.db_connection_string", ""},
		{"generic password on real host", "mysql://root:" + "password@10.2.3.4/prod", "secret.db_connection_string", ""},
		{"ado.net", "Server=sql01.corp;Database=hr;User Id=sa;" + "Password=Qx7!mRt2;", "secret.db_connection_string", ""},
		{"gateway key", "lseal_acme_" + "Zk3vT8qLw1XnR5bYc7JdMf9Hs2Pg4Ua6Ei0KoQr5TyU", "secret.llmseal_key", ""},
		{"split by zero width space", "id AKIA\u200b" + fakeAWS[4:] + " ok", "secret.aws_access_key", "AKIA\u200b" + fakeAWS[4:]},
		{"base64 encoded key", "decode " + base64.StdEncoding.EncodeToString([]byte("aws_key="+fakeAWS)), "secret.aws_access_key", ""},
		{"hex encoded key", "decode " + hex.EncodeToString([]byte("token "+fakeGitHub)), "secret.github_token", ""},
		{"two secrets", fakeAWS + " and " + fakeGitHub, "secret.aws_access_key,secret.github_token", fakeAWS},
		{"random token no context", "value Zk3vT8qLw1XnR5bYc7JdMf9Hs2Pg4Ua6Ei0Ko here", "secret.high_entropy", ""},
		{"short token with keyword", `api_key = "f8Kq2mZx7LpW9vTn"`, "secret.high_entropy", "f8Kq2mZx7LpW9vTn"},
		{"hex token with keyword", "client_secret: 9f86d081884c7d659a2feaa0c55ad015", "secret.high_entropy", "9f86d081884c7d659a2feaa0c55ad015"},
		{"aws secret with keyword", "aws_secret_access_key = wJ4lrXUtnF3MI7K8MDENGbPxRfiCYz9AbCdEfGh1", "secret.high_entropy", ""},
		{"bearer header", "Authorization: Bearer 7hGk29sLqPz0XvBn4MtR", "secret.high_entropy", "7hGk29sLqPz0XvBn4MtR"},
	})
}

func TestSecretsNotDetected(t *testing.T) {
	runCases(t, newEngine(t, Options{}), Input, []scanCase{
		{"aws documentation key", "AKIA" + "IOSFODNN7EXAMPLE", "", ""},
		{"aws prefix too short", "AKIA1234", "", ""},
		{"aws inside longer word", "XAKIA" + "Z7QX4MLN2RVT9KWBQQ", "", ""},
		{"github filler", "ghp_" + strings.Repeat("x", 36), "", ""},
		{"github prefix in prose", "tokens start with ghp_ or gho_", "", ""},
		{"sk filler", "sk-" + strings.Repeat("x", 40), "", ""},
		{"sk slug", "sk-proj-my-new-awesome-project-name-v2", "", ""},
		{"sklearn", "pip install scikit-learn sk-learn", "", ""},
		{"task- prefix", "see task-a8Kd03mZpQ7xWv2LsT9y in jira", "", ""},
		{"slack prefix in prose", "bot tokens look like xoxb-...", "", ""},
		{"pem header in prose", "A key file starts with -----BEGIN PRIVATE KEY----- and is secret.", "", ""},
		{"pem header followed by long prose", "Files start with -----BEGIN PRIVATE KEY----- by convention." + strings.Repeat(" More about internationalization and telecommunications.", 20), "", ""},
		{"public key", "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----", "", ""},
		{"jwt-like without valid header", "eyJub3QganNvbg.eyJub3QganNvbg.aaaaaaaaaaaaaaaaaaaa", "", ""},
		{"db url without password", "postgres://localhost:5432/app", "", ""},
		{"db url docs example", "postgres://user:password@localhost:5432/app", "", ""},
		{"db url template", "postgres://user:${DB_PASSWORD}@db.prod/app", "", ""},
		{"db url masked", "postgres://user:****@db.prod/app", "", ""},
		{"git sha", "fixed in commit 3f786850e387550fdab836ed7e6dc881de23001b", "", ""},
		{"sha256 digest", "image@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "", ""},
		{"npm integrity", "integrity: sha512-Zk3vT8qLw1XnR5bYc7JdMf9Hs2Pg4Ua6Ei0KoZk3vT8qLw1XnR5bYc7Jd==", "", ""},
		{"uuid", "request id 7c9e6679-7425-40de-944b-e07fc1f90ae7", "", ""},
		{"uuid after keyword", "token: 7c9e6679-7425-40de-944b-e07fc1f90ae7", "", ""},
		{"long identifier", "getUserAuthenticationTokenFromRequestContextHolder2", "", ""},
		{"file path", "src/main/java/com/example/service/UserAccountController2Test", "", ""},
		{"url path", "https://docs.example.com/en/latest/getting-started/installation-guide-v2", "", ""},
		{"base64 of readable text", base64.StdEncoding.EncodeToString([]byte("The quick brown fox jumps over the lazy dog again.")), "", ""},
		{"max_tokens setting", "max_tokens: 4096 and token_count = 128000", "", ""},
		{"env var reference", "api_key = os.environ[OPENAI_API_KEY]", "", ""},
		{"k8s pod name", "pod payments-api-7d9c5b8f6d-x2x7k is crashing", "", ""},
		{"empty", "", "", ""},
	})
}

func TestPreviewsNeverContainTheSecret(t *testing.T) {
	e := newEngine(t, Options{})
	for _, s := range []string{fakeAWS, fakeGitHub, fakeGitHubPAT, fakeOpenAI, fakeAnthropic, fakeSlack, fakeJWT, fakePEM, fakeDBURL, "token=f8Kq2mZx7LpW9vTn", "jane.roe@corp.example.org", "4111 1111 1111 1111", "DE89 3704 0044 0532 0130 00"} {
		fs := scanText(t, e, Input, s)
		if len(fs) == 0 {
			t.Fatalf("nothing found in a known sample of %d chars", len(s))
		}
		for _, f := range fs {
			m := s[f.Start:f.End]
			// Strip the constant public prefixes; then no run of 4 characters of
			// the match may survive in the preview.
			p := f.Preview
			for _, pub := range []string{"-----BEGIN PRIVATE KEY-----", "postgres://", "github_pat_", "ghp_", "sk-ant-", "sk-", "xoxb", "eyJ", "AKIA"} {
				p = strings.TrimPrefix(p, pub)
			}
			for i := 0; i+4 <= len(m); i++ {
				if strings.Contains(p, m[i:i+4]) && f.Type != "pii.credit_card" && f.Type != "pii.email" {
					t.Errorf("%s preview %q leaks part of the match", f.Type, f.Preview)
				}
			}
		}
	}
}

func TestShannon(t *testing.T) {
	for s, want := range map[string]float64{"": 0, "aaaa": 0, "abab": 1, "abcd": 2, "abcdefgh": 3} {
		if got := shannon(s); got != want {
			t.Errorf("shannon(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestTokensMatchesItsRegex(t *testing.T) {
	re := regexp.MustCompile(`[A-Za-z0-9+/_\-]{12,}={0,2}`)
	for _, s := range []string{"", "short", "abcdefghijkl", "abcdefghijk", "x abcdefghijklm== y", "abcdefghijklm===", "a=b abcdefghijkl=abcdefghijkl", "é/abcdefghijkl\nzzzzzzzzzzzzzz"} {
		want := re.FindAllStringIndex(s, -1)
		got := tokens(s)
		if len(got) != len(want) {
			t.Fatalf("%q: got %v, want %v", s, got, want)
		}
		for i := range got {
			if got[i][0] != want[i][0] || got[i][1] != want[i][1] {
				t.Errorf("%q: got %v, want %v", s, got, want)
			}
		}
	}
}
