package auth

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestKeyLifecycle(t *testing.T) {
	a, err := NewGatewayKey("acme")
	if err != nil || !strings.HasPrefix(a, "lseal_acme_") || len(a) != len("lseal_acme_")+43 {
		t.Fatalf("bad key (err %v, %d chars)", err, len(a))
	}
	b, _ := NewGatewayKey("beta-2")
	var k Keyring
	for tenant, key := range map[string]string{"acme": a, "beta-2": b} {
		h, err := ParseHash(HashKey(key).String())
		if err != nil {
			t.Fatal(err)
		}
		if err := k.Add(tenant, h); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.Add("other", HashKey(a)); err == nil {
		t.Error("duplicate hash accepted")
	}
	for key, want := range map[string]string{a: "acme", b: "beta-2", "": "", "lseal_acme_wrong": "", a + "x": "", strings.Replace(a, "acme", "beta", 1): ""} {
		got, ok := k.Lookup(key)
		if got != want || ok != (want != "") {
			t.Errorf("Lookup = %q, %v; want %q", got, ok, want)
		}
	}
}

func TestInvalidInput(t *testing.T) {
	for _, n := range []string{"", "Acme", "a_b", "-a", "a-", strings.Repeat("a", 33)} {
		if _, err := NewGatewayKey(n); err == nil {
			t.Errorf("tenant %q accepted", n)
		}
	}
	for _, s := range []string{"", "sha256:", "sha256:zz", strings.Repeat("a", 64), "sha256:" + strings.Repeat("a", 62)} {
		if _, err := ParseHash(s); err == nil {
			t.Errorf("hash %q accepted", s)
		}
	}
}

func TestAdminToken(t *testing.T) {
	tok, err := NewAdminToken()
	if err != nil {
		t.Fatal(err)
	}
	h := HashKey(tok)
	if !h.Matches(tok) || h.Matches("") || h.Matches("x") {
		t.Error("Matches")
	}
}

func TestBearerToken(t *testing.T) {
	for header, want := range map[string]string{"Bearer abc": "abc", "bearer  abc ": "abc", "Basic abc": "", "abc": "", "": ""} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", header)
		if got := BearerToken(r); got != want {
			t.Errorf("%q: got %q, want %q", header, got, want)
		}
	}
}
