package jsontree

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestRoundTripKeepsOrderAndNumbers(t *testing.T) {
	for _, s := range []string{
		`{"z":1,"a":{"y":null,"b":[true,false,1.50,1e400,12345678901234567890]},"m":"<b>&\u2028"}`,
		`[]`, `{}`, `"x"`, `null`, `-0.0`,
	} {
		n, err := Parse([]byte(s))
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if got := string(n.Encode()); got != s {
			t.Errorf("got %s, want %s", got, s)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for s, want := range map[string]error{
		`{"a":1,"a":2}`:                ErrDuplicate,
		`{"a":{"b":1,"\u0062":2}}`:     ErrDuplicate,
		`{} {}`:                        ErrTrailing,
		`{}x`:                          ErrTrailing,
		strings.Repeat("[", 200):       ErrDepth,
		`{"secret-value-in-body" oops`: nil,
		`{"a":`:                        nil,
		`[1,2`:                         nil,
		`{"a":1`:                       nil,
		``:                             nil,
	} {
		_, err := Parse([]byte(s))
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%.20q: got %v, want %v", s, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "secret-value") {
			t.Errorf("error echoes the body: %v", err)
		}
	}
}

func TestAccessors(t *testing.T) {
	n := NewObject("a", NewArray(NewNumber(3), NewString("s")), "n", &Node{Kind: Null})
	if i, ok := n.Get("a").Elements()[0].Int(); !ok || i != 3 {
		t.Error("Int")
	}
	if n.Get("a").Elements()[1].Text() != "s" || n.Get("x").Get("y").Text() != "" || n.Get("x").Elements() != nil {
		t.Error("chained access")
	}
	if _, ok := n.Get("x").Int(); ok {
		t.Error("Int on nil")
	}
	if !n.Get("n").IsNull() || !n.Get("x").IsNull() || n.Get("a").IsNull() {
		t.Error("IsNull")
	}
	n.Set("n", NewNumber(1))
	n.Set("new", NewString("v"))
	if got := string(n.Encode()); got != `{"a":[3,"s"],"n":1,"new":"v"}` {
		t.Error(got)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"a":[1,"x",null,{"b":true}]}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := Parse(b)
		if err != nil {
			return
		}
		out := n.Encode()
		if !json.Valid(out) {
			t.Fatalf("invalid output %q for %q", out, b)
		}
		again, err := Parse(out)
		if err != nil || !bytes.Equal(again.Encode(), out) {
			t.Fatalf("not stable: %q -> %q (%v)", b, out, err)
		}
	})
}
