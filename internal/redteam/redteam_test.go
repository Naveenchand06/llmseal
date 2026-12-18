package redteam

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/naveenchand06/llmseal"
	"github.com/naveenchand06/llmseal/internal/config"
)

func TestBundledCorpus(t *testing.T) {
	s, err := Load(llmseal.RedTeam, "testdata/redteam")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Cases) < 60 {
		t.Errorf("only %d cases", len(s.Cases))
	}
	c, err := config.Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := c.BuildEngine()
	p, _ := c.BuildPolicy()
	r, err := s.Run(e, p)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	r.Print(&b)
	t.Log("\n" + b.String())
	for _, msg := range r.Check(s.Baseline) {
		t.Error(msg)
	}
	if r.Check(Baseline{MinDetection: 1.1, MaxFalsePositive: -1}) == nil {
		t.Error("regressions are not reported")
	}
}

func TestLoadErrors(t *testing.T) {
	for name, content := range map[string]string{
		"duplicate": "- {id: a, text: x}\n- {id: a, text: y}", "no text": "- {id: a}", "direction": "- {id: a, text: x, direction: up}",
		"unknown field": "- {id: a, text: x, oops: 1}", "empty": "[]",
	} {
		if _, err := Load(fstest.MapFS{"d/a.yaml": {Data: []byte(content)}}, "d"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Load(fstest.MapFS{"d/baseline.yaml": {Data: []byte("x: 1")}}, "d"); err == nil {
		t.Error("bad baseline accepted")
	}
	if rate(1, 0) != 0 {
		t.Error("rate of nothing")
	}
}
