package textview

import (
	"testing"
	"unicode/utf8"
)

func TestViews(t *testing.T) {
	for _, c := range []struct{ name, in, visible, folded string }{
		{"ascii", "Hello World", "Hello World", "hello world"},
		{"zero width", "a\u200bb", "ab", "ab"},
		{"cyrillic", "pаypаl", "pаypаl", "paypal"},
		{"full width", "ＡＢ１", "ＡＢ１", "ab1"},
		{"math bold", "\U0001D400\U0001D41B", "\U0001D400\U0001D41B", "ab"},
		{"quotes and spaces", "don’t\u00a0x", "don’t\u00a0x", "don't x"},
		{"invalid utf-8", "a\xffb", "a\xffb", "a\xffb"},
		{"tag and selector", "x\U000E0041\uFE0Fy", "xy", "xy"},
	} {
		if got := Visible(c.in).Text; got != c.visible {
			t.Errorf("%s: visible %q", c.name, got)
		}
		if got := Folded(c.in).Text; got != c.folded {
			t.Errorf("%s: folded %q", c.name, got)
		}
	}
}

func TestSpanMapsBack(t *testing.T) {
	in := "é x\u200bА\u200bz end" // "xАz" with hidden characters, А is Cyrillic
	v := Folded(in)
	const want = "x\u200bА\u200bz"
	i := len("é ")
	if v.Text != "é xaz end" {
		t.Fatalf("%q", v.Text)
	}
	s, e := v.Span(i, i+3)
	if in[s:e] != want {
		t.Errorf("got %q, want %q", in[s:e], want)
	}
	if s, e := Visible("abc").Span(1, 2); s != 1 || e != 2 {
		t.Error("unchanged text must map to itself")
	}
}

func FuzzViews(f *testing.F) {
	f.Add("a\u200bb Ａ ignоre")
	f.Add("\xff\u200b\xfe")
	f.Fuzz(func(t *testing.T, s string) {
		for _, v := range []View{Visible(s), Folded(s)} {
			prev := 0
			for i := range v.Text {
				_, size := utf8.DecodeRuneInString(v.Text[i:])
				start, end := v.Span(i, i+size)
				if end > len(s) || start >= end || start < prev {
					t.Fatalf("bad span [%d,%d) after %d at byte %d of %q", start, end, prev, i, s)
				}
				prev = start
			}
		}
	})
}
