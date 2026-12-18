// Package textview builds normalised copies of a text for scanning while
// keeping a map back to the original byte offsets, so that a match found in
// the normalised copy can be redacted in the original.
package textview

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// View is a normalised text plus the mapping to the original.
type View struct {
	Text string
	orig string
	// offs[i] is the original offset of byte i of Text. It is nil when Text is
	// the original text unchanged.
	offs []int32
}

// Span maps a [start,end) range of v.Text back to the original text.
func (v View) Span(start, end int) (int, int) {
	if v.offs == nil || start >= end {
		return start, end
	}
	last := int(v.offs[end-1])
	_, size := utf8.DecodeRuneInString(v.orig[last:])
	return int(v.offs[start]), last + size
}

// Visible returns s without invisible characters (zero-width characters, bidi
// controls, tag characters, variation selectors). A key written as
// "AKIA<zero width space>..." is still found in this view.
func Visible(s string) View {
	return build(s, func(r rune) (rune, bool) { return r, !IsInvisible(r) })
}

// Folded is Visible plus lower-casing, homoglyph folding and full-width
// folding. Phrase signatures are matched against this view.
func Folded(s string) View {
	return build(s, func(r rune) (rune, bool) {
		if IsInvisible(r) {
			return 0, false
		}
		return foldRune(r), true
	})
}

func build(s string, f func(rune) (rune, bool)) View {
	// Find the first rune that changes. Most texts never allocate.
	first := -1
	for i, r := range s {
		if n, keep := f(r); !keep || n != r {
			first = i
			break
		}
	}
	if first < 0 {
		return View{Text: s, orig: s}
	}
	var b strings.Builder
	b.Grow(len(s))
	offs := make([]int32, 0, len(s))
	b.WriteString(s[:first])
	for i := range first {
		offs = append(offs, int32(i)) // #nosec G115 -- bodies are capped far below 2 GiB
	}
	for i, r := range s[first:] {
		n, keep := f(r)
		if !keep {
			continue
		}
		before := b.Len()
		b.WriteRune(n)
		for range b.Len() - before {
			offs = append(offs, int32(first+i)) // #nosec G115 -- see above
		}
	}
	return View{Text: b.String(), orig: s, offs: offs}
}

// IsInvisible reports whether r renders as nothing and can be used to hide or
// split text.
func IsInvisible(r rune) bool {
	if r < 0x00AD {
		return false
	}
	switch {
	case r == 0x00AD, // soft hyphen
		r == 0x034F,                  // combining grapheme joiner
		r == 0x061C,                  // arabic letter mark
		r == 0x180E,                  // mongolian vowel separator
		r >= 0x200B && r <= 0x200F,   // zero-width characters and direction marks
		r >= 0x202A && r <= 0x202E,   // bidi embeddings and overrides
		r >= 0x2060 && r <= 0x2064,   // word joiner, invisible operators
		r >= 0x2066 && r <= 0x2069,   // bidi isolates
		r >= 0xFE00 && r <= 0xFE0F,   // variation selectors
		r == 0xFEFF,                  // BOM
		r >= 0xE0000 && r <= 0xE007F, // tag characters
		r >= 0xE0100 && r <= 0xE01EF: // variation selectors supplement
		return true
	}
	return false
}

// IsConfusable reports whether r is a non-Latin letter that looks like an
// ASCII letter.
func IsConfusable(r rune) bool {
	_, ok := confusables[r]
	return ok
}

func foldRune(r rune) rune {
	switch {
	case r >= 'A' && r <= 'Z':
		return r + ('a' - 'A')
	case r < 0x80:
		return r
	case r >= 0xFF01 && r <= 0xFF5E: // full-width ASCII
		return unicode.ToLower(r - 0xFEE0)
	case r >= 0x1D400 && r <= 0x1D6A3: // mathematical alphabets, 52 letters each
		return 'a' + (r-0x1D400)%52%26
	case r == 0x2018 || r == 0x2019:
		return '\''
	case r == 0x00A0 || r == 0x3000 || (r >= 0x2000 && r <= 0x200A):
		return ' '
	}
	if c, ok := confusables[r]; ok {
		return c
	}
	return unicode.ToLower(r)
}

// confusables maps the Cyrillic, Greek and Latin-extended letters most often
// used to imitate ASCII letters. It is a small hand-picked subset of the
// Unicode confusables table, not the full list.
var confusables = map[rune]rune{
	// Cyrillic
	'а': 'a', 'А': 'a', 'В': 'b', 'с': 'c', 'С': 'c', 'ԁ': 'd', 'е': 'e', 'Е': 'e',
	'һ': 'h', 'Н': 'h', 'і': 'i', 'І': 'i', 'ј': 'j', 'Ј': 'j', 'К': 'k', 'к': 'k',
	'ӏ': 'l', 'М': 'm', 'м': 'm', 'о': 'o', 'О': 'o', 'р': 'p', 'Р': 'p', 'ԛ': 'q',
	'ѕ': 's', 'Ѕ': 's', 'Т': 't', 'т': 't', 'ѵ': 'v', 'ԝ': 'w', 'х': 'x', 'Х': 'x',
	'у': 'y', 'У': 'y', 'ɡ': 'g',
	// Greek
	'α': 'a', 'Α': 'a', 'Β': 'b', 'ε': 'e', 'Ε': 'e', 'Η': 'h', 'ι': 'i', 'Ι': 'i',
	'Κ': 'k', 'κ': 'k', 'Μ': 'm', 'Ν': 'n', 'ν': 'v', 'ο': 'o', 'Ο': 'o', 'ρ': 'p',
	'Ρ': 'p', 'Τ': 't', 'τ': 't', 'υ': 'u', 'Υ': 'y', 'Χ': 'x', 'χ': 'x', 'Ζ': 'z',
	// Latin look-alikes
	'ı': 'i', 'ⅼ': 'l', 'ⅰ': 'i', 'ℓ': 'l',
}
