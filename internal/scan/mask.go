package scan

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// maskTail hides everything except the last keep characters. Used for phone
// numbers and cards, where the last digits are the conventional safe reference.
func maskTail(s string, keep int) string {
	n := utf8.RuneCountInString(s)
	if n < keep*3 {
		return maskAll(s)
	}
	r := []rune(s)
	return "****" + string(r[n-keep:])
}

// maskPrefix shows only a publicly known prefix such as "AKIA" or "ghp_".
// prefix must be a constant that says what kind of secret it is, never a part
// of the secret itself.
func maskPrefix(prefix, s string) string {
	return fmt.Sprintf("%s****(%d chars)", prefix, utf8.RuneCountInString(s))
}

// maskAll shows only the length.
func maskAll(s string) string { return maskPrefix("", s) }

// maskEmail keeps the first letter and the top-level domain: j****@****.com.
func maskEmail(s string) string {
	at := strings.LastIndexByte(s, '@')
	dot := strings.LastIndexByte(s, '.')
	if at < 1 || dot < at {
		return maskAll(s)
	}
	_, size := utf8.DecodeRuneInString(s)
	return s[:size] + "****@****" + s[dot:]
}
