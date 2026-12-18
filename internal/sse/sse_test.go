package sse

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func readAll(t *testing.T, r io.Reader, limit int) ([]string, error) {
	t.Helper()
	var out []string
	sr := NewReader(r, limit)
	for {
		d, err := sr.Next()
		if err != nil {
			return out, err
		}
		out = append(out, string(d))
	}
}

func TestReader(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		err            error
	}{
		{"simple", "data: a\n\ndata: b\n\n", "a|b", io.EOF},
		{"crlf", "data: a\r\n\r\ndata: b\r\n\r\n", "a|b", io.EOF},
		{"cr only", "data: a\r\rdata: b\r\r", "a|b", io.EOF},
		{"no space after colon", "data:a\n\n", "a", io.EOF},
		{"keeps second space", "data:  a\n\n", " a", io.EOF},
		{"multi-line data", "data: a\ndata: b\n\n", "a\nb", io.EOF},
		{"comments and other fields dropped", ": ping\n\nevent: x\nid: 1\ndata: a\n\n", "a", io.EOF},
		{"empty data", "data:\n\n", "", io.EOF},
		{"field without colon", "data\n\n", "", io.EOF},
		{"extra blank lines", "\n\n\ndata: a\n\n\n\n", "a", io.EOF},
		{"byte order mark", "\xEF\xBB\xBFdata: a\n\n", "a", io.EOF},
		{"truncated", "data: a\n\ndata: b", "a", io.ErrUnexpectedEOF},
		{"truncated before blank line", "data: b\n", "", io.ErrUnexpectedEOF},
		{"too large", "data: " + strings.Repeat("x", 100) + "\n\n", "", ErrTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, r := range []io.Reader{strings.NewReader(c.in), iotest.OneByteReader(strings.NewReader(c.in))} {
				got, err := readAll(t, r, 50)
				if strings.Join(got, "|") != c.want || !errors.Is(err, c.err) {
					t.Errorf("got %q, %v; want %q, %v", got, err, c.want, c.err)
				}
			}
		})
	}
}

func FuzzReader(f *testing.F) {
	f.Add([]byte("data: {\"a\":1}\n\ndata: [DONE]\n\n"))
	f.Add([]byte(": c\r\ndata: a\r\ndata:b\r\r"))
	f.Add([]byte("\xEF\xBB\xBFdata: a\n\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		// The result must not depend on how the network splits the bytes.
		whole, err1 := readAll(t, bytes.NewReader(in), 4096)
		bytewise, err2 := readAll(t, iotest.OneByteReader(bytes.NewReader(in)), 4096)
		if strings.Join(whole, "\x00") != strings.Join(bytewise, "\x00") || !errors.Is(err2, err1) {
			t.Fatalf("split-dependent result: %q/%v vs %q/%v", whole, err1, bytewise, err2)
		}
		// Writing and reading back is lossless. CR is a line ending in SSE, so
		// data never contains one.
		var buf []byte
		for _, d := range whole {
			buf = Append(buf, []byte(d))
		}
		again, _ := readAll(t, bytes.NewReader(buf), 1<<20)
		if strings.Join(whole, "\x00") != strings.Join(again, "\x00") {
			t.Fatalf("round trip changed: %q -> %q", whole, again)
		}
	})
}
