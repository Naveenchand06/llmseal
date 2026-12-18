// Package sse reads and writes Server-Sent Events.
package sse

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// ErrTooLarge is returned when one event exceeds the reader's limit.
var ErrTooLarge = errors.New("SSE event too large")

// Reader parses an event stream. It supports LF, CRLF and CR line endings and
// multi-line data fields. Comments and the id, event and retry fields are
// dropped: OpenAI-compatible APIs do not use them, and forwarding them would
// open a channel that is not scanned.
type Reader struct {
	r   *bufio.Reader
	max int
	// skipLF is set after a CR, so that CRLF counts as one line ending.
	skipLF bool
	begun  bool
}

// NewReader returns a Reader that accepts events of up to maxEvent bytes.
func NewReader(r io.Reader, maxEvent int) *Reader {
	return &Reader{r: bufio.NewReader(r), max: maxEvent}
}

// Next returns the data of the next event that has any. It returns io.EOF at a
// clean end of stream and io.ErrUnexpectedEOF when the stream ended inside an
// event.
func (r *Reader) Next() ([]byte, error) {
	var data []byte
	var size int
	has := false
	for {
		line, err := r.line(&size)
		if err != nil {
			if errors.Is(err, io.EOF) && (has || len(line) > 0) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if len(line) == 0 { // a blank line ends the event
			if has {
				return data, nil
			}
			size = 0
			continue
		}
		name, value, _ := bytes.Cut(line, []byte(":"))
		if string(name) != "data" { // includes comments, whose name is empty
			continue
		}
		if has {
			data = append(data, '\n')
		}
		data = append(data, bytes.TrimPrefix(value, []byte(" "))...)
		has = true
	}
}

// line reads up to the next line ending, which it consumes but does not return.
func (r *Reader) line(size *int) ([]byte, error) {
	var out []byte
	for {
		c, err := r.r.ReadByte()
		if err != nil {
			return out, err
		}
		if !r.begun {
			r.begun = true
			if c == 0xEF { // optional byte order mark
				if bom, err := r.r.Peek(2); err == nil && bom[0] == 0xBB && bom[1] == 0xBF {
					_, _ = r.r.Discard(2)
					continue
				}
			}
		}
		if r.skipLF {
			r.skipLF = false
			if c == '\n' {
				continue
			}
		}
		switch c {
		case '\r':
			r.skipLF = true
			return out, nil
		case '\n':
			return out, nil
		}
		if *size++; *size > r.max {
			return nil, ErrTooLarge
		}
		out = append(out, c)
	}
}

// Append formats data as one event.
func Append(dst, data []byte) []byte {
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		dst = append(dst, "data: "...)
		dst = append(dst, line...)
		dst = append(dst, '\n')
	}
	return append(dst, '\n')
}
