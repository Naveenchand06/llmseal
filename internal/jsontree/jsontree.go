// Package jsontree parses JSON into an ordered tree that can be edited and
// written back. llmseal forwards what it scanned: the upstream receives the
// re-encoded tree, never the original bytes, so there is no room for the two
// sides to interpret the same body differently.
package jsontree

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxDepth limits nesting.
const MaxDepth = 100

// Errors returned by Parse.
var (
	ErrDepth     = errors.New("JSON is nested too deeply")
	ErrDuplicate = errors.New("JSON object has a duplicate key")
	ErrTrailing  = errors.New("unexpected data after the JSON value")
)

// Kind is the JSON type of a node.
type Kind int

// Kinds.
const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// Node is one JSON value.
type Node struct {
	Kind  Kind
	Str   string // String value, or the literal text of a Number
	Bool  bool
	Items []*Node  // Array elements or Object values
	Keys  []string // Object keys, parallel to Items, in document order
}

// Parse reads exactly one JSON value. Duplicate object keys are rejected
// because parsers disagree on which one wins, which would let a caller show
// llmseal one value and the model another.
func Parse(b []byte) (*Node, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	n, err := parse(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrTrailing
	}
	return n, nil
}

func parse(dec *json.Decoder, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, ErrDepth
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, invalid(err)
	}
	switch v := tok.(type) {
	case nil:
		return &Node{Kind: Null}, nil
	case bool:
		return &Node{Kind: Bool, Bool: v}, nil
	case json.Number:
		return &Node{Kind: Number, Str: v.String()}, nil
	case string:
		return NewString(v), nil
	case json.Delim:
		if v == '[' {
			return parseArray(dec, depth)
		}
		return parseObject(dec, depth)
	}
	return nil, invalid(nil)
}

func parseArray(dec *json.Decoder, depth int) (*Node, error) {
	n := &Node{Kind: Array}
	for dec.More() {
		c, err := parse(dec, depth+1)
		if err != nil {
			return nil, err
		}
		n.Items = append(n.Items, c)
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalid(err)
	}
	return n, nil
}

func parseObject(dec *json.Decoder, depth int) (*Node, error) {
	n := &Node{Kind: Object}
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, invalid(err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, invalid(nil)
		}
		if _, dup := seen[key]; dup {
			return nil, ErrDuplicate
		}
		seen[key] = struct{}{}
		c, err := parse(dec, depth+1)
		if err != nil {
			return nil, err
		}
		n.Keys = append(n.Keys, key)
		n.Items = append(n.Items, c)
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalid(err)
	}
	return n, nil
}

// invalid hides decoder details: they can quote parts of the body.
func invalid(err error) error {
	var syn *json.SyntaxError
	if errors.As(err, &syn) {
		return fmt.Errorf("invalid JSON at byte %d", syn.Offset)
	}
	return errors.New("invalid or truncated JSON")
}

// NewString returns a string node.
func NewString(s string) *Node { return &Node{Kind: String, Str: s} }

// NewNumber returns an integer node.
func NewNumber(i int) *Node { return &Node{Kind: Number, Str: fmt.Sprint(i)} }

// NewObject returns an object from alternating keys and nodes.
func NewObject(kv ...any) *Node {
	n := &Node{Kind: Object}
	for i := 0; i+1 < len(kv); i += 2 {
		n.Keys = append(n.Keys, kv[i].(string))
		n.Items = append(n.Items, kv[i+1].(*Node))
	}
	return n
}

// NewArray returns an array node.
func NewArray(items ...*Node) *Node { return &Node{Kind: Array, Items: items} }

// Get returns the value of an object key, or nil. Safe on nil and non-objects,
// so lookups can be chained.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != Object {
		return nil
	}
	for i, k := range n.Keys {
		if k == key {
			return n.Items[i]
		}
	}
	return nil
}

// Set replaces or appends an object key.
func (n *Node) Set(key string, v *Node) {
	for i, k := range n.Keys {
		if k == key {
			n.Items[i] = v
			return
		}
	}
	n.Keys = append(n.Keys, key)
	n.Items = append(n.Items, v)
}

// Elements returns the items of an array, or nil.
func (n *Node) Elements() []*Node {
	if n == nil || n.Kind != Array {
		return nil
	}
	return n.Items
}

// Text returns the value of a string node, or "".
func (n *Node) Text() string {
	if n == nil || n.Kind != String {
		return ""
	}
	return n.Str
}

// Int returns a number node as an int.
func (n *Node) Int() (int, bool) {
	if n == nil || n.Kind != Number {
		return 0, false
	}
	i, err := json.Number(n.Str).Int64()
	return int(i), err == nil
}

// IsNull reports whether n is absent or null.
func (n *Node) IsNull() bool { return n == nil || n.Kind == Null }

// Encode writes the tree as compact JSON.
func (n *Node) Encode() []byte {
	var b bytes.Buffer
	n.write(&b)
	return b.Bytes()
}

func (n *Node) write(b *bytes.Buffer) {
	switch n.Kind {
	case Null:
		b.WriteString("null")
	case Bool:
		fmt.Fprint(b, n.Bool)
	case Number:
		b.WriteString(n.Str)
	case String:
		writeString(b, n.Str)
	case Array:
		b.WriteByte('[')
		for i, c := range n.Items {
			if i > 0 {
				b.WriteByte(',')
			}
			c.write(b)
		}
		b.WriteByte(']')
	case Object:
		b.WriteByte('{')
		for i, c := range n.Items {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, n.Keys[i])
			b.WriteByte(':')
			c.write(b)
		}
		b.WriteByte('}')
	}
}

func writeString(b *bytes.Buffer, s string) {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)       // writing a string to a bytes.Buffer cannot fail
	b.Truncate(b.Len() - 1) // Encode appends a newline
}
