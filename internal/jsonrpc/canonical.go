// ABOUTME: Strict JSON validation that also re-encodes a value compactly, so
// ABOUTME: whatever is forwarded is exactly what the policy decided on.

package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxDepth bounds object and array nesting so hostile input can't make the
// walker hold an unbounded stack of open containers.
const maxDepth = 64

// Errors returned by Canonical. They describe the input class only and never
// echo its bytes.
var (
	ErrNotUTF8      = errors.New("jsonrpc: input is not valid UTF-8")
	ErrBOM          = errors.New("jsonrpc: input starts with a byte order mark")
	ErrSyntax       = errors.New("jsonrpc: invalid JSON")
	ErrTrailingData = errors.New("jsonrpc: data after the JSON value")
	ErrDuplicateKey = errors.New("jsonrpc: duplicate object member")
	ErrTooDeep      = errors.New("jsonrpc: nesting too deep")
)

// Canonical validates data as exactly one JSON value and returns it compactly
// re-encoded. It rejects invalid UTF-8, a leading BOM, trailing bytes and
// duplicate object members. With foldCase, members with equal FoldKey (Unicode
// simple case folding) also count as duplicates: a case-insensitive decoder
// downstream (such as Go's encoding/json) would otherwise read a different
// member than the policy did.
//
// Numbers keep their literal text; strings are re-escaped by encoding/json
// without HTML escaping.
func Canonical(data []byte, foldCase bool) ([]byte, error) {
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		return nil, ErrBOM
	}
	if !utf8.Valid(data) {
		return nil, ErrNotUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	w := walker{dec: dec, foldCase: foldCase}
	if err := w.value(0); err != nil {
		return nil, err
	}
	// Anything but whitespace after the value is trailing data. Token returns
	// io.EOF only when the rest of the input is whitespace.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrTrailingData
	}
	return w.out.Bytes(), nil
}

// walker re-encodes one value from dec's token stream into out.
type walker struct {
	dec      *json.Decoder
	foldCase bool
	out      bytes.Buffer
}

// value consumes and re-encodes the next complete value at the given depth.
func (w *walker) value(depth int) error {
	tok, err := w.dec.Token()
	if err != nil {
		return ErrSyntax
	}
	return w.token(tok, depth)
}

// token re-encodes tok, recursing into objects and arrays.
func (w *walker) token(tok json.Token, depth int) error {
	switch t := tok.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return ErrTooDeep
		}
		if t == '{' {
			return w.object(depth + 1)
		}
		if t == '[' {
			return w.array(depth + 1)
		}
		return ErrSyntax
	case string:
		w.str(t)
	case json.Number:
		w.out.WriteString(t.String())
	case bool:
		if t {
			w.out.WriteString("true")
		} else {
			w.out.WriteString("false")
		}
	case nil:
		w.out.WriteString("null")
	default:
		return ErrSyntax
	}
	return nil
}

// object re-encodes members until the closing brace, rejecting duplicates.
func (w *walker) object(depth int) error {
	w.out.WriteByte('{')
	seen := map[string]bool{}
	for first := true; ; first = false {
		tok, err := w.dec.Token()
		if err != nil {
			return ErrSyntax
		}
		if tok == json.Delim('}') {
			w.out.WriteByte('}')
			return nil
		}
		key, ok := tok.(string)
		if !ok {
			return ErrSyntax
		}
		k := key
		if w.foldCase {
			k = FoldKey(key)
		}
		if seen[k] {
			return ErrDuplicateKey
		}
		seen[k] = true
		if !first {
			w.out.WriteByte(',')
		}
		w.str(key)
		w.out.WriteByte(':')
		if err := w.value(depth); err != nil {
			return err
		}
	}
}

// FoldKey returns the key under which encoding/json matches s against struct
// field names: each rune is replaced by the smallest rune of its
// unicode.SimpleFold orbit. Two member names with equal fold keys are the same
// member to a Go decoder, so "ſ" (U+017F) folds with "s" and "K" (U+212A, the
// Kelvin sign) with "k", which strings.ToLower does not do.
func FoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		b.WriteRune(foldRune(r))
	}
	return b.String()
}

// foldRune returns the smallest rune in r's simple case-folding orbit.
// SimpleFold walks the orbit in increasing order and wraps around, so the
// first result not greater than its input is the minimum.
func foldRune(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}

// array re-encodes elements until the closing bracket.
func (w *walker) array(depth int) error {
	w.out.WriteByte('[')
	for first := true; ; first = false {
		tok, err := w.dec.Token()
		if err != nil {
			return ErrSyntax
		}
		if tok == json.Delim(']') {
			w.out.WriteByte(']')
			return nil
		}
		if !first {
			w.out.WriteByte(',')
		}
		if err := w.token(tok, depth); err != nil {
			return err
		}
	}
}

// str writes s as a JSON string without HTML escaping.
func (w *walker) str(s string) {
	enc := json.NewEncoder(&w.out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)               // encoding a string into a buffer cannot fail
	w.out.Truncate(w.out.Len() - 1) // drop Encode's trailing newline
}
