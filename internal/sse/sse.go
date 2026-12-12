// ABOUTME: Bounded Server-Sent Events transformer: parses events (CR, LF or
// ABOUTME: CRLF framing), rewrites each through a function and re-emits it.

// Package sse reads a text/event-stream, hands each event to a transform
// function and emits the result before reading further, so the caller can
// flush every event to the client one at a time. Lines and events are capped.
//
// The package does no network I/O of its own: the caller supplies the reader,
// the transform and the emit function (which writes and flushes).
package sse

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// Errors returned by Transform when the stream breaks a limit.
var (
	ErrLineTooLong   = errors.New("sse: line exceeds limit")
	ErrEventTooLarge = errors.New("sse: event exceeds limit")
	// ErrBadLimits is returned, before anything is read, for a limit that is
	// not positive: a zero Limits would reject every non-empty line.
	ErrBadLimits = errors.New("sse: limits must be positive")
)

// Limits bounds what Transform buffers: one line, and one event's fields.
// Both must be positive.
type Limits struct {
	MaxLine  int
	MaxEvent int
}

// Event is one dispatched SSE event. Fields the spec ignores are dropped.
type Event struct {
	Type string
	// ID is the event's id field; HasID distinguishes an empty id (which
	// resets the client's last event id) from no id line at all.
	ID    string
	HasID bool
	Retry string
	// Data is the data lines joined with "\n".
	Data    string
	HasData bool
}

// Marshal serializes e with LF line endings and the terminating blank line.
func (e Event) Marshal() []byte {
	var b strings.Builder
	if e.Type != "" {
		b.WriteString("event: " + e.Type + "\n")
	}
	if e.HasID {
		b.WriteString("id: " + e.ID + "\n")
	}
	if e.Retry != "" {
		b.WriteString("retry: " + e.Retry + "\n")
	}
	if e.HasData {
		for line := range strings.SplitSeq(e.Data, "\n") {
			b.WriteString("data: " + line + "\n")
		}
	}
	b.WriteString("\n")
	return []byte(b.String())
}

// keepAlive is emitted for every comment line, without the comment's text, so
// keep-alives still reach the client but nothing upstream-chosen rides along.
var keepAlive = []byte(":\n")

// Transform reads events from r until EOF. Each complete event goes through
// fn, and the returned event is serialized and passed to emit before the next
// byte is read. A comment line emits ":\n" at once. An event cut off by EOF is
// discarded, as the SSE spec requires. It returns the first error from r
// (other than EOF), fn or emit, or ErrLineTooLong / ErrEventTooLarge, and
// ErrBadLimits without reading when a limit is not positive.
func Transform(r io.Reader, lim Limits, fn func(Event) (Event, error), emit func([]byte) error) error {
	if lim.MaxLine <= 0 || lim.MaxEvent <= 0 {
		return ErrBadLimits
	}
	p := parser{r: bufio.NewReader(r), lim: lim}
	for {
		line, err := p.line()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		switch {
		case line == "":
			if !p.pending {
				continue
			}
			p.ev.Data = p.data.String()
			ev, err := fn(p.ev)
			if err != nil {
				return err
			}
			p.ev, p.pending, p.size = Event{}, false, 0
			p.data.Reset()
			if err := emit(ev.Marshal()); err != nil {
				return err
			}
		case line[0] == ':':
			if err := emit(keepAlive); err != nil {
				return err
			}
		default:
			if err := p.field(line); err != nil {
				return err
			}
		}
	}
}

// parser holds the stream position and the event being assembled.
type parser struct {
	r   *bufio.Reader
	lim Limits
	// skipLF is set after a CR so that a following LF (CRLF) is not read as a
	// second, empty line. It is resolved on the next read instead of by
	// peeking, so an event ending in CR is dispatched without waiting for
	// more bytes.
	skipLF  bool
	started bool
	ev      Event
	// data accumulates the pending event's data lines; it is copied into
	// ev.Data at dispatch. A builder keeps an event of many short lines
	// linear in its size, where appending to a string would be quadratic.
	data    strings.Builder
	pending bool
	size    int
}

// line returns the next line without its terminator. A final line ended by
// EOF instead of a terminator is returned as io.EOF, discarding it.
func (p *parser) line() (string, error) {
	var b []byte
	for {
		c, err := p.r.ReadByte()
		if err != nil {
			return "", err
		}
		if p.skipLF {
			p.skipLF = false
			if c == '\n' {
				continue
			}
		}
		switch c {
		case '\r':
			p.skipLF = true
			return p.text(b), nil
		case '\n':
			return p.text(b), nil
		}
		if len(b) >= p.lim.MaxLine {
			return "", ErrLineTooLong
		}
		b = append(b, c)
	}
}

// text converts a line to a string, dropping a UTF-8 BOM at stream start.
func (p *parser) text(b []byte) string {
	s := string(b)
	if !p.started {
		p.started = true
		s = strings.TrimPrefix(s, "\ufeff")
	}
	return s
}

// field applies one "name: value" line to the pending event.
func (p *parser) field(line string) error {
	name, value, _ := strings.Cut(line, ":")
	value = strings.TrimPrefix(value, " ")
	switch name {
	case "data":
		if p.ev.HasData {
			p.data.WriteByte('\n')
			p.size++
		}
		p.data.WriteString(value)
		p.ev.HasData = true
	case "event":
		p.ev.Type = value
	case "id":
		if strings.ContainsRune(value, 0) {
			return nil
		}
		p.ev.ID, p.ev.HasID = value, true
	case "retry":
		if value == "" || strings.Trim(value, "0123456789") != "" {
			return nil
		}
		p.ev.Retry = value
	default:
		return nil
	}
	p.size += len(value)
	if p.size > p.lim.MaxEvent {
		return ErrEventTooLarge
	}
	p.pending = true
	return nil
}
