// ABOUTME: Tests for the SSE transformer: CR/LF/CRLF framing, one-at-a-time
// ABOUTME: emission (flush ordering), caps, comments and EOF handling.

package sse

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

var lim = Limits{MaxLine: 64, MaxEvent: 128}

// identity passes events through unchanged.
func identity(e Event) (Event, error) { return e, nil }

// run transforms in and returns everything emitted, joined.
func run(t *testing.T, in string, l Limits, fn func(Event) (Event, error)) (string, error) {
	t.Helper()
	var out strings.Builder
	err := Transform(strings.NewReader(in), l, fn, func(b []byte) error {
		out.Write(b)
		return nil
	})
	return out.String(), err
}

func TestFraming(t *testing.T) {
	want := "event: message\nid: 1\ndata: {\"a\":1}\ndata: second\n\ndata: x\n\n"
	for name, nl := range map[string]string{"LF": "\n", "CR": "\r", "CRLF": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			in := "event: message" + nl + "id: 1" + nl + `data: {"a":1}` + nl + "data:second" + nl + nl +
				"data: x" + nl + nl
			got, err := run(t, in, lim, identity)
			if err != nil || got != want {
				t.Fatalf("got %q, %v; want %q", got, err, want)
			}
		})
	}
	t.Run("mixed", func(t *testing.T) {
		got, err := run(t, "data: a\r\ndata: b\rdata: c\n\r\ndata: d\r\r", lim, identity)
		if want := "data: a\ndata: b\ndata: c\n\ndata: d\n\n"; err != nil || got != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	})
}

func TestNonPositiveLimitsRejectedBeforeReading(t *testing.T) {
	for _, l := range []Limits{{}, {MaxLine: 64}, {MaxEvent: 128}, {MaxLine: -1, MaxEvent: 128}, {MaxLine: 64, MaxEvent: -1}} {
		r := &countingReader{r: strings.NewReader("data: x\n\n")}
		emitted := false
		err := Transform(r, l, identity, func([]byte) error { emitted = true; return nil })
		if !errors.Is(err, ErrBadLimits) || r.reads != 0 || emitted {
			t.Errorf("%+v: err = %v, reads = %d, emitted = %v; want ErrBadLimits, nothing read or emitted", l, err, r.reads, emitted)
		}
	}
}

// countingReader counts Read calls.
type countingReader struct {
	r     io.Reader
	reads int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads++
	return c.r.Read(p)
}

func TestFieldsAndComments(t *testing.T) {
	in := "\ufeff: keep-alive secret-text\n" +
		"retry: 3000\nretry: soon\nid: a\x00b\nunknown: x\nevent\ndata\n\n" +
		"id\n\n" +
		": another\n" +
		"data: cut off by EOF"
	got, err := run(t, in, lim, identity)
	want := ":\n" + "retry: 3000\ndata: \n\n" + "id: \n\n" + ":\n"
	if err != nil || got != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
}

func TestTransformFunctionRewritesAndAborts(t *testing.T) {
	upper := func(e Event) (Event, error) {
		e.Data = strings.ToUpper(e.Data)
		return e, nil
	}
	got, err := run(t, "data: abc\n\n", lim, upper)
	if err != nil || got != "data: ABC\n\n" {
		t.Fatalf("got %q, %v", got, err)
	}

	boom := errors.New("boom")
	calls := 0
	got, err = run(t, "data: ok\n\ndata: bad\n\ndata: never\n\n", lim, func(e Event) (Event, error) {
		calls++
		if e.Data == "bad" {
			return Event{}, boom
		}
		return e, nil
	})
	if !errors.Is(err, boom) || got != "data: ok\n\n" || calls != 2 {
		t.Fatalf("got %q, %v after %d calls; want only the first event then boom", got, err, calls)
	}
}

func TestCaps(t *testing.T) {
	small := Limits{MaxLine: 9, MaxEvent: 12}
	if _, err := run(t, "data: 123\n\n", small, identity); err != nil {
		t.Fatalf("a 9-byte line must pass: %v", err)
	}
	got, err := run(t, "data: ok\n\ndata: 1234\n\n", small, identity)
	if !errors.Is(err, ErrLineTooLong) || got != "data: ok\n\n" {
		t.Fatalf("over-long line: got %q, %v", got, err)
	}
	// Three 4-byte data lines (12) plus two joining newlines exceed 12.
	got, err = run(t, "data:1234\ndata:1234\ndata:1234\n\n", small, identity)
	if !errors.Is(err, ErrEventTooLarge) || got != "" {
		t.Fatalf("over-large event: got %q, %v", got, err)
	}
	// A line with no terminator at all still stops at the cap.
	if _, err := run(t, strings.Repeat("x", 1<<20), small, identity); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("unterminated flood: err = %v", err)
	}
}

// TestCapSizedEventOfEmptyDataLinesIsLinear: the event cap counts bytes, so
// one event may hold about MaxEvent empty data lines. Assembling it must stay
// linear; appending each line to a string took minutes for 1M lines.
func TestCapSizedEventOfEmptyDataLinesIsLinear(t *testing.T) {
	const lines = 1 << 20
	in := strings.Repeat("data:\n", lines) + "\n"
	l := Limits{MaxLine: 64, MaxEvent: lines}
	done := make(chan error, 1)
	var n int
	go func() {
		done <- Transform(strings.NewReader(in), l, identity, func(b []byte) error {
			n += len(b)
			return nil
		})
	}()
	select {
	case err := <-done:
		if want := lines*len("data: \n") + 1; err != nil || n != want {
			t.Fatalf("emitted %d bytes, %v; want %d", n, err, want)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a cap-sized event of empty data lines took over 15s")
	}
}

func TestEmitErrorStops(t *testing.T) {
	stop := errors.New("client gone")
	n := 0
	err := Transform(strings.NewReader("data: a\n\ndata: b\n\n"), lim, identity, func([]byte) error {
		n++
		return stop
	})
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("err = %v after %d emits", err, n)
	}
}

// TestEventsAreEmittedOneAtATime feeds the stream through a pipe and checks
// that each event is emitted before any later byte exists, including an event
// whose last line ends in a bare CR (no lookahead for a possible LF), and
// that a CRLF split across writes is not read as an extra blank line.
func TestEventsAreEmittedOneAtATime(t *testing.T) {
	pr, pw := io.Pipe()
	emitted := make(chan string, 10)
	done := make(chan error, 1)
	go func() {
		done <- Transform(pr, lim, identity, func(b []byte) error {
			emitted <- string(b)
			return nil
		})
	}()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-emitted:
			if got != want {
				t.Fatalf("emitted %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("event %q not emitted before more input arrived", want)
		}
	}
	nothing := func() {
		t.Helper()
		select {
		case got := <-emitted:
			t.Fatalf("unexpected emit %q", got)
		case <-time.After(50 * time.Millisecond):
		}
	}
	write := func(s string) {
		t.Helper()
		if _, err := pw.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}

	write("data: one\n")
	nothing() // not dispatched until the blank line
	write("\n")
	expect("data: one\n\n")

	write("data: two\r\r")
	expect("data: two\n\n")

	write("data: three\r")
	write("\n\r")
	expect("data: three\n\n")
	write("\n") // completes the CRLF of the blank line: no extra event
	write(": ping\n")
	expect(":\n")

	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Transform: %v", err)
	}
	nothing()
}

func TestReadErrorIsReturned(t *testing.T) {
	broken := errors.New("upstream reset")
	r := io.MultiReader(strings.NewReader("data: a\n\n"), errReader{broken})
	got, err := func() (string, error) {
		var out strings.Builder
		err := Transform(r, lim, identity, func(b []byte) error { out.Write(b); return nil })
		return out.String(), err
	}()
	if !errors.Is(err, broken) || got != "data: a\n\n" {
		t.Fatalf("got %q, %v", got, err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
