package recording

// summary.go derives a structured summary from ONE stored recording (Phase
// 296): how long it ran, how much it produced, where it sat idle, and which
// lines of its output match the deployment's command deny patterns.
//
// Everything here is computed from the recording itself. That is a deliberate
// boundary: the audit rows a session wrote alongside its recording carry no
// session id, so joining them in by actor, target and time would misattribute
// two concurrent sessions — and a summary that can do that is not evidence.
//
// # What "notable" means, and does not
//
// Command control never parses an interactive PTY: it sees a discrete command
// on the exec, WinRM and SQL paths and nothing inside a shell. A recording is
// where that boundary can be looked back over. A terminal echoes what is
// typed, so a line of OUTPUT that matches a deny pattern is very often a
// command that pattern would have refused on a path where it could. It is a
// place to look, with the time to seek to — not a finding that a command ran:
// the same text appears when a script is printed with `cat`, and an operator
// who turns echo off, or pastes something encoded, leaves nothing to match.

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
)

// Matcher reports the first pattern a line matches. *cmdguard.Guard satisfies
// it with Blocked; the indirection keeps this package free of that dependency
// and lets a test supply its own.
type Matcher interface {
	Blocked(line string) (pattern string, blocked bool)
}

// SummaryMaxNotable bounds how many notable lines a summary carries. A
// recording with more is reported as such (NotableTruncated), never silently
// cut: fifty hits and five thousand are different findings.
const SummaryMaxNotable = 50

// SummaryMaxLine bounds one reconstructed line, both for matching and in the
// result. Terminal output can go megabytes without a newline (a progress bar,
// a binary dumped to the screen); a line that long is not a command.
const SummaryMaxLine = 400

// Notable is one line of recorded output that a deny pattern matches.
type Notable struct {
	Pattern string `json:"pattern"`
	// AtSeconds is the recording time at which the line BEGAN, so a player
	// that seeks there shows it being typed rather than already scrolled past.
	// Always 0 for a plain transcript, which has no timing.
	AtSeconds float64 `json:"at_seconds"`
	Line      string  `json:"line"`
}

// Summary is what one recording says about itself.
type Summary struct {
	Width  int `json:"width,omitempty"`
	Height int `json:"height,omitempty"`
	// DurationSeconds is the time of the last output event.
	DurationSeconds float64 `json:"duration_seconds"`
	Events          int     `json:"events"`
	OutputBytes     int64   `json:"output_bytes"`
	Lines           int     `json:"lines"`
	// LongestIdleSeconds is the longest gap between two output events, and
	// LongestIdleAtSeconds where it began. Output only: a recording holds no
	// keystrokes, so this is "nothing appeared", not "nothing was typed".
	LongestIdleSeconds   float64   `json:"longest_idle_seconds"`
	LongestIdleAtSeconds float64   `json:"longest_idle_at_seconds"`
	Notable              []Notable `json:"notable"`
	// NotableTruncated: more lines matched than SummaryMaxNotable.
	NotableTruncated bool `json:"notable_truncated"`
	// Truncated: matching stopped at the byte bound. The counts above still
	// cover the whole recording; lines past the bound were not examined.
	Truncated bool `json:"truncated"`
}

// lineScanner turns a stream of output chunks into lines and offers each to a
// Matcher. It is shared by the timed (asciicast) and untimed (transcript)
// summaries, so a line means the same thing in both.
type lineScanner struct {
	m        Matcher
	budget   int // bytes still examined for matches; <= 0 once spent
	line     []byte
	lineAt   float64
	lineOpen bool
	overlong bool
	sum      *Summary
}

// feed consumes one chunk that arrived at time t.
func (ls *lineScanner) feed(data string, t float64) {
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch c {
		case '\n':
			ls.sum.Lines++
			ls.flush()
		case '\r':
			// A bare carriage return redraws the line in place (a progress
			// bar, a shell's line editor); CRLF is the ordinary line end. In
			// both cases what has accumulated is a complete thing to look at.
			ls.flush()
		case '\b':
			// A terminal's echo of Backspace: what was typed and then erased
			// is not what was run.
			if n := len(ls.line); n > 0 {
				ls.line = ls.line[:n-1]
			}
		default:
			if !ls.lineOpen {
				ls.lineOpen, ls.lineAt = true, t
			}
			if len(ls.line) < SummaryMaxLine*4 { // raw bytes, before escapes are stripped
				ls.line = append(ls.line, c)
			} else {
				ls.overlong = true
			}
		}
	}
}

// flush offers the accumulated line to the matcher and starts the next one.
func (ls *lineScanner) flush() {
	raw, at, overlong := ls.line, ls.lineAt, ls.overlong
	ls.line, ls.lineOpen, ls.overlong = ls.line[:0], false, false
	if len(raw) == 0 || ls.m == nil {
		return
	}
	if ls.budget <= 0 {
		ls.sum.Truncated = true
		return
	}
	ls.budget -= len(raw)
	text := sanitizeSnippet(string(raw))
	if text == "" {
		return
	}
	if len(text) > SummaryMaxLine {
		text, overlong = text[:SummaryMaxLine], true
	}
	pattern, hit := ls.m.Blocked(text)
	if !hit {
		return
	}
	if len(ls.sum.Notable) >= SummaryMaxNotable {
		ls.sum.NotableTruncated = true
		return
	}
	if overlong {
		text += "…"
	}
	ls.sum.Notable = append(ls.sum.Notable, Notable{Pattern: pattern, AtSeconds: at, Line: text})
}

// SummarizeASCIICast summarizes an asciicast v2 stream. r must already be
// plaintext (Open a sealed recording first). m may be nil: the summary then
// carries no notable lines, which a caller must not present as "none found".
//
// The counts cover the whole recording. Matching examines at most maxBytes of
// output and says so (Truncated) rather than reading as a clean result. As
// with SearchASCIICast, a torn final line from a killed session is tolerated
// and any other read error — in particular a sealed recording that fails
// authentication — is returned, not summarized around.
func SummarizeASCIICast(r io.Reader, maxBytes int, m Matcher) (Summary, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	sum := Summary{Notable: []Notable{}}
	ls := &lineScanner{m: m, budget: maxBytes, sum: &sum}

	header, herr := br.ReadString('\n')
	var h struct {
		Width  int `json:"width"`
		Height int `json:"height"`
	}
	if json.Unmarshal([]byte(header), &h) == nil {
		sum.Width, sum.Height = h.Width, h.Height
	}
	if herr != nil {
		if errors.Is(herr, io.EOF) || errors.Is(herr, io.ErrUnexpectedEOF) {
			return sum, nil
		}
		return Summary{}, herr
	}

	last, first := 0.0, true
	for {
		line, rerr := br.ReadString('\n')
		var raw [3]json.RawMessage
		var t float64
		var typ, data string
		if json.Unmarshal([]byte(line), &raw) == nil &&
			json.Unmarshal(raw[0], &t) == nil &&
			json.Unmarshal(raw[1], &typ) == nil && typ == "o" &&
			json.Unmarshal(raw[2], &data) == nil {
			sum.Events++
			sum.OutputBytes += int64(len(data))
			if !first && t-last > sum.LongestIdleSeconds {
				sum.LongestIdleSeconds, sum.LongestIdleAtSeconds = t-last, last
			}
			if t > sum.DurationSeconds {
				sum.DurationSeconds = t
			}
			last, first = t, false
			ls.feed(data, t)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				break
			}
			return Summary{}, rerr
		}
	}
	ls.flush() // a session that ended mid-line still typed that line
	return sum, nil
}

// SummarizeLines summarizes a plain-text transcript (a WinRM, exec or
// Kubernetes run): its size, its lines, and the lines a deny pattern matches.
// There is no timing in a transcript, so no duration, no idle gap, and every
// Notable.AtSeconds is 0.
func SummarizeLines(r io.Reader, maxBytes int, m Matcher) (Summary, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	sum := Summary{Notable: []Notable{}}
	ls := &lineScanner{m: m, budget: maxBytes, sum: &sum}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := br.Read(buf)
		if n > 0 {
			sum.OutputBytes += int64(n)
			ls.feed(string(buf[:n]), 0)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				break
			}
			return Summary{}, rerr
		}
	}
	ls.flush()
	return sum, nil
}
