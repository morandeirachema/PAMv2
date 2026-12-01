package recording

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// patterns is a Matcher over a list of regular expressions, standing in for
// the command guard.
type patterns []*regexp.Regexp

func (p patterns) Blocked(line string) (string, bool) {
	for _, re := range p {
		if re.MatchString(line) {
			return re.String(), true
		}
	}
	return "", false
}

func deny(exprs ...string) patterns {
	var p patterns
	for _, e := range exprs {
		p = append(p, regexp.MustCompile(e))
	}
	return p
}

// cast builds an asciicast v2 stream from (time, data) pairs.
func cast(events ...any) string {
	var b strings.Builder
	b.WriteString(`{"version":2,"width":132,"height":43}` + "\n")
	for i := 0; i+1 < len(events); i += 2 {
		// json.Marshal, not %q: Go's quoting writes an escape character as
		// \x1b, which is not JSON, and the event would be skipped unread.
		data, _ := json.Marshal(events[i+1])
		fmt.Fprintf(&b, "[%v,\"o\",%s]\n", events[i], data)
	}
	return b.String()
}

// TestSummarizeASCIICast is the phase in one test: a session that lists a
// directory, sits idle, then wipes one. The summary says how long it ran, how
// much it produced, where the gap was, and — with the time to seek to — the
// one line a deny pattern matches.
func TestSummarizeASCIICast(t *testing.T) {
	rec := cast(
		0.5, "$ ",
		1.0, "l", 1.1, "s", 1.2, "\r\n",
		1.3, "notes.txt  build\r\n$ ",
		95.0, "r", 95.1, "m", 95.2, " -rf", 95.3, " build", 95.4, "\r\n",
		96.0, "$ ",
		97.5, "exit\r\n",
	)
	sum, err := SummarizeASCIICast(strings.NewReader(rec), 1<<20, deny(`rm\s+-rf`))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Width != 132 || sum.Height != 43 {
		t.Fatalf("terminal = %dx%d, want 132x43", sum.Width, sum.Height)
	}
	if sum.Events != 12 || sum.DurationSeconds != 97.5 || sum.Lines != 4 {
		t.Fatalf("events %d duration %v lines %d, want 12, 97.5, 4", sum.Events, sum.DurationSeconds, sum.Lines)
	}
	// The gap between the prompt at 1.3 and the next keystroke at 95.0.
	if sum.LongestIdleAtSeconds != 1.3 || sum.LongestIdleSeconds < 93.6 || sum.LongestIdleSeconds > 93.8 {
		t.Fatalf("longest idle = %v at %v, want ~93.7 at 1.3", sum.LongestIdleSeconds, sum.LongestIdleAtSeconds)
	}
	if len(sum.Notable) != 1 {
		t.Fatalf("notable = %+v, want exactly the rm line", sum.Notable)
	}
	n := sum.Notable[0]
	// The line was typed a byte at a time across five writes; it is matched
	// whole, and timed from where it BEGAN — the prompt that preceded it.
	if n.Line != "$ rm -rf build" || n.Pattern != `rm\s+-rf` || n.AtSeconds != 1.3 {
		t.Fatalf("notable = %+v", n)
	}
	if sum.Truncated || sum.NotableTruncated {
		t.Fatalf("a small recording reported truncation: %+v", sum)
	}
}

// TestSummaryReadsWhatWasRunNotWhatWasTyped: a command corrected with
// Backspace before Enter is matched as it stood when it ran, and terminal
// colour codes do not hide or fake a match.
func TestSummaryReadsWhatWasRunNotWhatWasTyped(t *testing.T) {
	// Typed "rm -rf /", erased back to "rm -r", finished as "rm -ri x".
	rec := cast(
		1.0, "$ rm -rf /",
		2.0, "\b \b\b \b\b \b", // three backspaces as a shell echoes them
		3.0, "i x\r\n",
		4.0, "\x1b[31mshut\x1b[0mdown -h now\r\n", // coloured output splitting a word
	)
	sum, err := SummarizeASCIICast(strings.NewReader(rec), 1<<20, deny(`rm\s+-rf`, `shutdown`))
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Notable) != 1 || sum.Notable[0].Pattern != "shutdown" || sum.Notable[0].Line != "shutdown -h now" {
		t.Fatalf("notable = %+v, want only the shutdown line, with its colour codes gone", sum.Notable)
	}
}

// TestSummaryWithoutAMatcherFindsNothingAndSaysNothing: no deny list is not
// "no notable lines" — the caller is told nothing was looked for by the
// absence of patterns, and the counts are still there.
func TestSummaryWithoutAMatcherFindsNothingAndSaysNothing(t *testing.T) {
	sum, err := SummarizeASCIICast(strings.NewReader(cast(1.0, "$ rm -rf /\r\n")), 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Notable == nil || len(sum.Notable) != 0 || sum.Events != 1 || sum.Lines != 1 {
		t.Fatalf("summary = %+v", sum)
	}
}

// TestSummaryBoundsAreReported: more hits than the cap, and more output than
// the byte bound, each say so instead of reading as a complete answer — and
// the counts still cover the whole recording.
func TestSummaryBoundsAreReported(t *testing.T) {
	var ev []any
	for i := 0; i < SummaryMaxNotable+25; i++ {
		ev = append(ev, float64(i), fmt.Sprintf("$ rm -rf dir%d\r\n", i))
	}
	sum, err := SummarizeASCIICast(strings.NewReader(cast(ev...)), 1<<20, deny(`rm\s+-rf`))
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Notable) != SummaryMaxNotable || !sum.NotableTruncated || sum.Truncated {
		t.Fatalf("notable %d truncated %v/%v, want the cap and NotableTruncated only", len(sum.Notable), sum.NotableTruncated, sum.Truncated)
	}
	if sum.Lines != SummaryMaxNotable+25 || sum.Events != SummaryMaxNotable+25 {
		t.Fatalf("counts stopped at the cap: lines %d events %d", sum.Lines, sum.Events)
	}

	// A 64-byte matching budget: the early line is found, the late one is not
	// examined, and the summary says matching was cut short.
	rec := cast(1.0, "$ rm -rf early\r\n", 2.0, strings.Repeat("x", 200)+"\r\n", 3.0, "$ rm -rf late\r\n")
	sum, err = SummarizeASCIICast(strings.NewReader(rec), 64, deny(`rm\s+-rf`))
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Notable) != 1 || sum.Notable[0].Line != "$ rm -rf early" || !sum.Truncated {
		t.Fatalf("bounded summary = %+v, want the early line and Truncated", sum)
	}
	if sum.Events != 3 || sum.Lines != 3 {
		t.Fatalf("counts stopped at the byte bound: %+v", sum)
	}
}

// TestSummaryToleratesATornTailAndRefusesABrokenRead: a session killed
// mid-write leaves a torn last line, which is summarized as far as it got —
// including a command typed but never followed by Enter. A real read error is
// returned, never summarized around.
func TestSummaryToleratesATornTailAndRefusesABrokenRead(t *testing.T) {
	torn := cast(1.0, "$ rm -rf /data") + `[2.0,"o","\r\n$ more`
	sum, err := SummarizeASCIICast(strings.NewReader(torn), 1<<20, deny(`rm\s+-rf`))
	if err != nil {
		t.Fatalf("a torn tail failed the summary: %v", err)
	}
	if len(sum.Notable) != 1 || sum.Notable[0].Line != "$ rm -rf /data" || sum.Events != 1 {
		t.Fatalf("torn-tail summary = %+v", sum)
	}

	boom := errors.New("authentication failed")
	_, err = SummarizeASCIICast(&failingReader{data: cast(1.0, "$ ls\r\n"), err: boom}, 1<<20, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("a failed read = %v, want it returned", err)
	}
}

// failingReader serves data, then fails with err instead of EOF.
type failingReader struct {
	data string
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.data == "" {
		return 0, f.err
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

// TestSummarizeLines covers a plain transcript: no timing, the same lines.
func TestSummarizeLines(t *testing.T) {
	transcript := "PS> Get-Service\r\nRunning  Spooler\r\nPS> format c: /q\r\n"
	sum, err := SummarizeLines(strings.NewReader(transcript), 1<<20, deny(`(?i)format\s+c:`))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Lines != 3 || sum.OutputBytes != int64(len(transcript)) || sum.DurationSeconds != 0 || sum.Events != 0 {
		t.Fatalf("transcript summary = %+v", sum)
	}
	if len(sum.Notable) != 1 || sum.Notable[0].Line != "PS> format c: /q" || sum.Notable[0].AtSeconds != 0 {
		t.Fatalf("notable = %+v", sum.Notable)
	}
}
