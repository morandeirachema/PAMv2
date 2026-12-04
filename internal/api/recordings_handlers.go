package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"time"

	"github.com/morandeirachema/pamv2/internal/recording"
	"github.com/morandeirachema/pamv2/internal/report"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
)

// --- session-recording playback (Phase 26) ---
//
// Recordings are written to disk by the SSH/WinRM/PostgreSQL proxies (asciicast
// .cast), the WinRM run endpoint (.winrm.log transcripts), the Kubernetes
// broker (.k8s.log, Phase 155), post-session forensic reconstructions
// (.forensics.log, Phase 157) and, with SFTP
// content capture on, per-transferred-file .sftp chunk logs (Phase 59); their
// SHA-256 is written to the audit trail as they close. These handlers are the
// replay side: list what is stored and serve one recording, recomputing its
// hash and reporting whether that hash appears in the audit trail — so a file
// tampered on disk is visibly flagged at playback. An .sftp artifact serves as
// the reconstructed file content by default (what actually moved), or as its
// raw chunk log with ?raw=1.

// recordingMaxList caps the playback listing at the newest entries; the full
// archive stays on disk.
const recordingMaxList = 500

// recordingNameRe matches the filenames the recorders produce (the sanitized
// alphabet plus the .cast / .winrm.log / .ssh.log / .k8s.log / .forensics.log
// / .sftp suffixes). Anything else — a
// path separator, a dotfile like the .chain head — is refused, which also
// forecloses traversal: no accepted name can leave the recording directory.
var recordingNameRe = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9._@-]*\.(cast|winrm\.log|ssh\.log|k8s\.log|forensics\.log|probe\.log|sftp|guac)$`)

// recordingAuditActionList names every audit action that stamps a recording's
// file and SHA-256: proxied sessions, WinRM runs, SFTP content capture, and
// the portal's recordings of RDP/VNC desktops (Phase 258).
var recordingAuditActionList = []string{"session.record", "winrm.run", "sftp.file_recorded", "rdp.record", "vnc.record"}

var recordingAuditActions = func() map[string]bool {
	m := map[string]bool{}
	for _, a := range recordingAuditActionList {
		m[a] = true
	}
	return m
}()

// recordingInfo is one stored session recording in the playback listing.
// Target and Actor are resolved from the audit trail rather than parsed out of
// the file name (Phase 48): with PAM_RECORDING_OPAQUE_NAMES the name carries no
// metadata at all, so the audited session.record / winrm.run event is the only
// place that mapping exists. They are empty when no audit event names the file.
type recordingInfo struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Kind     string    `json:"kind"` // asciicast (timed replay) | transcript (plain text)
	Target   string    `json:"target,omitempty"`
	Actor    string    `json:"actor,omitempty"`
}

// recordingOwnerWindow is how far back the recordings listing looks to attribute
// a file to a target and actor. Deliberately modest, and deliberately not
// store.MaxAuditPage: this runs on every console refresh, and reading five
// thousand rows with their full detail text to label at most five hundred
// entries is a poor trade for a screen that degrades gracefully.
const recordingOwnerWindow = 2000

// recordingOwners maps recording file names to the target and actor recorded in
// the audit trail. The recorders write `file:<path-or-name>` into
// session.record / winrm.run / sftp.file_recorded, so this reverses that: it
// reads a window of recent audit events and indexes by base name (the SSH proxy
// logs a full path, the DB proxy, WinRM and SFTP capture a bare name — indexing
// by base covers them all).
//
// `want` is the set of file names the listing actually needs. It lets the scan
// stop as soon as every one is resolved, which is the common case: the listing
// shows the newest recordings, and their audit events are the newest too. The
// window is bounded by store.MaxAuditPage so one console request can never pull
// an unbounded slice of the audit table into memory.
//
// The bound used to be a bare 2000, which was worse than it looked: pgstore
// silently answered any request above 500 with 100 events, so this resolved
// owners for the newest hundred events in production while resolving all 2000
// against the in-memory store the tests use. The store contract now pins those
// semantics (asking for more never returns less), so the bound means what it
// says — which is exactly why it must be chosen deliberately rather than set to
// the maximum. The early exit only fires once EVERY listed name is resolved, so
// a single recording with no `session.record` event (pruned, or predating the
// feature) makes every request read the full window. A page an order of
// magnitude above the listing cap is enough to attribute the newest recordings
// while keeping the cost of a console refresh bounded; anything older degrades
// to a name with no target or actor, which is how this function has always
// failed.
//
// Best-effort by design: a failed audit read returns an empty map so the
// listing still renders (degraded to names only) instead of erroring.
func (s *Server) recordingOwners(r *http.Request, want map[string]bool) map[string][2]string {
	out := map[string][2]string{}
	events, err := s.store.ListAudit(r.Context(), recordingOwnerWindow)
	if err != nil {
		return out
	}
	for _, e := range events {
		if len(want) > 0 && len(out) == len(want) {
			break // every listed recording is accounted for
		}
		if !recordingAuditActions[e.Action] {
			continue
		}
		var file, target string
		for _, f := range strings.Fields(e.Detail) {
			switch {
			case strings.HasPrefix(f, "file:"):
				file = filepath.Base(strings.TrimPrefix(f, "file:"))
			case strings.HasPrefix(f, "target:"):
				target = strings.TrimPrefix(f, "target:")
			}
		}
		// Newest-first: the first event naming a file wins, so a later re-use of
		// a name (which the timestamp prefix makes near-impossible) can't
		// relabel an older recording.
		if file == "" {
			continue
		}
		if len(want) > 0 && !want[file] {
			continue // an audit event for a recording this listing does not show
		}
		if _, seen := out[file]; !seen {
			out[file] = [2]string{target, e.Actor}
		}
	}
	return out
}

// recordingKind classifies a recording filename for the listing/player:
// asciicast files replay with timing, transcripts render at once, and "file"
// entries are captured SFTP file content, offered as a download.
func recordingKind(name string) string {
	switch {
	case strings.HasSuffix(name, ".winrm.log"), strings.HasSuffix(name, ".ssh.log"), strings.HasSuffix(name, ".k8s.log"):
		return "transcript"
	case strings.HasSuffix(name, ".forensics.log"):
		return "forensics"
	case strings.HasSuffix(name, ".probe.log"):
		return "probe" // a Windows session probe's metadata stream (Phase 271)
	case strings.HasSuffix(name, ".sftp"):
		return "file"
	case strings.HasSuffix(name, ".guac"):
		return "guacamole" // an RDP/VNC instruction stream (Phase 258)
	}
	return "asciicast"
}

// listRecordings returns the stored session recordings, newest first. A missing
// or unconfigured recording directory lists as empty rather than erroring, so
// the console screen degrades gracefully on a fresh deploy. Requires CapReadAudit.
func (s *Server) listRecordings(w http.ResponseWriter, r *http.Request) {
	out := []recordingInfo{}
	entries, err := os.ReadDir(s.recordingDir)
	if err != nil {
		if s.recordingDir == "" || os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, out)
			return
		}
		writeError(w, http.StatusInternalServerError, "recordings unavailable")
		return
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !recordingNameRe.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, recordingInfo{
			Name: e.Name(), Size: fi.Size(), Modified: fi.ModTime().UTC(), Kind: recordingKind(e.Name()),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified.After(out[j].Modified) })
	if len(out) > recordingMaxList {
		out = out[:recordingMaxList]
	}
	// Resolve owners only for the recordings actually being returned, so the
	// audit scan can stop early instead of always walking the whole window.
	want := make(map[string]bool, len(out))
	for _, rec := range out {
		want[rec.Name] = true
	}
	owners := s.recordingOwners(r, want)
	for i := range out {
		who := owners[out[i].Name]
		out[i].Target, out[i].Actor = who[0], who[1]
	}
	writeJSON(w, http.StatusOK, out)
}

// recordingStampScan bounds how many rows mentioning a hash are read per
// action. The stamping row is the oldest of them (FindAuditEvents is oldest
// first), so the bound only limits how many identical-content files one
// verdict will look through.
const recordingStampScan = 200

// recordingStamped reports whether an audit row with one of actions attests
// that the stored file `name` has SHA-256 `sum`: its own `file:` field names
// the file and its own `sha256:` field carries the hash.
//
// Until Phase 290 playback asked the store whether `sha256:<sum>` appeared
// anywhere in such a row's detail. That was two holes. The proxy's winrm.run
// row carries the operator's command, quoted but with its colons intact, so
// typing `sha256:<hash>` as a WinRM command planted a row that vouched for
// any file with that hash; and because no file name was compared, two
// genuinely audited recordings could be swapped on disk and each still
// replayed as audited. Both needed write access to the recording directory —
// which is exactly the attacker tamper evidence exists for.
//
// The fields are read with report.Field, which does not look inside a quoted
// value, and the file is compared by base name: the SSH proxy audits a full
// path, the other recorders a bare name.
func (s *Server) recordingStamped(ctx context.Context, actions []string, name, sum string) bool {
	return s.recordingStampEvent(ctx, actions, name, sum) != nil
}

// recordingStampEvent is recordingStamped for a caller that needs the row
// itself — the summary reads the session id off it (Phase 297) — or nil when
// no row stamps this file with this hash.
func (s *Server) recordingStampEvent(ctx context.Context, actions []string, name, sum string) *store.AuditEvent {
	for _, action := range actions {
		events, err := s.store.FindAuditEvents(ctx, action, "sha256:"+sum, recordingStampScan)
		if err != nil {
			continue // unverifiable is reported as not audited, never as audited
		}
		for i := range events {
			e := &events[i]
			if report.Field(e.Detail, "sha256") == sum && filepath.Base(report.Field(e.Detail, "file")) == name {
				return e
			}
		}
	}
	return nil
}

// recordingSessionEvent is one audit row of the session a recording belongs to.
type recordingSessionEvent struct {
	TS     time.Time `json:"ts"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

// recordingSessionOut is everything else the session that produced a
// recording wrote to the trail (Phase 297), found by the session id on the
// row that stamped the recording.
type recordingSessionOut struct {
	ID string `json:"id"`
	// Events are the session's rows, oldest first: the proxy's own (start,
	// commands, transfers, forwards, the stamp, end) and the supervisory ones
	// that name the session (watched, suspended, a step-up decided, killed).
	Events []recordingSessionEvent `json:"events"`
	// Counts is rows per action over ALL of them, including any past the cap.
	Counts map[string]int `json:"counts"`
	// Truncated: more rows than recordingSessionMaxEvents, or a session that
	// began before the window this looks back over.
	Truncated bool `json:"truncated"`
}

// recordingSessionMaxEvents bounds the rows a summary returns for a session.
const recordingSessionMaxEvents = 500

// recordingSessionWindow bounds how far before a recording's stamp the trail
// is read for its session's rows. A session is bounded in practice by
// PAM_SESSION_MAX_MIN; one that outlived this is reported as truncated.
const recordingSessionWindow = 24 * time.Hour

// sessionTrail collects the rows of session sid around the row that stamped
// its recording. It reads the trail from the session's start — found by the
// id on its start row — to a little after the stamp, and keeps the rows whose
// own session field is sid. That field is read quote-aware
// (session.AuditIDOf), so an id typed inside a command is not a match.
func (s *Server) sessionTrail(ctx context.Context, sid string, stamp time.Time) (*recordingSessionOut, error) {
	out := &recordingSessionOut{ID: sid, Events: []recordingSessionEvent{}, Counts: map[string]int{}}
	since := stamp.Add(-recordingSessionWindow)
	started := false
	for _, action := range []string{"session.start", "db.session.start"} {
		starts, err := s.store.FindAuditEvents(ctx, action, session.AuditField+sid, 8)
		if err != nil {
			return nil, err
		}
		for _, e := range starts {
			if session.AuditIDOf(e.Detail) != sid {
				continue
			}
			started = true
			if e.TS.After(since) {
				since = e.TS
			}
		}
	}
	if !started {
		// No start row in reach: either it predates the window or the trail
		// was pruned. What is found is still shown, marked incomplete.
		out.Truncated = true
	}
	// The stamp is written as the recording closes; session.end and a
	// supervisor's kill row land within moments of it.
	events, err := s.store.ExportAudit(ctx, since.Add(-time.Second), stamp.Add(5*time.Minute))
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		if session.AuditIDOf(e.Detail) != sid {
			continue
		}
		out.Counts[e.Action]++
		if len(out.Events) >= recordingSessionMaxEvents {
			out.Truncated = true
			continue
		}
		out.Events = append(out.Events, recordingSessionEvent{TS: e.TS, Actor: e.Actor, Action: e.Action, Detail: e.Detail})
	}
	return out, nil
}

// playRecording serves one stored recording for replay. Before any byte leaves,
// the file's SHA-256 is recomputed and checked against the audit trail (the
// value stamped by session.record / winrm.run when the recording was written) —
// the verdict travels in X-PAM-Recording-Audited so the player can flag a
// tampered or never-audited file — and the playback itself is audited
// (session.playback). The hash and the served body cover the same byte range,
// so a recording still being written replays as a consistent prefix. Requires
// CapReadAudit.
func (s *Server) playRecording(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !recordingNameRe.MatchString(name) {
		writeError(w, http.StatusUnprocessableEntity, "not a recording name")
		return
	}
	f, err := os.Open(filepath.Join(s.recordingDir, name)) // #nosec G304 -- name is validated against recordingNameRe above and joined under the recording dir
	if err != nil {
		writeError(w, http.StatusNotFound, "no such recording")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "no such recording")
		return
	}

	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.NewSectionReader(f, 0, fi.Size())); err != nil {
		writeError(w, http.StatusInternalServerError, "recording unreadable")
		return
	}
	sum := hex.EncodeToString(hasher.Sum(nil))

	// Tamper evidence: did a row STAMP this file with this hash? Proxied
	// sessions audit session.record; WinRM run transcripts audit winrm.run;
	// SFTP content capture audits sftp.file_recorded. See recordingStamped
	// for why "the hash appears somewhere in the trail" was not that question.
	audited := s.recordingStamped(r.Context(), recordingAuditActionList, name, sum)
	// Provenance (Phase 283): a recording put back from an archive is
	// vouched for by its import row, not by a row written when it was
	// recorded — on another deployment, there is none. It replays as
	// imported, and is never reported as audited on that strength alone.
	imported := !audited && s.recordingStamped(r.Context(), []string{"recording.imported"}, name, sum)

	// Fail CLOSED, before a byte leaves. This is a read of KEK-protected material
	// — a sealed recording is everything the operator typed and saw, and since
	// Phase 59 a .sftp artifact reconstructs the actual content of a transferred
	// file, which can be a secret outright. Every other path that hands over
	// protected material refuses when the durable audit is unavailable (reveal,
	// checkout, app-secret, MFA enrolment, break-glass, token exchange, the
	// viewer's session start, both proxies' session start); playback was the one
	// that did not, so an audit outage made the whole recording archive readable
	// with no record of who read it. Invariant §6.4.
	if !s.mustAudit(w, r.Context(), "session.playback",
		fmt.Sprintf("file:%s bytes:%d sha256:%s audited:%t imported:%t", name, fi.Size(), sum, audited, imported)) {
		return
	}

	s.longTransfer(w) // a large recording does not fit the server's 30s write timeout
	contentType := "application/x-asciicast; charset=utf-8"
	switch recordingKind(name) {
	case "transcript":
		contentType = "text/plain; charset=utf-8"
	case "file":
		contentType = "application/x-ndjson; charset=utf-8" // the raw chunk log (?raw=1)
	case "guacamole":
		contentType = "application/octet-stream" // Guacamole protocol text, replayed by Guacamole.SessionRecording
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-PAM-Recording-SHA256", sum)
	w.Header().Set("X-PAM-Recording-Audited", strconv.FormatBool(audited))
	w.Header().Set("X-PAM-Recording-Imported", strconv.FormatBool(imported))

	// Captured SFTP file content (Phase 59): by default serve the RECONSTRUCTED
	// bytes — what actually moved — decrypting the artifact if it is sealed;
	// ?raw=1 falls through to the generic paths below and serves the chunk log
	// itself (the full wire truth, including overlapping rewrites). Only an
	// affirmative value selects raw: reading "any value at all" made ?raw=0
	// mean raw, which is the opposite of what it says.
	if recordingKind(name) == "file" && !truthyParam(r.URL.Query().Get("raw")) {
		s.serveSFTPContent(w, r, f, fi.Size(), name)
		return
	}

	// A sealed recording (Phase 41) is decrypted on the way out. Detection is per
	// file, by its magic prefix, so recordings written before encryption was turned
	// on still replay — and the hash above still covers the STORED bytes, which is
	// what the audit trail attests to.
	head := make([]byte, recording.HeaderLen)
	if n, _ := f.ReadAt(head, 0); recording.IsSealed(head[:n]) {
		pr, oerr := recording.Open(r.Context(), io.NewSectionReader(f, 0, fi.Size()), s.vault, name)
		if oerr != nil {
			s.log.Error("recording decrypt", "file", name, "err", oerr)
			writeError(w, http.StatusInternalServerError, "recording could not be decrypted")
			return
		}
		w.Header().Set("X-PAM-Recording-Encrypted", "true")
		if _, cerr := io.Copy(w, pr); cerr != nil {
			// The prefix is already on the wire; log rather than rewrite the status.
			s.log.Warn("recording replay ended early", "file", name, "err", cerr)
		}
		return
	}
	http.ServeContent(w, r, "", fi.ModTime(), io.NewSectionReader(f, 0, fi.Size()))
}

// recordingSearchMaxBytes bounds how much reconstructed output text one
// recording contributes to a search — long enough for a realistic
// interactive session, far smaller than the SFTP reconstruction bound
// (terminal text is orders of magnitude less dense than a transferred file).
// A recording longer than this is searched up to the bound and reported
// truncated (recording.SearchASCIICast), never silently.
const recordingSearchMaxBytes = 8 << 20 // 8 MiB

// recordingSearchQueryMin/Max bound the query itself: long enough to avoid a
// one- or two-character query matching almost everything and costing a
// snippet computation per hit, short enough that a search cannot smuggle an
// oversized string into the audit trail.
const recordingSearchQueryMin = 3
const recordingSearchQueryMax = 200

// recordingSearchHit is one matching recording in a search response.
// MatchSeconds is the asciicast player time of the first match — the console
// seeks playback there directly rather than making an auditor scrub for it.
type recordingSearchHit struct {
	Name         string    `json:"name"`
	Target       string    `json:"target,omitempty"`
	Actor        string    `json:"actor,omitempty"`
	Modified     time.Time `json:"modified"`
	Matches      int       `json:"matches"`
	Snippet      string    `json:"snippet"`
	MatchSeconds float64   `json:"match_seconds"`
	Truncated    bool      `json:"truncated"`
}

// searchRecordings searches stored SSH session recordings (asciicast) for a
// text query and returns the matching ones, newest first. Scope is
// deliberately narrow: RDP/VNC recordings have no text layer to search
// (guacd's native binary protocol — an OCR pass is a follow-on), and WinRM
// transcripts, though plain text, are out of scope for this pass too.
// Requires CapReadAudit — the same capability that already lets a holder
// list and play back every stored recording, so search discloses nothing a
// holder could not already reach by opening each recording in turn; it only
// makes finding it faster.
func (s *Server) searchRecordings(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) < recordingSearchQueryMin {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("q must be at least %d characters", recordingSearchQueryMin))
		return
	}
	if len(query) > recordingSearchQueryMax {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("q must be at most %d characters", recordingSearchQueryMax))
		return
	}

	entries, err := os.ReadDir(s.recordingDir)
	if err != nil {
		if !(s.recordingDir == "" || os.IsNotExist(err)) {
			writeError(w, http.StatusInternalServerError, "recordings unavailable")
			return
		}
		entries = nil
	}
	type candidate struct {
		name string
		mod  time.Time
	}
	var cands []candidate
	for _, e := range entries {
		// asciicast only (see the doc comment above) — a name that also
		// satisfies the general recording-name allowlist, defense in depth
		// against a stray same-suffixed file that is not one of ours.
		// asciicast and, since Phase 271, probe metadata streams — the two
		// kinds whose content a search can answer over.
		if !e.Type().IsRegular() || !(strings.HasSuffix(e.Name(), ".cast") || strings.HasSuffix(e.Name(), ".probe.log")) || !recordingNameRe.MatchString(e.Name()) {
			continue
		}
		fi, ferr := e.Info()
		if ferr != nil {
			continue
		}
		cands = append(cands, candidate{e.Name(), fi.ModTime()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	if len(cands) > recordingMaxList {
		cands = cands[:recordingMaxList]
	}

	hits := []recordingSearchHit{}
	want := map[string]bool{}
	for _, c := range cands {
		res, ok := s.searchOneRecording(r.Context(), c.name, query)
		if !ok {
			continue
		}
		hits = append(hits, recordingSearchHit{
			Name: c.name, Modified: c.mod.UTC(), Matches: res.Matches, Snippet: res.Snippet,
			MatchSeconds: res.MatchSeconds, Truncated: res.Truncated,
		})
		want[c.name] = true
	}
	owners := s.recordingOwners(r, want)
	for i := range hits {
		who := owners[hits[i].Name]
		hits[i].Target, hits[i].Actor = who[0], who[1]
	}

	// Fail CLOSED, immediately before the results are disclosed — computed
	// first rather than audited first so the one audit row can also carry
	// what the query found. The query itself is the sensitive fact (a search
	// for "aws_secret_access_key" across every stored session is a signal
	// worth an auditor seeing in its own right, independent of whether it hit
	// anything), the same invariant playback holds for the content it
	// discloses (§6.4): an audit outage must not make the whole recording
	// archive searchable with no durable record of who searched for what.
	if !s.mustAudit(w, r.Context(), "session.search",
		fmt.Sprintf("query:%s scanned:%d matched:%d", auditField(query, recordingSearchQueryMax), len(cands), len(hits))) {
		return
	}
	writeJSON(w, http.StatusOK, hits)
}

// searchOneRecording opens one candidate recording (decrypting it first if it
// is sealed, exactly as playback does — recording.Open handles both formats
// transparently) and searches its reconstructed output. A recording that
// cannot be opened, decrypted or parsed is logged and skipped rather than
// failing the whole search — one corrupt or foreign file must not hide every
// other recording's results — except for the tamper-evidence question
// itself, which recording.SearchASCIICast already refuses to swallow: a
// sealed recording that fails authentication surfaces as an error here too,
// and is logged rather than silently reported as "no matches".
func (s *Server) searchOneRecording(ctx context.Context, name, query string) (recording.SearchResult, bool) {
	f, err := os.Open(filepath.Join(s.recordingDir, name)) // #nosec G304 -- name is validated against recordingNameRe by the caller
	if err != nil {
		return recording.SearchResult{}, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return recording.SearchResult{}, false
	}
	pr, err := recording.Open(ctx, io.NewSectionReader(f, 0, fi.Size()), s.vault, name)
	if err != nil {
		s.log.Warn("recording search: skip unreadable recording", "file", name, "err", err)
		return recording.SearchResult{}, false
	}
	var res recording.SearchResult
	if strings.HasSuffix(name, ".probe.log") {
		res, err = recording.SearchLines(pr, recordingSearchMaxBytes, query)
	} else {
		res, err = recording.SearchASCIICast(pr, recordingSearchMaxBytes, query)
	}
	if err != nil {
		s.log.Warn("recording search: skip", "file", name, "err", err)
		return recording.SearchResult{}, false
	}
	return res, res.Matches > 0
}

// recordingSummaryOut is GET /api/recordings/{name}/summary: the facts the
// audit trail holds about a recording, then what the recording says about
// itself.
type recordingSummaryOut struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	SHA256   string    `json:"sha256"`
	// Audited / Imported are playback's own verdicts, computed the same way:
	// a row stamped this file with this hash, or an archive import vouches
	// for it.
	Audited  bool   `json:"audited"`
	Imported bool   `json:"imported"`
	Target   string `json:"target,omitempty"`
	Actor    string `json:"actor,omitempty"`
	// Patterns is how many deny patterns the content was examined against.
	// Zero means nothing was looked for — an empty `notable` then says
	// nothing about the session, and a reader must be able to tell.
	Patterns int `json:"patterns"`
	// Content is nil for a kind with no text to read (a desktop recording, a
	// captured file): the facts above are then the whole summary.
	Content *recording.Summary `json:"content,omitempty"`
	// Session is the rest of what the recording's session wrote to the trail
	// (Phase 297). Nil when the row that stamped the recording carries no
	// session id: a recording made before that phase, one made by a path that
	// does not stamp it yet, or a file no row stamps at all.
	Session *recordingSessionOut `json:"session,omitempty"`
}

// recordingSummary answers "what is in this recording?" without replaying it
// (Phase 296): duration, volume, the longest quiet stretch, and the lines of
// its output that the deployment's command deny patterns match, each with the
// time to seek the player to.
//
// It is the look back over the one place command control cannot see. A deny
// pattern refuses a discrete command on the exec, WinRM and SQL paths and is
// never applied inside an interactive PTY (a deliberate limit, not a gap); a
// recording of that PTY is where the same patterns can be run after the fact.
// What they find is a place to look, not a verdict — see recording/summary.go.
//
// The facts are derived from the file and the row that stamped it. The other
// audit rows of the same session are joined on the session id that row
// carries (Phase 297) — never on actor, target and time, which would
// misattribute two concurrent sessions — and are left out when it has none.
func (s *Server) recordingSummary(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !recordingNameRe.MatchString(name) {
		writeError(w, http.StatusUnprocessableEntity, "not a recording name")
		return
	}
	f, err := os.Open(filepath.Join(s.recordingDir, name)) // #nosec G304 -- name is validated against recordingNameRe above and joined under the recording directory
	if err != nil {
		writeError(w, http.StatusNotFound, "no such recording")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, "no such recording")
		return
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.NewSectionReader(f, 0, fi.Size())); err != nil {
		writeError(w, http.StatusInternalServerError, "recording unreadable")
		return
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	out := recordingSummaryOut{
		Name: name, Kind: recordingKind(name), Size: fi.Size(), Modified: fi.ModTime().UTC(), SHA256: sum,
		Patterns: s.cmdGuard.Size(),
	}
	stamp := s.recordingStampEvent(r.Context(), recordingAuditActionList, name, sum)
	out.Audited = stamp != nil
	out.Imported = !out.Audited && s.recordingStamped(r.Context(), []string{"recording.imported"}, name, sum)
	who := s.recordingOwners(r, map[string]bool{name: true})[name]
	out.Target, out.Actor = who[0], who[1]
	// The session's other rows, joined on the id its stamp carries — never on
	// actor, target and time, which two concurrent sessions share. A failed
	// read leaves the block out rather than failing the summary: the facts
	// and the content above do not depend on it.
	if stamp != nil {
		if sid := session.AuditIDOf(stamp.Detail); sid != "" {
			if trail, terr := s.sessionTrail(r.Context(), sid, stamp.TS); terr == nil {
				out.Session = trail
			} else {
				s.log.Warn("recording summary: session trail unavailable", "file", name, "err", terr)
			}
		}
	}

	// Only the two kinds that are text. A sealed one is decrypted exactly as
	// playback decrypts it; an authentication failure is an error, never an
	// empty summary.
	if out.Kind == "asciicast" || out.Kind == "transcript" {
		pr, oerr := recording.Open(r.Context(), io.NewSectionReader(f, 0, fi.Size()), s.vault, name)
		if oerr != nil {
			s.log.Error("recording summary: open", "file", name, "err", oerr)
			writeError(w, http.StatusInternalServerError, "recording could not be decrypted")
			return
		}
		var content recording.Summary
		if out.Kind == "asciicast" {
			content, err = recording.SummarizeASCIICast(pr, recordingSearchMaxBytes, s.cmdGuard)
		} else {
			content, err = recording.SummarizeLines(pr, recordingSearchMaxBytes, s.cmdGuard)
		}
		if err != nil {
			s.log.Error("recording summary: read", "file", name, "err", err)
			writeError(w, http.StatusInternalServerError, "recording could not be read")
			return
		}
		out.Content = &content
	}

	// Fail CLOSED before anything is disclosed, as search does: the notable
	// lines are verbatim session content, and an audit outage must not make
	// every recording summarizable with no record of who looked.
	notable := 0
	if out.Content != nil {
		notable = len(out.Content.Notable)
	}
	if !s.mustAudit(w, r.Context(), "session.summary",
		fmt.Sprintf("file:%s sha256:%s audited:%t patterns:%d notable:%d", name, sum, out.Audited, out.Patterns, notable)) {
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// truthyParam reads an affirmative query-string flag. Deliberately explicit:
// a flag that treats "0" and "false" as set is a footgun in a URL an auditor
// types by hand.
func truthyParam(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// sftpReconstructMax bounds the size of a reconstructed SFTP file the API will
// assemble in memory; a larger capture is still fully available as its chunk
// log (?raw=1), which streams.
const sftpReconstructMax = 32 << 20 // 32 MiB

// sftpDecodeMax bounds the stored artifact size the reconstruction path will
// read: base64+JSON framing (and the seal) inflate content by roughly a third,
// so this comfortably covers any artifact whose reconstruction can succeed.
const sftpDecodeMax = 96 << 20 // 96 MiB

// serveSFTPContent serves a captured SFTP artifact as the reconstructed file
// bytes: the chunk log is decrypted if sealed, decoded, and replayed in order
// (later writes to a range win, as on the real file). ?dir=up|down picks the
// direction for the rare read+write handle; unset, uploads win when present.
// The response carries the remote path, direction, and whether the result has
// holes capture never saw (served as zeros) or a torn tail from a killed
// session — evidence is labeled, never silently smoothed over.
func (s *Server) serveSFTPContent(w http.ResponseWriter, r *http.Request, f *os.File, size int64, name string) {
	if size > sftpDecodeMax {
		writeError(w, http.StatusRequestEntityTooLarge, "artifact too large to reconstruct; fetch the chunk log with ?raw=1")
		return
	}
	pr, err := recording.Open(r.Context(), io.NewSectionReader(f, 0, size), s.vault, name)
	if err != nil {
		s.log.Error("sftp artifact decrypt", "file", name, "err", err)
		writeError(w, http.StatusInternalServerError, "artifact could not be decrypted")
		return
	}
	hdr, chunks, derr := recording.DecodeSFTPFile(pr)
	torn := errors.Is(derr, io.ErrUnexpectedEOF)
	if derr != nil && !torn {
		s.log.Error("sftp artifact decode", "file", name, "err", derr)
		writeError(w, http.StatusInternalServerError, "artifact unreadable")
		return
	}
	dir := ""
	switch r.URL.Query().Get("dir") {
	case "up":
		dir = "w"
	case "down":
		dir = "r"
	case "":
		// Elect the direction that actually carried bytes. Counting a
		// zero-length write as evidence of an upload let one empty WRITE on a
		// read+write handle serve an empty file by default and hide the
		// download — and the console never passes ?dir.
		dir = "r"
		for _, c := range chunks {
			if c.Dir == "w" && len(c.Data) > 0 {
				dir = "w"
				break
			}
		}
	default:
		writeError(w, http.StatusUnprocessableEntity, "dir must be up or down")
		return
	}
	content, sparse, rerr := recording.ReconstructSFTP(chunks, dir, sftpReconstructMax)
	if errors.Is(rerr, recording.ErrSFTPTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "reconstruction exceeds the size bound; fetch the chunk log with ?raw=1")
		return
	}
	if rerr != nil {
		writeError(w, http.StatusInternalServerError, "artifact unreadable")
		return
	}
	direction := "down"
	if dir == "w" {
		direction = "up"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-PAM-SFTP-Path", headerSafe(hdr.Path))
	w.Header().Set("X-PAM-SFTP-Direction", direction)
	w.Header().Set("X-PAM-SFTP-Sparse", strconv.FormatBool(sparse))
	w.Header().Set("X-PAM-SFTP-Truncated", strconv.FormatBool(torn))
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	_, _ = w.Write(content)
}

// headerSafe makes a client-supplied string (a remote SFTP path) safe to echo
// in a response header: control bytes and non-ASCII are replaced, the length
// bounded — a filename must never be able to inject or split a header.
func headerSafe(s string) string {
	const maxLen = 300
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < maxLen; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b = append(b, c)
	}
	return string(b)
}
