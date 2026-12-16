// Package checkpoint keeps the audit trail's signed head outside the database
// (PAMv2's Phase 25). The trail is a hash chain: an edit, a reorder and a
// deletion in the middle all break it. A deleted tail does not. What is left
// is a shorter chain that verifies, and the only thing that says rows are
// missing is a head somebody kept where the one who deleted could not reach.
//
// A checkpoint is that head as a file: the signed head (the id of the trail's
// last row and its HMAC, signed by the trail's signer), the signer's lineage,
// so that a verifier holding one key it trusts can follow every later key back
// to it, and what the trail said of the checkpoint before this one. Its first
// three fields are the body of GET /api/audit/head, so a checkpoint is an
// archived head wherever one is taken (pam-server -verify-export -head).
//
// The package reads and writes the files and checks them offline. It knows
// nothing of the trail: whether a trail still reaches a head is the chain's to
// say (auditchain.Chain.Reaches).
package checkpoint

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// Format names this version of the file.
const Format = "pamv2-checkpoint/1"

// File is a checkpoint as written.
type File struct {
	Format string `json:"format"`
	// Head, PublicKey and Lineage are the body of GET /api/audit/head.
	Head      auditchain.SignedHead     `json:"head"`
	PublicKey string                    `json:"public_key"`
	Lineage   []auditchain.LineageEntry `json:"lineage"`
	// Previous is the checkpoint written before this one and what the trail
	// said of it then; nil in the first. It is a record for whoever reads the
	// directory, covered by no signature: the directory is trusted to be out
	// of reach of whoever could alter the trail, which is its whole purpose.
	Previous *Previous `json:"previous,omitempty"`
}

// Previous is the link from a checkpoint to the one before it.
type Previous struct {
	File   string `json:"file"`
	LastID int64  `json:"last_id"`
	Head   string `json:"head"`
	// Reach is what the trail said of that head when this checkpoint was
	// written: reached, cut (by retention, behind an anchor) or unreached,
	// which is rows lost.
	Reach  auditchain.Reach `json:"reach"`
	Detail string           `json:"detail,omitempty"`
}

// nameRE is a checkpoint's file name: when it was written and the row it
// names, so that a directory sorts in the order it was written.
var nameRE = regexp.MustCompile(`^checkpoint-(\d{8}T\d{6}Z)-(\d+)\.json$`)

// Name is the file name of a checkpoint written at now of a head at lastID.
func Name(now time.Time, lastID int64) string {
	return fmt.Sprintf("checkpoint-%s-%d.json", now.UTC().Format("20060102T150405Z"), lastID)
}

// Write writes f into dir as name and returns the file's SHA-256. It goes
// through a temporary file in the same directory, readable by the owner
// alone, and never over an existing file: a checkpoint is written once.
func Write(dir, name string, f File) (sum string, err error) {
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("checkpoint: %q is not a checkpoint's name", name)
	}
	f.Format = Format
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); err == nil {
		return "", fmt.Errorf("checkpoint: %s exists", name)
	}
	tmp, err := os.CreateTemp(dir, ".checkpoint-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

// Entry is one file of a directory: its checkpoint, or why it is not one.
type Entry struct {
	Name string
	File File
	Err  error
}

// List reads every checkpoint in dir, in the order they were written (their
// names sort so). A file with a checkpoint's name that does not parse is an
// entry with its error, not a failure of the listing; any other file is not
// the directory's business and is passed over.
func List(dir string) ([]Entry, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		if de.IsDir() || !nameRE.MatchString(de.Name()) {
			continue
		}
		e := Entry{Name: de.Name()}
		e.File, e.Err = Read(filepath.Join(dir, de.Name()))
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return before(out[i].Name, out[j].Name) })
	return out, nil
}

// before orders two checkpoint names by when they were written, then by the
// row they name (as a number: two written in one second are still in order).
func before(a, b string) bool {
	ma, mb := nameRE.FindStringSubmatch(a), nameRE.FindStringSubmatch(b)
	if ma[1] != mb[1] {
		return ma[1] < mb[1]
	}
	na, _ := strconv.ParseInt(ma[2], 10, 64)
	nb, _ := strconv.ParseInt(mb[2], 10, 64)
	return na < nb
}

// Read reads one checkpoint.
func Read(path string) (File, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's checkpoint directory, or a file they name
	if err != nil {
		return File{}, err
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return File{}, fmt.Errorf("not a checkpoint: %w", err)
	}
	if f.Format != Format {
		return File{}, fmt.Errorf("not a checkpoint of format %s (it says %q)", Format, f.Format)
	}
	if f.Head.Sig == "" {
		return File{}, errors.New("not a checkpoint: no signed head")
	}
	return f, nil
}

// Signed reports whether f's head is signed by a key of its own lineage, and
// the lineage holds together: the check a checkpoint passes on its own. Whose
// lineage it is, is the caller's question (Trusted, or the lineage it holds).
func Signed(f File) error {
	keys, err := auditchain.VerifyLineage(f.Lineage)
	if err != nil {
		return err
	}
	pub, ok := keys[f.Head.KID]
	if !ok {
		return fmt.Errorf("the head is signed by kid %s, which its lineage does not hold", f.Head.KID)
	}
	if !auditchain.VerifyHead(pub, f.Head) {
		return fmt.Errorf("the head's signature does not verify under kid %s: the file was altered", f.Head.KID)
	}
	return nil
}

// SignedBy reports whether f's head verifies under one of keys: how a server
// reads back a checkpoint it wrote, with the keys of the lineage it holds
// itself and not the file's word for them.
func SignedBy(f File, keys map[string]ed25519.PublicKey) bool {
	pub, ok := keys[f.Head.KID]
	return ok && auditchain.VerifyHead(pub, f.Head)
}

// Newest is the checkpoint written last among those whose head verifies under
// keys, and the names of the files passed over on the way: one that does not
// parse, or that no key of ours signed. ok is false when there is none.
func Newest(dir string, keys map[string]ed25519.PublicKey) (newest Entry, ok bool, passedOver []string, err error) {
	entries, err := List(dir)
	if err != nil {
		return Entry{}, false, nil, err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.Err == nil && SignedBy(e.File, keys) {
			return e, true, passedOver, nil
		}
		passedOver = append(passedOver, e.Name)
	}
	return Entry{}, false, passedOver, nil
}

// Trusted names the entry of f's lineage that one of trust matches (a hex
// ed25519 public key, or a kid), or "" when none does: every later signer was
// endorsed by the one before it, so one trusted key anchors the rest.
func Trusted(f File, trust []string) string {
	for _, t := range trust {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		for _, e := range f.Lineage {
			if t == e.KID || t == strings.ToLower(e.PublicKey) {
				return e.KID
			}
		}
	}
	return ""
}

// Check verifies checkpoints offline, with the files and a trusted key and
// without the server (pam-server -verify-checkpoints): path is one file or a
// directory of them. Each must hold together on its own (its lineage, its
// head's signature) and be anchored by a key of trust. In a directory each
// must also follow the one before it: a checkpoint that names another file as
// its predecessor says one was removed, and one whose predecessor the trail
// did not reach says rows were lost. It writes a report to out and reports
// whether everything verified. An error is a path that could not be read.
func Check(path string, trust []string, out io.Writer) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	var entries []Entry
	if info.IsDir() {
		if entries, err = List(path); err != nil {
			return false, err
		}
		if len(entries) == 0 {
			fmt.Fprintf(out, "%s holds no checkpoint\nNOT VERIFIED: nothing to check\n", path)
			return false, nil
		}
	} else {
		f, rerr := Read(path)
		entries = []Entry{{Name: filepath.Base(path), File: f, Err: rerr}}
	}
	ok := true
	bad := func(name, format string, a ...any) {
		ok = false
		fmt.Fprintf(out, "  FAIL  %s: %s\n", name, fmt.Sprintf(format, a...))
	}
	var prior *Entry
	for i := range entries {
		e := &entries[i]
		if e.Err != nil {
			bad(e.Name, "%v", e.Err)
			continue
		}
		f := e.File
		if err := Signed(f); err != nil {
			bad(e.Name, "%v", err)
			continue
		}
		anchor := Trusted(f, trust)
		if anchor == "" {
			bad(e.Name, "nothing anchors it: pass -trust with a key or kid you archived (its lineage's root is kid %s)", f.Lineage[0].KID)
			continue
		}
		line := fmt.Sprintf("row %d, head %s, signed by kid %s at %s, anchored by kid %s", f.Head.LastID, short(f.Head.Head), f.Head.KID, f.Head.TS, anchor)
		switch p := f.Previous; {
		case info.IsDir() && prior != nil && (p == nil || p.File != prior.Name):
			was := "none"
			if p != nil {
				was = p.File
			}
			bad(e.Name, "%s; it follows %s, not %s which is the file before it here: a checkpoint was removed, or added", line, was, prior.Name)
		case p != nil && p.Reach == auditchain.Unreached:
			bad(e.Name, "%s; ROWS WERE LOST BEFORE IT: the trail did not reach %s (row %d): %s", line, p.File, p.LastID, p.Detail)
		case p != nil && prior != nil && (p.LastID != prior.File.Head.LastID || p.Head != prior.File.Head.Head):
			bad(e.Name, "%s; it says %s was at row %d, and that file says row %d", line, p.File, p.LastID, prior.File.Head.LastID)
		default:
			note := ""
			if p != nil && p.Reach == auditchain.ReachedCut {
				note = "; the one before it was behind a retention anchor"
			}
			fmt.Fprintf(out, "  ok    %s: %s%s\n", e.Name, line, note)
		}
		prior = e
	}
	if !ok {
		fmt.Fprintln(out, "NOT VERIFIED")
		return false, nil
	}
	last := entries[len(entries)-1].File.Head
	fmt.Fprintf(out, "VERIFIED: %d checkpoint(s); the newest names row %d, head %s\n", len(entries), last.LastID, last.Head)
	return true, nil
}

func short(head string) string {
	if len(head) > 16 {
		return head[:16] + "…"
	}
	return head
}
