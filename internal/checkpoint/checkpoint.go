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
// say (auditchain.Chain.Reaches). Nor of a bucket: a place other than a
// directory where checkpoints are kept is a Store (PAMv2's Phase 32, a bucket
// with Object Lock, internal/worm), read as a directory is.
package checkpoint

import (
	"context"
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

// Write writes f into dir as name and returns the file's SHA-256. The file
// is created where it will stay, readable by the owner alone, and never over
// an existing one (O_EXCL: a checkpoint is written once, and nothing can
// appear between a check and the write). No temporary file and no rename:
// both fail on the append-only or write-once storage a checkpoint directory
// should be. A write cut short leaves a file that does not parse, which a
// reader passes over and says so.
func Write(dir, name string, f File) (sum string, err error) {
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("checkpoint: %q is not a checkpoint's name", name)
	}
	data, err := Encode(f)
	if err != nil {
		return "", err
	}
	out, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the operator's checkpoint directory and a name nameRE matched
	if err != nil {
		return "", err
	}
	if _, err := out.Write(data); err != nil {
		out.Close()
		return "", err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- the operator's checkpoint directory; the entry too, where the platform allows it
		_ = d.Sync()
		d.Close()
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

// Encode is a checkpoint's bytes, as Write writes them to a file and a
// bucket keeps them (PAMv2's Phase 32).
func Encode(f File) ([]byte, error) {
	f.Format = Format
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Entry is one file of a directory, or one object of a Store: its
// checkpoint, or why it is not one. Version is the object's version in a
// store that keeps them (a bucket), "" for a file.
type Entry struct {
	Name    string
	Version string
	File    File
	Err     error
}

// List reads every checkpoint in dir, ordered by the row its signed head
// names, then by name. Not by the name's time: the time is in no signature,
// and a genuine older checkpoint copied under a later name would otherwise
// be taken for the newest, and the trail checked against a head it still
// reaches (the review of 2026-12-16). A file whose name names another row
// than its head is an entry with that error. A file with a checkpoint's name
// that does not parse is an entry with its error, not a failure of the
// listing; any other file is not the directory's business and is passed
// over, and so is anything with a checkpoint's name that is not a regular
// file (a FIFO would hang the read, a link to a device would fill memory).
func List(dir string) ([]Entry, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		if !nameRE.MatchString(de.Name()) {
			continue
		}
		e := Entry{Name: de.Name()}
		if !de.Type().IsRegular() {
			e.Err = fmt.Errorf("not a regular file (%s)", de.Type())
		} else {
			e.File, e.Err = Read(filepath.Join(dir, de.Name()))
		}
		if e.Err == nil {
			if row := nameRow(de.Name()); row != e.File.Head.LastID {
				e.Err = fmt.Errorf("its name says row %d, and its head row %d: the file was renamed or altered", row, e.File.Head.LastID)
			}
		}
		out = append(out, e)
	}
	sortEntries(out)
	return out, nil
}

// sortEntries orders entries by the row each names, then by name: the order
// List gives a directory and ListStore a store.
func sortEntries(out []Entry) {
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := entryRow(out[i]), entryRow(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i].Name < out[j].Name
	})
}

// nameRow is the row a checkpoint's name names.
func nameRow(name string) int64 {
	m := nameRE.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseInt(m[2], 10, 64)
	return n
}

// entryRow is the row an entry is ordered by: its signed head's, or for one
// that did not read, its name's.
func entryRow(e Entry) int64 {
	if e.Err == nil {
		return e.File.Head.LastID
	}
	return nameRow(e.Name)
}

// MaxSize is the largest checkpoint read: a head and a lineage of keys are a
// few kilobytes.
const MaxSize = 1 << 20

// Read reads one checkpoint: a regular file of at most MaxSize bytes.
func Read(path string) (File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return File{}, err
	}
	if !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("not a regular file (%s)", info.Mode().Type())
	}
	if info.Size() > MaxSize {
		return File{}, fmt.Errorf("not a checkpoint: %d bytes, more than %d", info.Size(), MaxSize)
	}
	fh, err := os.Open(path) // #nosec G304 -- the operator's checkpoint directory, or a file they name
	if err != nil {
		return File{}, err
	}
	defer fh.Close()
	raw, err := io.ReadAll(io.LimitReader(fh, MaxSize+1))
	if err != nil {
		return File{}, err
	}
	return Parse(raw)
}

// Parse reads one checkpoint from its bytes, of at most MaxSize: what Read
// does with a file's, and a Store's reader with an object's.
func Parse(raw []byte) (File, error) {
	if len(raw) > MaxSize {
		return File{}, fmt.Errorf("not a checkpoint: more than %d bytes", MaxSize)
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
// ed25519 public key, or a kid) and that anchors the key the head is signed
// by, or "" when none does. Every signer after an entry was endorsed by the
// one before it, so a trusted entry anchors itself and those after it, and
// nothing before it: a lineage whose root is somebody's own key, with the
// trusted key endorsed beneath it, anchors nothing that root signed (the
// review of 2026-12-16 forged a checkpoint so, which this passed).
func Trusted(f File, trust []string) string {
	signer := -1
	for i, e := range f.Lineage {
		if e.KID == f.Head.KID {
			signer = i
		}
	}
	if signer < 0 {
		return ""
	}
	for _, t := range trust {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		for _, e := range f.Lineage[:signer+1] {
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
	return checkEntries(entries, info.IsDir(), trust, out), nil
}

// CheckStore is Check for the checkpoints a Store keeps (pam-server
// -verify-checkpoints s3://BUCKET/…): every one of them, each version of a
// name that holds other bytes than the one before it included, checked as a
// directory is.
func CheckStore(ctx context.Context, s Store, trust []string, out io.Writer) (bool, error) {
	entries, err := ListStore(ctx, s)
	if err != nil {
		return false, err
	}
	if len(entries) == 0 {
		fmt.Fprintf(out, "%s holds no checkpoint\nNOT VERIFIED: nothing to check\n", s)
		return false, nil
	}
	return checkEntries(entries, true, trust, out), nil
}

// checkEntries checks entries as Check does, in a series (a directory, a
// store) or alone (one file), and writes the report.
func checkEntries(entries []Entry, series bool, trust []string, out io.Writer) bool {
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
		case series && prior != nil && (p == nil || p.File != prior.Name):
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
		return false
	}
	last := entries[len(entries)-1].File.Head
	fmt.Fprintf(out, "VERIFIED: %d checkpoint(s); the newest names row %d, head %s\n", len(entries), last.LastID, last.Head)
	return true
}

// Ref names one checkpoint a Store keeps: its name, and which version of it
// (a bucket with Object Lock is versioned, and keeps every version of a name;
// "" where there are none).
type Ref struct {
	Name    string
	Version string
}

// Store is a place other than a directory where checkpoints are kept: a
// bucket with Object Lock (PAMv2's Phase 32, internal/worm). Checkpoints
// lists every checkpoint it holds, every version of each, and none hidden
// (a bucket's delete marker hides nothing from it); ReadCheckpoint reads one,
// at most MaxSize+1 bytes of it; String names the place, with no secret in it.
type Store interface {
	Checkpoints(ctx context.Context) ([]Ref, error)
	ReadCheckpoint(ctx context.Context, r Ref) ([]byte, error)
	String() string
}

// readRef reads one checkpoint of a store as List reads a file. An error
// reading it is returned apart: the store could not be read, which is not
// the same as an object that is not a checkpoint.
func readRef(ctx context.Context, s Store, r Ref) (Entry, [32]byte, error) {
	e := Entry{Name: r.Name, Version: r.Version}
	raw, err := s.ReadCheckpoint(ctx, r)
	if err != nil {
		return e, [32]byte{}, err
	}
	e.File, e.Err = Parse(raw)
	if e.Err == nil {
		if row := nameRow(r.Name); row != e.File.Head.LastID {
			e.Err = fmt.Errorf("its name says row %d, and its head row %d: the object was renamed or altered", row, e.File.Head.LastID)
		}
	}
	return e, sha256.Sum256(raw), nil
}

// ListStore reads every checkpoint s keeps, ordered as List orders a
// directory. Versions of one name that hold the same bytes are one entry
// (a checkpoint written twice); a version that holds other bytes is an entry
// of its own, which the series check then names. An object that could not be
// read is an entry with that error, so that the offline check says which.
func ListStore(ctx context.Context, s Store) ([]Entry, error) {
	refs, err := s.Checkpoints(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]map[[32]byte]bool{}
	var out []Entry
	for _, r := range refs {
		if !nameRE.MatchString(r.Name) {
			continue
		}
		e, digest, rerr := readRef(ctx, s, r)
		if rerr != nil {
			e.Err = fmt.Errorf("could not be read: %w", rerr)
			out = append(out, e)
			continue
		}
		if seen[r.Name] == nil {
			seen[r.Name] = map[[32]byte]bool{}
		}
		if seen[r.Name][digest] {
			continue
		}
		seen[r.Name][digest] = true
		out = append(out, e)
	}
	sortEntries(out)
	return out, nil
}

// NewestIn is Newest for a Store, and reads only what it must: the names
// from the highest row down, until one parses, names in its head the row its
// name names, and verifies under keys. A checkpoint whose head names another
// row than its name is passed over, so no checkpoint further down can be
// newer than the one found, which is the answer List and Newest would give.
// A bucket keeps a checkpoint a year after a year of them, and this is read
// at every verification. An object that cannot be read is passed over and
// named, as a file that cannot be read is in a directory: whoever can write
// to the bucket could otherwise put one object nobody can read (archived to
// a cold tier, or sealed with a key of their own) and, locked, stop every
// check for as long as its lock lasts. A listing that fails fails the call.
func NewestIn(ctx context.Context, s Store, keys map[string]ed25519.PublicKey) (newest Entry, ok bool, passedOver []string, err error) {
	refs, err := s.Checkpoints(ctx)
	if err != nil {
		return Entry{}, false, nil, err
	}
	var named []Ref
	for _, r := range refs {
		if nameRE.MatchString(r.Name) {
			named = append(named, r)
		}
	}
	sort.SliceStable(named, func(i, j int) bool {
		ri, rj := nameRow(named[i].Name), nameRow(named[j].Name)
		if ri != rj {
			return ri > rj
		}
		return named[i].Name > named[j].Name
	})
	for _, r := range named {
		e, _, rerr := readRef(ctx, s, r)
		if rerr != nil {
			passedOver = append(passedOver, fmt.Sprintf("%s (could not be read: %v)", r.Name, rerr))
			continue
		}
		if e.Err == nil && SignedBy(e.File, keys) {
			return e, true, passedOver, nil
		}
		passedOver = append(passedOver, r.Name)
	}
	return Entry{}, false, passedOver, nil
}

func short(head string) string {
	if len(head) > 16 {
		return head[:16] + "…"
	}
	return head
}
