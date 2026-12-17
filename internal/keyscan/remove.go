package keyscan

import (
	"bufio"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// PAMv2's Phase 35: a standing key removed on a finding. Removing a key is two
// fixed commands through the target's vaulted login, each built from what the
// scan found and nothing a person types:
//
//  1. ReadCommand(file) prints where the file really is (a link resolved as
//     the scan resolves it, never in /proc, /sys or /dev), its SHA-256, and
//     its lines behind "=" (so no line passes for a header).
//  2. RemoveCommand(path, hash, lines) opens that path once, read-only,
//     holds it as one open file, checks it is a regular file at that very
//     path with one link and the SHA-256 read, and removes those line
//     numbers through the open file alone, rewriting it in place (owner,
//     mode, inode and every other byte kept). A file changed or swapped in
//     between is left alone and said. It needs /proc (Linux).
//
// Which lines hold the key is decided here, by parsing each line the way the
// scan does (Lines): every line of that file whose key has the fingerprint.

const (
	markFile    = "#PAMV2-FILE"
	markHash    = "#PAMV2-HASH"
	markNoFile  = "#PAMV2-NOFILE"
	markChanged = "#PAMV2-CHANGED"
	markRemoved = "#PAMV2-REMOVED"
	markNoProc  = "#PAMV2-NOPROC"
	markKept    = "#PAMV2-KEPT"
)

// hashCmd prints the SHA-256 of "$r": GNU and busybox have sha256sum, the
// BSDs shasum.
const hashCmd = `{ sha256sum "$r" 2>/dev/null || shasum -a 256 "$r"; } | cut -d' ' -f1`

var (
	// ErrNotAKeyFile is a path the removal does not touch: not one of the two
	// files the scan reads, or not a path a shell is given safely.
	ErrNotAKeyFile = errors.New("not an authorized_keys file the scan reads")
	// ErrNoFile is a file that is not there, or not readable, any more.
	ErrNoFile = errors.New("the file is not there, or not readable")
	// ErrChanged is a file whose content changed between the read and the
	// removal: nothing was removed.
	ErrChanged = errors.New("the file changed since it was read; nothing was removed")
	// ErrNoProc is a target without /proc, through which the removal holds
	// the file it read: nothing is removed there.
	ErrNoProc = errors.New("the target has no /proc to hold the file by: nothing was removed")
	// ErrNotRemoved is a removal the target did not confirm.
	ErrNotRemoved = errors.New("the target did not confirm the removal")
)

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// quote is s as one word of a POSIX shell.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// keyFile reports whether file is a path the removal may touch: absolute,
// one of the two files the scan reads, and free of what a shell or a line of
// output cannot carry.
func keyFile(file string) bool {
	if !strings.HasPrefix(file, "/") || len(file) > 512 || strings.ContainsAny(file, "\x00\n\r") {
		return false
	}
	return strings.HasSuffix(file, "/.ssh/authorized_keys") || strings.HasSuffix(file, "/.ssh/authorized_keys2")
}

// ReadCommand is the command that prints file for a removal.
func ReadCommand(file string) (string, error) {
	if !keyFile(file) {
		return "", ErrNotAKeyFile
	}
	return `f=` + quote(file) + `; r=$(readlink -f "$f" 2>/dev/null) || r=; ` +
		`case "$r" in ""|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) echo '` + markNoFile + `'; exit 0;; esac; ` +
		`if ! [ -f "$r" ] || ! [ -r "$r" ]; then echo '` + markNoFile + `'; exit 0; fi; ` +
		`printf '` + markFile + ` %s\n' "$r"; printf '` + markHash + ` %s\n' "$(` + hashCmd + `)"; sed 's/^/=/' "$r"`, nil
}

// FileRead is what ReadCommand printed: the file's real path, its SHA-256 and
// its lines, numbered from 1 as sed numbers them.
type FileRead struct {
	Path  string
	Hash  string
	Lines []string
}

// ParseRead reads what ReadCommand printed.
func ParseRead(out string) (FileRead, error) {
	var fr FileRead
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), MaxLine)
	state := 0
	for sc.Scan() {
		raw := sc.Text()
		switch state {
		case 0:
			if strings.TrimSpace(raw) == markNoFile {
				return FileRead{}, ErrNoFile
			}
			p, ok := strings.CutPrefix(raw, markFile+" ")
			if !ok || !keyFileTarget(p) {
				return FileRead{}, fmt.Errorf("an unexpected answer to the read")
			}
			fr.Path, state = p, 1
		case 1:
			h, ok := strings.CutPrefix(raw, markHash+" ")
			if !ok || !hexHash.MatchString(h) {
				return FileRead{}, fmt.Errorf("the target printed no SHA-256 of the file")
			}
			fr.Hash, state = h, 2
		default:
			line, ok := strings.CutPrefix(raw, "=")
			if !ok {
				return FileRead{}, fmt.Errorf("an unexpected line in the file's read")
			}
			fr.Lines = append(fr.Lines, line)
		}
	}
	if sc.Err() != nil {
		return FileRead{}, fmt.Errorf("the file has a line too long to read: nothing is removed from it")
	}
	if state != 2 {
		return FileRead{}, fmt.Errorf("the read ended early")
	}
	return fr, nil
}

// keyFileTarget is a resolved path a removal may write: absolute, and free of
// what a shell or a line of output cannot carry. A link may land anywhere
// else the scan read it.
func keyFileTarget(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= 4096 && !strings.ContainsAny(p, "\x00\n\r")
}

// Lines returns the numbers of the lines (from 1) whose key has fingerprint.
func Lines(lines []string, fingerprint string) []int {
	var out []int
	for i, l := range lines {
		line := strings.TrimSpace(l)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, err := ParseLine(line); err == nil && k.Fingerprint == fingerprint {
			out = append(out, i+1)
		}
	}
	return out
}

// RemoveCommand is the command that removes lines from path, if its SHA-256
// is still hash.
func RemoveCommand(path, hash string, lines []int) (string, error) {
	if !keyFileTarget(path) || !hexHash.MatchString(hash) || len(lines) == 0 {
		return "", ErrNotAKeyFile
	}
	var del strings.Builder
	for _, n := range lines {
		if n < 1 {
			return "", ErrNotAKeyFile
		}
		del.WriteString(" -e " + strconv.Itoa(n) + "d")
	}
	// The file is opened once, read-only (so nothing is created), and every
	// read and the write after go through that one open file
	// (/proc/$$/fd/3), never through the path again: an account that owns
	// its .ssh can swap the path for a link or a FIFO between the read and
	// the write (the review of 2026-12-17 had a root login write a sudoers
	// file that way), but not the file already open. The open file must be
	// a regular file, at the very path the read resolved, with one link,
	// and the content read; the write reopens that file in place, so owner,
	// mode and inode stay. A write that fails keeps the new content in its
	// temporary file and says where. A target without /proc removes nothing.
	return `r=` + quote(path) + `; h=` + hash + `; ` +
		// A redirection that fails on exec ends a POSIX shell, so the file
		// is tried in a subshell first; one gone in between still refuses.
		`if ! ( : <"$r" ) 2>/dev/null; then echo '` + markNoFile + `'; exit 0; fi; exec 3<"$r"; p=/proc/$$/fd/3; ` +
		`if ! [ -e "$p" ]; then echo '` + markNoProc + `'; exit 0; fi; ` +
		`if ! [ -f "$p" ] || [ "$(readlink "$p")" != "$r" ] || [ "$(stat -L -c %h "$p")" != 1 ]; then echo '` + markChanged + `'; exit 0; fi; ` +
		`c=$({ sha256sum < "$p" 2>/dev/null || shasum -a 256 < "$p"; } | cut -d' ' -f1); ` +
		`if [ "$c" != "$h" ]; then echo '` + markChanged + `'; exit 0; fi; ` +
		`t=$(mktemp) || exit 1; ` +
		`if ! sed` + del.String() + ` < "$p" > "$t"; then rm -f "$t"; exit 1; fi; ` +
		`if cat "$t" > "$p"; then rm -f "$t"; echo '` + markRemoved + `'; else echo '` + markKept + ` '"$t"; fi`, nil
}

// ParseRemove reads what RemoveCommand printed.
func ParseRemove(out string) error {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == markRemoved:
			return nil
		case l == markChanged:
			return ErrChanged
		case l == markNoFile:
			return ErrNoFile
		case l == markNoProc:
			return ErrNoProc
		case strings.HasPrefix(l, markKept+" "):
			return fmt.Errorf("the write failed part way; the file's new content is kept on the target at %s", clean(strings.TrimPrefix(l, markKept+" "), 512))
		}
	}
	return ErrNotRemoved
}
