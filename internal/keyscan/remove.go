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
//  2. RemoveCommand(path, hash, lines) removes those line numbers from that
//     path, and only if its SHA-256 is still the one read: a file changed
//     in between is left alone and said. The file is rewritten in place
//     (sed into a temporary file, then cat over the original), so its owner,
//     mode and inode stay what they were, and every other line, a missing
//     final newline included, is byte for byte as it was.
//
// Which lines hold the key is decided here, by parsing each line the way the
// scan does (Lines): every line of that file whose key has the fingerprint.

const (
	markFile    = "#PAMV2-FILE"
	markHash    = "#PAMV2-HASH"
	markNoFile  = "#PAMV2-NOFILE"
	markChanged = "#PAMV2-CHANGED"
	markRemoved = "#PAMV2-REMOVED"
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
	return `r=` + quote(path) + `; h=` + hash + `; c=$(` + hashCmd + `); ` +
		`if [ "$c" != "$h" ]; then echo '` + markChanged + `'; exit 0; fi; ` +
		`t=$(mktemp) || exit 1; ` +
		`if sed` + del.String() + ` "$r" > "$t" && cat "$t" > "$r"; then echo '` + markRemoved + `'; fi; rm -f "$t"`, nil
}

// ParseRemove reads what RemoveCommand printed.
func ParseRemove(out string) error {
	for _, l := range strings.Split(out, "\n") {
		switch strings.TrimSpace(l) {
		case markRemoved:
			return nil
		case markChanged:
			return ErrChanged
		}
	}
	return ErrNotRemoved
}
