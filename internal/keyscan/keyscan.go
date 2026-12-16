// Package keyscan reads the SSH keys standing on a target's accounts (PAMv2's
// Phase 28). PAMv2 finds the accounts on a target and rotates the keys it
// manages; a line somebody added to an authorized_keys file is standing
// access the vault never held. This package parses what a fixed, read-only
// command on the target prints (Command), and judges each key: whose it is,
// what kind, what restricts it, and whether PAMv2 manages it.
//
// It reads public keys only, and never removes one. Taking a key out is an
// administrator's act on the target.
package keyscan

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Command is what the scan runs on a target, through its vaulted login: for
// every account in /etc/passwd, each of the two files OpenSSH reads by default,
// printed under a header naming the account, its uid and the file, or a header
// saying the file is there and could not be read. It is fixed: nothing a person
// or an agent types reaches it.
//
// A target whose sshd reads keys from elsewhere (AuthorizedKeysFile, an
// AuthorizedKeysCommand) is not read there; the admin guide says so.
const Command = `while IFS=: read -r u _ uid _ _ h _; do ` +
	`[ -n "$h" ] || continue; ` +
	`for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do ` +
	`if [ -f "$f" ] && [ -r "$f" ]; then printf '\n` + headerKeys + ` %s %s %s\n' "$u" "$uid" "$f"; cat "$f"; ` +
	`elif [ -e "$f" ] || { [ -d "$h/.ssh" ] && ! [ -x "$h/.ssh" ]; }; then printf '\n` + headerUnreadable + ` %s %s %s\n' "$u" "$uid" "$f"; fi; ` +
	`done; done < /etc/passwd`

const (
	headerKeys       = "#PAMV2-KEYS"
	headerUnreadable = "#PAMV2-UNREADABLE"
)

// Key is one key line of one account's file.
type Key struct {
	Account string `json:"account"`
	// Privileged is uid 0: the account is root, whatever it is called.
	Privileged  bool   `json:"privileged"`
	File        string `json:"file"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	// Options is the line's options as written ("from=…,no-pty").
	Options string `json:"options,omitempty"`
	// From and Command say whether the key is limited to source addresses,
	// or to one command.
	From    bool `json:"from"`
	Command bool `json:"command"`
	// CertAuthority marks a line that trusts a certificate authority rather
	// than a key (`cert-authority`).
	CertAuthority bool `json:"cert_authority"`
	// Managed names what makes PAMv2 manage the key: "credential:<id>", a
	// vaulted key on this target; "ssh-ca", PAMv2's own authority; "" for
	// none.
	Managed string `json:"managed,omitempty"`
}

// Unreadable is a file the scanning account could not read.
type Unreadable struct {
	Account    string `json:"account"`
	Privileged bool   `json:"privileged"`
	File       string `json:"file"`
}

// Result is one target's scan.
type Result struct {
	Keys       []Key        `json:"keys"`
	Unreadable []Unreadable `json:"unreadable"`
	// Bad counts lines under a header that are not keys a parser reads:
	// reported, not guessed at.
	Bad int `json:"bad_lines"`
}

// Parse reads what Command printed.
func Parse(out string) Result {
	var res Result
	var cur *Key // the header in force
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, headerKeys+" ") || strings.HasPrefix(line, headerUnreadable+" ") {
			f := strings.SplitN(line, " ", 4)
			if len(f) != 4 {
				cur = nil
				continue
			}
			uid, _ := strconv.Atoi(f[2])
			if f[0] == headerUnreadable {
				res.Unreadable = append(res.Unreadable, Unreadable{Account: f[1], Privileged: uid == 0, File: f[3]})
				cur = nil
				continue
			}
			cur = &Key{Account: f[1], Privileged: uid == 0, File: f[3]}
			continue
		}
		if cur == nil || line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := ParseLine(line)
		if err != nil {
			res.Bad++
			continue
		}
		k.Account, k.Privileged, k.File = cur.Account, cur.Privileged, cur.File
		res.Keys = append(res.Keys, k)
	}
	return res
}

// ParseLine reads one authorized_keys line.
func ParseLine(line string) (Key, error) {
	pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return Key{}, err
	}
	k := Key{Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub), Comment: comment, Bits: bits(pub)}
	k.Options = strings.Join(options, ",")
	for _, o := range options {
		name, _, _ := strings.Cut(strings.ToLower(o), "=")
		switch name {
		case "from":
			k.From = true
		case "command":
			k.Command = true
		case "cert-authority":
			k.CertAuthority = true
		}
	}
	return k, nil
}

// bits is a key's size: the modulus for RSA, the curve for ECDSA, 256 for
// Ed25519, and 0 for what is not known.
func bits(pub ssh.PublicKey) int {
	cp, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return 0
	}
	switch k := cp.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519:
		return 256
	case ssh.KeyAlgoSKECDSA256:
		return 256
	}
	return 0
}

// KeyTypeDSA is a DSA key's type on the wire. x/crypto/ssh deprecates its own
// name for it, since it no longer speaks DSA; a file can still hold one, and
// it is exactly what a scan must report.
const KeyTypeDSA = "ssh-dss"

// Weak says why a key is too weak to stand, or "".
func Weak(k Key) string {
	switch {
	case k.Type == KeyTypeDSA:
		return "DSA (OpenSSH has refused it since 7.0)"
	case k.Type == ssh.KeyAlgoRSA && k.Bits > 0 && k.Bits < 2048:
		return fmt.Sprintf("RSA of %d bits (under 2048)", k.Bits)
	}
	return ""
}

// Target is one target's scan as the judge reads it.
type Target struct {
	Name       string
	Keys       []Key
	Unreadable []Unreadable
	Partial    bool
}

// Finding is one thing wrong with the keys standing across the estate.
type Finding struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Subjects []string `json:"subjects"`
	Detail   string   `json:"detail"`
	// Remediation ends with how to verify.
	Remediation []string `json:"remediation"`
}

// Checks is every check Judge makes, in the order it reports.
var Checks = []string{
	"ssh_key_unmanaged_privileged",
	"ssh_key_on_many_targets",
	"ssh_key_weak",
	"ssh_key_unrestricted",
	"ssh_key_scan_incomplete",
}

// Judge finds what is wrong with the keys of every target scanned. A subject
// is "account@target" (with the key's fingerprint where it names a key).
func Judge(targets []Target) []Finding {
	var privileged, weak, unrestricted, incomplete []string
	where := map[string]map[string]bool{} // unmanaged fingerprint -> account@target
	for _, t := range targets {
		for _, k := range t.Keys {
			at := k.Account + "@" + t.Name
			if w := Weak(k); w != "" {
				weak = append(weak, at+" "+k.Fingerprint+" ("+w+")")
			}
			if k.Managed != "" || k.CertAuthority {
				continue
			}
			if where[k.Fingerprint] == nil {
				where[k.Fingerprint] = map[string]bool{}
			}
			where[k.Fingerprint][t.Name] = true
			if k.Privileged {
				privileged = append(privileged, at+" "+k.Fingerprint)
			}
			if !k.From && !k.Command {
				unrestricted = append(unrestricted, at+" "+k.Fingerprint)
			}
		}
		for _, u := range t.Unreadable {
			incomplete = append(incomplete, u.Account+"@"+t.Name+" "+u.File)
		}
		if t.Partial {
			incomplete = append(incomplete, t.Name+" (the answer was cut short)")
		}
	}
	var many []string
	for fp, ts := range where {
		if len(ts) > 1 {
			names := make([]string, 0, len(ts))
			for n := range ts {
				names = append(names, n)
			}
			sort.Strings(names)
			many = append(many, fp+" on "+strings.Join(names, ", "))
		}
	}
	var out []Finding
	add := func(id, severity, title, detail string, subjects []string, fix ...string) {
		if len(subjects) == 0 {
			return
		}
		sort.Strings(subjects)
		out = append(out, Finding{ID: id, Severity: severity, Title: title, Subjects: subjects, Detail: detail, Remediation: fix})
	}
	add("ssh_key_unmanaged_privileged", "high", "A key PAMv2 does not manage opens a privileged account",
		"A root account (uid 0) holds a key no vaulted credential and no PAMv2 authority accounts for: standing root access outside the vault.",
		privileged,
		"Find out whose key it is (its comment, and who placed it).",
		"Take it out of the account's authorized_keys on the target, or vault it as an ssh_key credential so PAMv2 rotates it.",
		"Verify: the next scan (POST /api/targets/{id}/scan-ssh-keys) does not list it as unmanaged.")
	add("ssh_key_on_many_targets", "medium", "One key PAMv2 does not manage opens several targets",
		"The same key stands on more than one target: whoever holds it reaches all of them, and losing it is losing all of them.",
		many,
		"Replace it with one key per target, or with PAMv2's certificates (ssh_ca credentials).",
		"Verify: the next scans list the fingerprint on one target at most.")
	add("ssh_key_weak", "high", "A key is too weak to stand",
		"A DSA key, or an RSA key under 2048 bits, opens an account.",
		weak,
		"Replace it with an Ed25519 or ECDSA key, or with PAMv2's certificates.",
		"Verify: the next scan does not list it.")
	add("ssh_key_unrestricted", "medium", "A key PAMv2 does not manage is restricted by nothing",
		"An unmanaged key with neither from= (where it may come from) nor command= (what it may run) opens a shell from anywhere.",
		unrestricted,
		"Restrict it with from=\"…\" and, for automation, command=\"…\", or take it out.",
		"Verify: the next scan lists it with from or command.")
	add("ssh_key_scan_incomplete", "medium", "Keys the scan could not read",
		"The scanning credential could not read these files: their keys are unknown, which is not the same as none.",
		incomplete,
		"Scan with a credential that can read every account's ~/.ssh (root, or a sudoer the scan can use).",
		"Verify: the next scan lists no unreadable file.")
	return out
}
