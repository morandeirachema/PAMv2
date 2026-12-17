package mysqlacct

import (
	"strings"
)

// RefusedError is a template that holds what no account made per session may
// hold. What names it (a privilege and where, "GRANT OPTION", a role), never
// the line it was read from, which on MariaDB carries the password's hash.
type RefusedError struct{ What string }

func (e *RefusedError) Error() string {
	return "mysqlacct: the template holds " + e.What + ", which no account made per session may hold"
}

// serverSchemas are the server's own: the accounts and their grants (mysql),
// every session's statements (performance_schema), the views and procedures
// over both (sys). A grant on one of them, or on a pattern that matches one,
// is refused: write access to the grant tables is administration by another
// name, and read access is every account's password hash.
var serverSchemas = []string{"mysql", "performance_schema", "sys", "information_schema"}

// CheckGrants refuses a template whose grants, as SHOW GRANTS answers them
// for an account holding it (ShowGrantsSQL), administer the server. The rule
// is an allow list where the danger is, and nothing where there is none:
//
//   - At the global level (ON *.*) only USAGE, which is no privilege. Every
//     other global privilege either administers the server (SUPER, FILE,
//     PROCESS, RELOAD, SHUTDOWN, CREATE USER, the replication privileges and
//     every dynamic …_ADMIN, SYSTEM_USER or SET_USER_ID, MariaDB's
//     fine-grained ones) or reaches the server's schemas below (a global
//     SELECT reads every password hash, a global UPDATE rewrites the grant
//     tables). A template names its databases instead.
//   - Nothing on the server's schemas (mysql, performance_schema, sys,
//     information_schema), by name or by a pattern that matches one (`%`,
//     `m_sql`): GRANT reads % and _ as wildcards.
//   - WITH GRANT OPTION or WITH ADMIN OPTION anywhere: the account could
//     hand what it holds to a standing account, which is what a per-session
//     account exists to prevent. PROXY, which becomes another account.
//   - No role but the template itself, granted to the account: a role the
//     template holds has grants this check does not read, and is refused
//     rather than trusted.
//
// Privileges on a database of the template's own (SELECT … TRIGGER, ALL on
// `app`.*) administer nothing and pass. A line that does not read is
// refused. REVOKE lines (partial revokes) only take away and are skipped.
func CheckGrants(lines []string, acct Account) error {
	for _, line := range lines {
		if err := checkLine(strings.TrimSpace(line), acct); err != nil {
			return err
		}
	}
	return nil
}

func checkLine(line string, acct Account) error {
	if line == "" {
		return nil
	}
	m, closed := mask(line)
	u := strings.ToUpper(m)
	switch {
	case !closed:
		return &RefusedError{What: "a grant line that does not read"}
	case strings.HasPrefix(u, "REVOKE "), strings.HasPrefix(u, "SET DEFAULT ROLE "):
		return nil
	case !strings.HasPrefix(u, "GRANT "):
		return &RefusedError{What: "a grant line that does not read"}
	case strings.Contains(u, " WITH GRANT OPTION"):
		return &RefusedError{What: "GRANT OPTION"}
	case strings.Contains(u, " WITH ADMIN OPTION"):
		return &RefusedError{What: "ADMIN OPTION on a role"}
	}
	on := topLevel(u, " ON ", 6)
	if on < 0 {
		return checkRoleLine(line, m, u, acct)
	}
	to := topLevel(u, " TO ", on+4)
	if to < 0 {
		return &RefusedError{What: "a grant line that does not read"}
	}
	privs := splitTop(line[6:on], m[6:on])
	level := strings.TrimSpace(line[on+4 : to])
	mlevel := strings.TrimSpace(m[on+4 : to])
	for _, kw := range []string{"TABLE ", "FUNCTION ", "PROCEDURE ", "PACKAGE BODY ", "PACKAGE "} {
		if strings.HasPrefix(strings.ToUpper(mlevel), kw) {
			level, mlevel = strings.TrimSpace(level[len(kw):]), strings.TrimSpace(mlevel[len(kw):])
			break
		}
	}
	names := make([]string, 0, len(privs))
	for _, p := range privs {
		if i := strings.IndexByte(p.masked, '('); i >= 0 {
			p.text = p.text[:i] // a column list
		}
		n := strings.Join(strings.Fields(strings.ToUpper(p.text)), " ")
		if n == "" {
			return &RefusedError{What: "a grant line that does not read"}
		}
		if n == "PROXY" || n == "GRANT OPTION" {
			return &RefusedError{What: n}
		}
		names = append(names, n)
	}
	if mlevel == "*.*" {
		for _, n := range names {
			if n != "USAGE" {
				return &RefusedError{What: n + " ON *.*"}
			}
		}
		return nil
	}
	dot := topLevel(mlevel, ".", 0)
	if dot <= 0 {
		return &RefusedError{What: "a grant on a level that does not read"}
	}
	db := unquote(level[:dot])
	if db == "*" || db == "" {
		return &RefusedError{What: "a grant on a level that does not read"}
	}
	for _, s := range serverSchemas {
		if like(db, s) {
			return &RefusedError{What: strings.Join(names, ", ") + " ON `" + s + "` (" + quoteIdent(db) + ")"}
		}
	}
	return nil
}

// checkRoleLine reads "GRANT `role`[@`%`] TO `account`@`host`": only the
// template, granted to the account itself, passes.
func checkRoleLine(line, m, u string, acct Account) error {
	to := topLevel(u, " TO ", 6)
	if to < 0 {
		return &RefusedError{What: "a grant line that does not read"}
	}
	roles := splitTop(line[6:to], m[6:to])
	grantee := strings.TrimSpace(line[to+4:])
	mgrantee := strings.TrimSpace(m[to+4:])
	if i := strings.IndexByte(mgrantee, ' '); i >= 0 {
		grantee, mgrantee = grantee[:i], mgrantee[:i]
	}
	user := grantee
	if at := topLevel(mgrantee, "@", 0); at >= 0 {
		user = grantee[:at]
	}
	for _, r := range roles {
		name := r.text
		if at := topLevel(r.masked, "@", 0); at >= 0 {
			name = name[:at]
		}
		name = unquote(name)
		if name != acct.Template || unquote(user) != acct.Name {
			return &RefusedError{What: "the role " + quoteIdent(name)}
		}
	}
	return nil
}

// part is a piece of a line, as written and masked.
type part struct{ text, masked string }

// splitTop splits text at the commas of masked outside parentheses.
func splitTop(text, masked string) []part {
	var out []part
	depth, start := 0, 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, part{strings.TrimSpace(text[start:i]), strings.TrimSpace(masked[start:i])})
				start = i + 1
			}
		}
	}
	return append(out, part{strings.TrimSpace(text[start:]), strings.TrimSpace(masked[start:])})
}

// topLevel is the index of sep in masked from from on, outside parentheses,
// or -1.
func topLevel(masked, sep string, from int) int {
	depth := 0
	for i := from; i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 && strings.HasPrefix(masked[i:], sep) {
			return i
		}
	}
	return -1
}

// mask is s with what is inside its quotes (`…`, '…', "…") made 'x', the
// quotes kept, so its structure reads by index and nothing quoted can pass
// for a keyword; closed is false when a quote is left open.
func mask(s string) (masked string, closed bool) {
	b := []byte(s)
	var q byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case q == 0:
			if c == '`' || c == '\'' || c == '"' {
				q = c
			}
		case c == q:
			if i+1 < len(b) && b[i+1] == q { // a doubled quote is one quote inside
				b[i], b[i+1] = 'x', 'x'
				i++
				continue
			}
			q = 0
		case c == '\\' && q != '`':
			b[i] = 'x'
			if i+1 < len(b) {
				b[i+1] = 'x'
				i++
			}
		default:
			b[i] = 'x'
		}
	}
	return string(b), q == 0
}

// unquote is an identifier without its quotes.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		switch q := s[0]; {
		case q == '`' && s[len(s)-1] == '`':
			return strings.ReplaceAll(s[1:len(s)-1], "``", "`")
		case (q == '\'' || q == '"') && s[len(s)-1] == q:
			return strings.ReplaceAll(s[1:len(s)-1], string([]byte{q, q}), string(q))
		}
	}
	return s
}

func quoteIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

// like reports whether the LIKE pattern p (% any run, _ one character, \
// escaping either) matches name, ignoring case: GRANT reads a database's
// name so.
func like(p, name string) bool {
	type tok struct {
		kind byte // '%', '_' or 0 for a literal
		c    byte
	}
	var toks []tok
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '\\' && i+1 < len(p):
			i++
			toks = append(toks, tok{0, lower(p[i])})
		case c == '%' || c == '_':
			toks = append(toks, tok{c, 0})
		default:
			toks = append(toks, tok{0, lower(c)})
		}
	}
	// match[j] is whether the tokens so far match name[:j].
	match := make([]bool, len(name)+1)
	match[0] = true
	for _, t := range toks {
		next := make([]bool, len(name)+1)
		for j := 0; j <= len(name); j++ {
			switch t.kind {
			case '%':
				next[j] = match[j] || (j > 0 && next[j-1])
			case '_':
				next[j] = j > 0 && match[j-1]
			default:
				next[j] = j > 0 && match[j-1] && lower(name[j-1]) == t.c
			}
		}
		match = next
	}
	return match[len(name)]
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
