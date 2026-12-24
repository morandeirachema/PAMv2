package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// recordedByUse marks a function that opens a vaulted secret in order to use
// it against a host itself: it must call recordUse first.
const recordedByUse = "recordUse"

// vaultOpens is every function in this package that opens a vaulted secret,
// and how that use is accounted for before it matters. A function that uses
// the secret against a host says recordedByUse; any other says, in a sentence,
// why it does not need to.
var vaultOpens = map[string]string{
	"Server.runAccountScan":          recordedByUse,
	"Server.removeSSHKey":            recordedByUse, // PAMv2's Phase 35: the login that reads and rewrites one key file
	"Server.reconcileOne":            recordedByUse,
	"Server.rotateCredential":        recordedByUse,
	"Server.loadGroupMembers":        recordedByUse,
	"Server.shareCredentialGroup":    recordedByUse, // PAMv2's Phase 18: each member is opened to be sealed once as the account
	"Server.dependencyLogin":         recordedByUse,
	"Server.execWinRM":               recordedByUse,
	"Server.execKubectl":             recordedByUse,
	"Server.viewerTunnel":            recordedByUse,
	"Server.CollectSessionForensics": recordedByUse,
	"Server.scanSSHKeys":             recordedByUse, // PAMv2's Phase 28: the scan's login, recorded before it is opened
	"Server.managedKeys":             recordedByUse, // each vaulted key opened to read its public half, recorded first
	"Server.escrowExport":            recordedByUse, // v0.3.1: escrow.export_started (recordEscrowIntent) before escrow.Gather opens anything
	"Server.setCredentialSecret":     recordedByUse, // finding FU: opened only to see whether the secret given is the one already vaulted, after the login on record
	"Server.openMySQLAdmin":          recordedByUse, // PAMv2's Phase 34: the sweep's administrative login, recorded before it drops an account

	"sshExecTool.Execute":         "the server's agent door's tool (PAMv2's Phase 5): the agent broker writes the call's intent to its chain before the door runs it, and does not run it otherwise",
	"Server.deliverAppSecret":     "a delivery to an application: mustAuditAs before the secret leaves",
	"Server.doubleLockReveal":     "a delivery to a person: reveal and checkout call mustAudit before the secret leaves",
	"Server.setDoubleLock":        "re-seals the secret under a second password; no host is reached and nothing is delivered",
	"Server.mfaVerify":            "a TOTP seed compared with a typed code; no host is reached",
	"Server.restoreSecretVersion": "opens a previous version to prove it still decrypts before making it current; no host is reached",
	"Server.sendRotationNotice":   "opens a subscription's shared secret (PAMv2's Phase 26), which is no target's credential: a key PAMv2 made to sign a notice with, never sent, and the notice it signs holds no secret",
	"TrailSigners":                "opens the audit trail's rotated head signer from key custody (PAMv2's Phase 6) to sign heads; no host is reached and nothing is delivered",
}

// TestVaultOpensAreRecordedFirst holds invariant 6.4 to the source: every use
// of a vaulted secret is recorded before the target is reached. The 2026-12
// review found six paths that opened a secret and acted on a host with the
// record still to come, one path at a time, by reading. This reads for
// everyone who comes next: a new vault.Decrypt in this package fails here
// until its function is in the table above, and a function that says it
// records the use must call recordUse before each secret it opens.
//
// It checks order in the source, not every branch a function can take: it
// catches a forgotten call, which is what happened six times, and the tests in
// use_recorded_first_test.go prove the behaviour end to end.
func TestVaultOpensAreRecordedFirst(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("package sources: %v", err)
	}
	fset := token.NewFileSet()
	seen := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			type call struct {
				pos    token.Pos
				record bool // recordUse, as opposed to Decrypt
			}
			var calls []call
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Decrypt":
						calls = append(calls, call{ce.Pos(), false})
					case "Gather": // escrow.Gather opens every secret at once (v0.3.1)
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == "escrow" {
							calls = append(calls, call{ce.Pos(), false})
						}
					case "recordUse", "recordEscrowIntent":
						calls = append(calls, call{ce.Pos(), true})
					}
				}
				return true
			})
			sort.Slice(calls, func(i, j int) bool { return calls[i].pos < calls[j].pos })
			who := funcName(fn)
			recorded := false
			for _, c := range calls {
				if c.record {
					recorded = true
					continue
				}
				at := fset.Position(c.pos)
				how, known := vaultOpens[who]
				if !known {
					t.Errorf("%s:%d: %s opens a vaulted secret and is not in vaultOpens. If it uses the secret against a host, call recordUse first and list it as recordedByUse; if not, list it with the reason", at.Filename, at.Line, who)
					continue
				}
				seen[who] = true
				if how == recordedByUse && !recorded {
					t.Errorf("%s:%d: %s opens a vaulted secret before recordUse: the use must be on the audit trail before the secret exists", at.Filename, at.Line, who)
				}
				recorded = false // each secret opened needs its own record
			}
		}
	}
	for who := range vaultOpens {
		if !seen[who] {
			t.Errorf("vaultOpens lists %s, which no longer opens a vaulted secret: remove it", who)
		}
	}
}

// funcName is "Receiver.Name" for a method and "Name" for a function.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}
