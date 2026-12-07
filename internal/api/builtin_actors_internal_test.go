package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestEveryBuiltInActorIsReserved reads the server's sources for every name it
// acts under itself — an audit event or an alert written with a literal actor,
// a principal built with a literal name, a constant called …Actor — and holds
// each to builtInActor, which is what stops a person being created, or signed
// in, under it. A background job added later with an actor this list does not
// know fails here, before a user can be called the same.
//
// An actor with a colon in it ("app:"+name) is not a literal and is not
// looked for: no person's name may carry a colon, so it cannot be anybody's.
func TestEveryBuiltInActorIsReserved(t *testing.T) {
	found := map[string][]string{}
	note := func(fset *token.FileSet, e ast.Expr) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return
		}
		name, err := strconv.Unquote(lit.Value)
		if err != nil || name == "" {
			return
		}
		found[name] = append(found[name], fset.Position(lit.Pos()).String())
	}
	typeName := func(e ast.Expr) string {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			return x.Sel.Name
		}
		return ""
	}
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// The in-process test servers (radiustest, storetest, …) name
				// the people of their own fixtures.
				if strings.HasSuffix(d.Name(), "test") || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				// The agent broker's code (internal/agents since PAMv2's
				// Phase 5) reserves its own actors' names (agents/auth.Reserved).
				if filepath.Clean(path) == filepath.Join("..", "..", "internal", "agents") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				return perr
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					typ := typeName(x.Type)
					for _, el := range x.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key := typeName(kv.Key)
						if key == "Actor" || (key == "Name" && typ == "Principal") {
							note(fset, kv.Value)
						}
					}
				case *ast.CallExpr:
					if fn := typeName(x.Fun); (fn == "auditAs" || fn == "setActor") && len(x.Args) >= 2 {
						note(fset, x.Args[1])
					}
				case *ast.ValueSpec:
					for i, id := range x.Names {
						if strings.HasSuffix(id.Name, "Actor") && i < len(x.Values) {
							note(fset, x.Values[i])
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The guard reads what it is meant to read: these are in the sources today.
	for _, want := range []string{"bootstrap-admin", "break-glass", "system", "system-scheduler", "kek-rotation", "relay", "unknown"} {
		if len(found[want]) == 0 {
			t.Errorf("the scan no longer finds the built-in actor %q: it has stopped reading what it guards", want)
		}
	}
	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !builtInActor(n) {
			t.Errorf("%q is an actor PAMv1 acts under (%s) and a person can be named the same: add it to builtInActors, or name it system-…", n, found[n][0])
		}
	}
}
