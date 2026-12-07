package repodocs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// vocabulary is every action the audit vocabulary (the low-level doc's §5)
// names. A row's first cell lists actions in backticks; one written as a
// suffix (`.resumed`) completes the first action's prefix.
func vocabulary(t *testing.T, root string) map[string]bool {
	t.Helper()
	doc := mustRead(t, root, "docs/AGENT-BROKER-ARCHITECTURE-LOW-LEVEL.md")
	start := strings.Index(doc, "## 5. Audit action vocabulary")
	end := strings.Index(doc, "## 6. ")
	if start < 0 || end < start {
		t.Fatal("the low-level doc has no §5 before §6")
	}
	tick := regexp.MustCompile("`([^`]+)`")
	out := map[string]bool{}
	for _, line := range strings.Split(doc[start:end], "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cell := strings.SplitN(line[1:], "|", 2)[0]
		prefix := ""
		for i, m := range tick.FindAllStringSubmatch(cell, -1) {
			name := m[1]
			if i == 0 {
				if dot := strings.LastIndex(name, "."); dot > 0 {
					prefix = name[:dot]
				}
			}
			if strings.HasPrefix(name, ".") {
				name = prefix + name
			}
			out[name] = true
		}
	}
	if len(out) < 50 {
		t.Fatalf("read %d actions from §5; the table's shape changed", len(out))
	}
	return out
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// TestDetectionRules (Phase 59): every Sigma rule under deploy/agent-broker/detections is
// shaped for PAMvMCP's stream (an id, a title, a level, the pamvmcp/ocsf
// log source, a condition), every action it keys on is one the audit
// vocabulary names, and a correlation counts a rule that exists.
func TestDetectionRules(t *testing.T) {
	root := repoRoot(t)
	vocab := vocabulary(t, root)
	files, err := filepath.Glob(filepath.Join(root, "deploy", "agent-broker", "detections", "*.yml"))
	if err != nil || len(files) < 10 {
		t.Fatalf("%d detection rules (%v)", len(files), err)
	}
	ids, named := map[string]bool{}, map[string]bool{}
	var counted []string
	levels := map[string]bool{"informational": true, "low": true, "medium": true, "high": true, "critical": true}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(f)
		for n := 0; ; n++ {
			var doc map[string]any
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			where := filepath.Base(path)
			id, _ := doc["id"].(string)
			if title, _ := doc["title"].(string); title == "" || !uuidRE.MatchString(id) || ids[id] {
				t.Fatalf("%s #%d: a title and a fresh lowercase UUID are required (%q)", where, n, id)
			}
			ids[id] = true
			if l, _ := doc["level"].(string); !levels[l] {
				t.Fatalf("%s #%d: level %q", where, n, l)
			}
			if name, ok := doc["name"].(string); ok {
				named[name] = true
			}
			if corr, ok := doc["correlation"].(map[string]any); ok {
				rules, _ := corr["rules"].([]any)
				for _, r := range rules {
					counted = append(counted, r.(string))
				}
				if len(rules) == 0 || corr["timespan"] == nil || corr["type"] == nil {
					t.Fatalf("%s #%d: a correlation needs rules, a type and a timespan", where, n)
				}
				continue
			}
			ls, _ := doc["logsource"].(map[string]any)
			if ls["product"] != "pamvmcp" || ls["service"] != "ocsf" {
				t.Fatalf("%s #%d: log source %v", where, n, ls)
			}
			det, _ := doc["detection"].(map[string]any)
			if c, _ := det["condition"].(string); c == "" {
				t.Fatalf("%s #%d: no condition", where, n)
			}
			keyed := false
			for key, sel := range det {
				m, ok := sel.(map[string]any)
				if key == "condition" || !ok {
					continue
				}
				var ops []string
				switch v := m["api.operation"].(type) {
				case string:
					ops = []string{v}
				case []any:
					for _, x := range v {
						ops = append(ops, x.(string))
					}
				}
				for _, op := range ops {
					keyed = true
					if !vocab[op] {
						t.Errorf("%s #%d keys on %q, which the audit vocabulary does not name", where, n, op)
					}
				}
			}
			if !keyed {
				t.Errorf("%s #%d keys on no action", where, n)
			}
		}
		f.Close()
	}
	for _, c := range counted {
		if !named[c] {
			t.Errorf("a correlation counts %q, which no rule is named", c)
		}
	}
}
