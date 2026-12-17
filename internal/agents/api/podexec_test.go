package api_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoAgentToolOpensPodsExec holds the threat model's line for agents
// (PAMv2's Phase 31): since then internal/k8s can open pods/exec, for a
// person's session through the SSH gateway, and no agent may reach it. No
// production file of the agent broker, nor the server's door for its tools
// (internal/api/agent_*.go), calls the exec stream or makes the token an exec
// session runs on; the k8s_* tools keep their fixed table, which has no path
// to exec.
func TestNoAgentToolOpensPodsExec(t *testing.T) {
	forbidden := []string{"ExecPod(", "ExecOptions", "ExecStream", "CreateBindingSecret(", "RequestBoundToken("}
	var files []string
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	door, err := filepath.Glob(filepath.Join("..", "..", "api", "agent_*.go"))
	if err != nil || len(door) == 0 {
		t.Fatalf("the server's agent door is not where this test looks: %v", err)
	}
	for _, f := range door {
		if !strings.HasSuffix(f, "_test.go") {
			files = append(files, f)
		}
	}
	if len(files) < 50 {
		t.Fatalf("scanned %d files: the walk is broken, not the code", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- test-only walk over the repository's own sources
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range forbidden {
			if strings.Contains(string(b), name) {
				t.Errorf("%s names %s: an agent's door reaches the exec path a person's session alone may use", f, name)
			}
		}
	}
}
