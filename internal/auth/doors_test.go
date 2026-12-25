package auth

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryDoorAsksNeedsGrant reads the source of every caller of the access
// decision: whether a target is closed without a grant is
// store.Target.NeedsGrant's answer, never a SafeID read at the call, which
// would miss a target that requires a grant (finding FZ) and open it at that
// door alone.
func TestEveryDoorAsksNeedsGrant(t *testing.T) {
	calls := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			if !strings.Contains(line, "auth.CanConnect") && !strings.Contains(line, "auth.CanAccess") || strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			calls++
			if !strings.Contains(line, ".NeedsGrant()") {
				t.Errorf("%s:%d decides access without asking the target NeedsGrant: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls < 8 {
		t.Fatalf("found %d calls of the access decision, want 8 at least: this test no longer reads them", calls)
	}
}
