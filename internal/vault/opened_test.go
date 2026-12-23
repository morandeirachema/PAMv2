package vault

import (
	"context"
	"slices"
	"testing"
)

// TestDecryptNotesWhatItOpens: under a context somebody collects for, every
// secret the vault opens is noted without its caller doing anything, as is
// what the caller adds; a secret that did not open is not, and what was noted
// is forgotten once taken.
func TestDecryptNotesWhatItOpens(t *testing.T) {
	key, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := v.Encrypt(context.Background(), "s3cret-one", "aad")
	if err != nil {
		t.Fatal(err)
	}
	ctx, opened := WithOpened(context.Background())
	inner, cancel := context.WithCancel(ctx) // as a tool derives its own
	defer cancel()
	if got, err := v.Decrypt(inner, sealed, "aad"); err != nil || got != "s3cret-one" {
		t.Fatalf("decrypt: %q %v", got, err)
	}
	if _, err := v.Decrypt(inner, sealed, "another aad"); err == nil {
		t.Fatal("a secret opened under the wrong aad")
	}
	MarkOpened(inner, "minted-from-it")
	MarkOpened(inner, "")
	if got := opened.Take(); !slices.Equal(got, []string{"s3cret-one", "minted-from-it"}) {
		t.Fatalf("noted %q", got)
	}
	if got := opened.Take(); len(got) != 0 {
		t.Fatalf("kept after it was taken: %q", got)
	}
	// Nobody collects: nothing is noted anywhere, and nothing fails.
	if got, err := v.Decrypt(context.Background(), sealed, "aad"); err != nil || got != "s3cret-one" || OpenedFrom(context.Background()) != nil {
		t.Fatalf("decrypt with nobody collecting: %q %v", got, err)
	}
}
