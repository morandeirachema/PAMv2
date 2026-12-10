package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// personalTokenContract holds both backends to one behavior for people's own
// tokens (PAMv2's Phase 11): an owner must be a person, a name is theirs once,
// a token is found by its hash and listed by its owner, touched, deleted, and
// gone with its owner.
func personalTokenContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	stamp := time.Now().UnixNano()
	owner := &store.User{Username: "pt-owner-" + itoa(stamp), Role: "user", Active: true, TokenHash: "pt-user-" + itoa(stamp)}
	if err := st.CreateUser(ctx, owner); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	exp := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	tok := &store.PersonalToken{Username: owner.Username, Name: "ci", TokenHash: "pt-hash-" + itoa(stamp), ExpiresAt: exp}
	if err := st.CreatePersonalToken(ctx, tok); err != nil || tok.ID == 0 || tok.CreatedAt.IsZero() {
		t.Fatalf("CreatePersonalToken: %+v %v", tok, err)
	}
	if err := st.CreatePersonalToken(ctx, &store.PersonalToken{Username: owner.Username, Name: "ci", TokenHash: "pt-other-" + itoa(stamp), ExpiresAt: exp}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a name the owner already used: %v, want ErrConflict", err)
	}
	if err := st.CreatePersonalToken(ctx, &store.PersonalToken{Username: "nobody-" + itoa(stamp), Name: "x", TokenHash: "pt-none-" + itoa(stamp), ExpiresAt: exp}); err == nil {
		t.Fatal("a token for nobody was created")
	}
	got, err := st.GetPersonalTokenByHash(ctx, tok.TokenHash)
	if err != nil || got.ID != tok.ID || got.Username != owner.Username || !got.ExpiresAt.Equal(exp) || got.LastUsedAt != nil {
		t.Fatalf("GetPersonalTokenByHash: %+v %v", got, err)
	}
	if _, err := st.GetPersonalTokenByHash(ctx, "no-such-hash"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown hash: %v", err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	if err := st.TouchPersonalToken(ctx, tok.ID, at); err != nil {
		t.Fatal(err)
	}
	mine, err := st.ListPersonalTokens(ctx, owner.Username)
	if err != nil || len(mine) != 1 || mine[0].LastUsedAt == nil || !mine[0].LastUsedAt.Equal(at) {
		t.Fatalf("ListPersonalTokens(owner): %+v %v", mine, err)
	}
	if all, err := st.ListPersonalTokens(ctx, ""); err != nil || len(all) < 1 {
		t.Fatalf("ListPersonalTokens(everyone): %+v %v", all, err)
	}
	second := &store.PersonalToken{Username: owner.Username, Name: "laptop", TokenHash: "pt-second-" + itoa(stamp), ExpiresAt: exp}
	if err := st.CreatePersonalToken(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePersonalToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePersonalToken(ctx, tok.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a second delete: %v", err)
	}
	// A person's deletion takes their tokens.
	if err := st.DeleteUser(ctx, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetPersonalTokenByHash(ctx, second.TokenHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a deleted person's token: %v", err)
	}
}

func itoa(n int64) string {
	const digits = "0123456789"
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{digits[n%10]}, b...)
		n /= 10
	}
	return string(b)
}
