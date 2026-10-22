package storetest

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/store"
)

// testSettings covers the Phase 22 slice: a key is absent until written,
// replaced on a second write, and keys do not bleed into each other.
func testSettings(t *testing.T, st store.Store) {
	ctx := context.Background()
	_, err := st.GetSetting(ctx, "killswitch")
	wantErr(t, err, store.ErrNotFound)
	must(t, st.PutSetting(ctx, "killswitch", `{"engaged":true}`))
	v, err := st.GetSetting(ctx, "killswitch")
	must(t, err)
	if v != `{"engaged":true}` {
		t.Fatal(v)
	}
	must(t, st.PutSetting(ctx, "killswitch", `{"engaged":false}`))
	v, _ = st.GetSetting(ctx, "killswitch")
	if v != `{"engaged":false}` {
		t.Fatalf("second write did not replace: %s", v)
	}
	must(t, st.PutSetting(ctx, "other", "x"))
	v, _ = st.GetSetting(ctx, "killswitch")
	if v != `{"engaged":false}` {
		t.Fatalf("keys bled: %s", v)
	}
	_, err = st.GetSetting(ctx, "")
	wantErr(t, err, store.ErrNotFound)
}
