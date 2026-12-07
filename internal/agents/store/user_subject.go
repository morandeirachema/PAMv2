package store

import (
	"context"
	"time"
)

// UserSubject binds a PAMvMCP human to one subject of one issuer (Phase 50):
// the `sub` an issuer declared `delegation: user` puts in the tokens that
// person signs in with. Phase 47 recognises the human behind a session by
// that `sub` alone and compares it with a username, which an identity
// provider whose subjects are opaque ids never matches; a binding says who
// the person is, so four-eyes can refuse them their own call. A human may be
// bound to several subjects; one (issuer, subject) names one human. Issuer
// and Subject are compared exactly, as a token's claims are.
type UserSubject struct {
	ID        int64     `json:"id"`
	UserID    int64     `json:"user_id"`
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	// ProvenAt is when the human last proved the binding by signing in at
	// the issuer (Phase 52); nil for an administrator's statement.
	ProvenAt *time.Time `json:"proven_at,omitempty"`
}

// How a binding was made (Phase 52).
const (
	SubjectStated = "stated"
	SubjectProven = "proven"
)

// Made is SubjectProven for a binding the human proved, SubjectStated for one
// an administrator stated.
func (b UserSubject) Made() string {
	if b.ProvenAt != nil {
		return SubjectProven
	}
	return SubjectStated
}

// What a proof did to the bindings (Phase 52), as Proof.Outcome says.
const (
	ProofCreated  = "created"  // nobody was bound to the subject
	ProofUpgraded = "upgraded" // the same human's stated binding is now proven
	ProofAgain    = "again"    // the same human proved it again
	ProofReplaced = "replaced" // another human's stated binding gave way
)

// Proof is what ProveUserSubject did: the binding as it now stands, and the
// one that stood before (nil for ProofCreated; the same row before it was
// proven, or proven again; another human's for ProofReplaced), so that
// RestoreUserSubject can put things back exactly.
type Proof struct {
	Binding UserSubject
	Prev    *UserSubject
	Outcome string
}

// UserSubjectStore keeps the bindings between humans and the subjects they
// sign in with.
type UserSubjectStore interface {
	// BindUserSubject inserts the binding and assigns ID and CreatedAt.
	// ErrNotFound when the user does not exist; ErrConflict when that
	// (issuer, subject) is already bound, to this human or to another.
	BindUserSubject(ctx context.Context, b *UserSubject) error
	// UnbindUserSubject deletes binding id of user userID; ErrNotFound when
	// there is no such binding or it is another user's.
	UnbindUserSubject(ctx context.Context, userID, id int64) error
	// UserBySubject returns the human bound to (issuer, subject), or
	// ErrNotFound. Deleting a user deletes their bindings.
	UserBySubject(ctx context.Context, issuer, subject string) (*User, error)
	// ListUserSubjects returns every binding, ordered by id.
	ListUserSubjects(ctx context.Context) ([]UserSubject, error)
	// SignedInAs names the person the server's single sign-on pinned to
	// (issuer, subject), the latest if a renamed account holds more than one,
	// or ErrNotFound (PAMv2's Phase 4). The server verified the provider's ID
	// token, which is the proof this program's own sign-in asks for; a store
	// without the server's record has none.
	SignedInAs(ctx context.Context, issuer, subject string) (string, error)
	// ProveUserSubject binds (issuer, subject) to user userID as proven at
	// `at`, in one step (Phase 52): a new binding, the same human's binding
	// proven, or another human's stated binding replaced. Another human's
	// proven binding is ErrConflict, and nothing changes; a user that does
	// not exist is ErrNotFound. by is the human, for CreatedBy.
	ProveUserSubject(ctx context.Context, userID int64, issuer, subject, by string, at time.Time) (Proof, error)
	// RestoreUserSubject undoes a proof: p.Binding goes and p.Prev, when
	// there is one, stands again as it was, under its own id.
	RestoreUserSubject(ctx context.Context, p Proof) error
	// ProvenAt is when the human named username last proved a binding at
	// issuer, or ErrNotFound when they hold no proven binding there.
	ProvenAt(ctx context.Context, username, issuer string) (time.Time, error)
}
