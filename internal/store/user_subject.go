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
}
