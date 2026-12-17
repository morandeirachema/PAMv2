package store

import (
	"context"
	"time"
)

// DirectoryGroupReconcile is the latest reading of one directory group PAMv2
// manages (PAMv2's Phase 33): how many members the directory lists, how many
// of them PAMv2 holds there, and the members it did not put there. A reading
// replaces the one before; the trail keeps each one's counts.
type DirectoryGroupReconcile struct {
	Group        string    `json:"group"`
	GroupDN      string    `json:"group_dn"`
	ReconciledAt time.Time `json:"reconciled_at"`
	Members      int       `json:"members"`
	Held         int       `json:"held"`
	// Outside is the members, by DN, that no request of PAMv2's holds there.
	Outside []string `json:"outside"`
	// Unseen is the accounts PAMv2 holds there, by the DN each was added as,
	// that the group does not list by that DN or the account's DN now: taken
	// out by hand, or a reading behind a replica. Each stays held until its
	// window ends and its removal runs.
	Unseen []string `json:"unseen"`
	// Error is why the group could not be read, when it could not.
	Error string `json:"error,omitempty"`
}

// DirectoryGroupStore is the directory side of a request for a group (PAMv2's
// Phase 33): which approved requests owe a change to the directory, what was
// changed, and the latest reading of each group. A request for a group is an
// AccessRequest whose DirectoryGroup is set; these methods read and write its
// Group* fields, and only on such a request.
type DirectoryGroupStore interface {
	// DueDirectoryGroupRequests returns the requests for a group that owe the
	// directory something at now, oldest first, at most limit (0 = all): an
	// approved one whose window has begun and whose member is not yet added;
	// an added one whose window has ended, which is no longer approved, or
	// whose access was cut (GroupEndReason); and one never added that will not
	// be. A request whose next attempt is still to come is not due.
	DueDirectoryGroupRequests(ctx context.Context, now time.Time, limit int) ([]AccessRequest, error)
	// MarkDirectoryGroupAdded records that the requester's account memberDN
	// was put in groupDN at at; compare-and-set on a request not yet added
	// nor ended: ErrConflict otherwise, ErrNotFound when there is no request
	// for a group with that id.
	MarkDirectoryGroupAdded(ctx context.Context, id int64, groupDN, memberDN string, at time.Time) error
	// MarkDirectoryGroupAdding records, before the directory is asked, the
	// group and the account an addition is about to put there: from then on
	// the request's end goes through a removal, whether or not the addition
	// is ever confirmed (a reply lost after the directory made it). Compare-
	// and-set on a request not yet added nor ended: ErrConflict otherwise,
	// ErrNotFound when there is no request for a group with that id.
	MarkDirectoryGroupAdding(ctx context.Context, id int64, groupDN, memberDN string) error
	// MarkDirectoryGroupRemoved records that the membership ended at at, for
	// reason (kept when an access cut already named one); compare-and-set on
	// a membership not yet ended: ErrConflict otherwise, ErrNotFound when
	// there is no request for a group with that id.
	MarkDirectoryGroupRemoved(ctx context.Context, id int64, at time.Time, reason string) error
	// DeferDirectoryGroupChange records a change the directory did not take:
	// one attempt more, the error, and when to try again. It returns the
	// attempts so far; ErrNotFound when there is no open request for a group
	// with that id.
	DeferDirectoryGroupChange(ctx context.Context, id int64, next time.Time, lastError string) (int, error)
	// EndDirectoryGroupRequests ends, for reason, the memberships requester
	// holds or may yet hold (a pending or an approved request not yet ended):
	// their access was cut. The change itself is the worker's, at once. It
	// returns how many it ended; the requester is compared ignoring case.
	EndDirectoryGroupRequests(ctx context.Context, requester, reason string) (int, error)
	// ListDirectoryGroupRequests returns the requests for a group, newest
	// first, at most limit (0 = all): with open, only those that hold or may
	// yet hold a membership (pending, approved or cancelled, and not ended).
	ListDirectoryGroupRequests(ctx context.Context, open bool, limit int) ([]AccessRequest, error)
	// PutDirectoryGroupReconcile stores a group's reading in place of the one
	// before.
	PutDirectoryGroupReconcile(ctx context.Context, r DirectoryGroupReconcile) error
	// ListDirectoryGroupReconciles returns each group's latest reading, by
	// group name.
	ListDirectoryGroupReconciles(ctx context.Context) ([]DirectoryGroupReconcile, error)
}

// DirectoryGroupDue reports whether a request for a group owes the directory
// something at now — the one rule both stores' DueDirectoryGroupRequests
// implement, kept here so that memstore reads it as written.
func DirectoryGroupDue(ar *AccessRequest, now time.Time) bool {
	if ar.DirectoryGroup == "" || ar.GroupRemovedAt != nil {
		return false
	}
	if ar.GroupNextAttempt != nil && ar.GroupNextAttempt.After(now) {
		return false
	}
	ended := ar.GroupEndReason != "" || !now.Before(ar.ExpiresAt)
	if ar.GroupAddedAt != nil {
		return ended || ar.Status != "approved"
	}
	switch ar.Status {
	case "approved":
		started := ar.NotBefore == nil || !now.Before(*ar.NotBefore)
		return started || ended
	case "cancelled":
		return true
	case "pending":
		// A pending request whose window has passed may yet be approved;
		// it owes nothing until then.
		return false
	}
	return false
}
