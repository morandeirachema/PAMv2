package memstore

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// errOneSubject is a request naming both a target and a directory group, or
// neither (pgstore: the access_requests_one_subject constraint).
var errOneSubject = errors.New("memstore: an access request names a target or a directory group, not both")

// DueDirectoryGroupRequests returns the requests for a group that owe the
// directory a change at now, oldest first (PAMv2's Phase 33).
func (m *Memstore) DueDirectoryGroupRequests(_ context.Context, now time.Time, limit int) ([]store.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.AccessRequest
	for _, ar := range m.accessReq {
		if store.DirectoryGroupDue(&ar, now) {
			out = append(out, ar)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// groupRequestLocked is the request for a group with id; the caller holds
// the lock.
func (m *Memstore) groupRequestLocked(id int64) (store.AccessRequest, error) {
	ar, ok := m.accessReq[id]
	if !ok || ar.DirectoryGroup == "" {
		return ar, store.ErrNotFound
	}
	return ar, nil
}

// MarkDirectoryGroupAdded records the account put in the group.
func (m *Memstore) MarkDirectoryGroupAdded(_ context.Context, id int64, groupDN, memberDN string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ar, err := m.groupRequestLocked(id)
	if err != nil {
		return err
	}
	if ar.GroupAddedAt != nil || ar.GroupRemovedAt != nil {
		return store.ErrConflict
	}
	t := at.UTC()
	ar.GroupDN, ar.GroupMemberDN, ar.GroupAddedAt = groupDN, memberDN, &t
	ar.GroupAttempts, ar.GroupNextAttempt, ar.GroupLastError = 0, nil, ""
	m.accessReq[id] = ar
	return nil
}

// MarkDirectoryGroupAdding records the account an addition is about to put
// in the group.
func (m *Memstore) MarkDirectoryGroupAdding(_ context.Context, id int64, groupDN, memberDN string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ar, err := m.groupRequestLocked(id)
	if err != nil {
		return err
	}
	if ar.GroupAddedAt != nil || ar.GroupRemovedAt != nil {
		return store.ErrConflict
	}
	ar.GroupDN, ar.GroupMemberDN = groupDN, memberDN
	m.accessReq[id] = ar
	return nil
}

// MarkDirectoryGroupRemoved records the membership ended.
func (m *Memstore) MarkDirectoryGroupRemoved(_ context.Context, id int64, at time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ar, err := m.groupRequestLocked(id)
	if err != nil {
		return err
	}
	if ar.GroupRemovedAt != nil {
		return store.ErrConflict
	}
	t := at.UTC()
	ar.GroupRemovedAt, ar.GroupNextAttempt = &t, nil
	if ar.GroupEndReason == "" {
		ar.GroupEndReason = reason
	}
	m.accessReq[id] = ar
	return nil
}

// DeferDirectoryGroupChange records a change the directory did not take.
func (m *Memstore) DeferDirectoryGroupChange(_ context.Context, id int64, next time.Time, lastError string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ar, err := m.groupRequestLocked(id)
	if err != nil || ar.GroupRemovedAt != nil {
		return 0, store.ErrNotFound
	}
	t := next.UTC()
	ar.GroupAttempts++
	ar.GroupNextAttempt, ar.GroupLastError = &t, lastError
	m.accessReq[id] = ar
	return ar.GroupAttempts, nil
}

// EndDirectoryGroupRequests ends the memberships requester holds or may yet
// hold.
func (m *Memstore) EndDirectoryGroupRequests(_ context.Context, requester, reason string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, ar := range m.accessReq {
		if ar.DirectoryGroup == "" || ar.GroupRemovedAt != nil || ar.GroupEndReason != "" ||
			!strings.EqualFold(ar.Requester, requester) || (ar.Status != "pending" && ar.Status != "approved") {
			continue
		}
		ar.GroupEndReason, ar.GroupNextAttempt = reason, nil
		m.accessReq[id] = ar
		n++
	}
	return n, nil
}

// ListDirectoryGroupRequests returns the requests for a group, newest first.
func (m *Memstore) ListDirectoryGroupRequests(_ context.Context, open bool, limit int) ([]store.AccessRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.AccessRequest
	for _, ar := range m.accessReq {
		if ar.DirectoryGroup == "" {
			continue
		}
		if open && (ar.GroupRemovedAt != nil || (ar.Status != "pending" && ar.Status != "approved" && ar.Status != "cancelled")) {
			continue
		}
		out = append(out, ar)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// PutDirectoryGroupReconcile stores a group's reading in place of the old.
func (m *Memstore) PutDirectoryGroupReconcile(_ context.Context, r store.DirectoryGroupReconcile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.ReconciledAt = r.ReconciledAt.UTC()
	r.Outside = append([]string{}, r.Outside...)
	r.Unseen = append([]string{}, r.Unseen...)
	m.groupReconciles[r.Group] = r
	return nil
}

// ListDirectoryGroupReconciles returns each group's latest reading, by name.
func (m *Memstore) ListDirectoryGroupReconciles(_ context.Context) ([]store.DirectoryGroupReconcile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.DirectoryGroupReconcile, 0, len(m.groupReconciles))
	for _, r := range m.groupReconciles {
		r.Outside = append([]string{}, r.Outside...)
		r.Unseen = append([]string{}, r.Unseen...)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Group < out[j].Group })
	return out, nil
}
