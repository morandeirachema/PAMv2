package api

// recording_collections.go is Phase 295: a recording collection is a named set
// of session recordings with its own readers. Until it, a recording had one
// audience — everyone holding `read_audit`, who can replay every session ever
// recorded — and nobody else. Handing an investigator or an external auditor
// the evidence for one case meant handing them all of it, or exporting copies
// (Phase 283) that then live outside PAMv1's audit trail.
//
// Two sides, with different callers:
//
//   - MANAGING a collection hands out access to recordings, so it needs both
//     capabilities that act implies: `manage_users` (it is an access grant) and
//     `read_audit` (nobody delegates what they cannot themselves see — without
//     this, `manage_users` alone could build a collection, join it, and read
//     recordings that capability does not confer).
//   - READING through one needs no capability at all: membership is the
//     authorization. That is the point of the feature, and why the read side
//     is written to give a non-member nothing — not the collection's name, not
//     whether an id exists.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// maxCollectionDescription bounds a collection's free-text description.
const maxCollectionDescription = 500

// collectionManager is the guard every collection-managing handler starts
// with: the route already required `manage_users`; this adds `read_audit`.
func (s *Server) collectionManager(w http.ResponseWriter, r *http.Request) bool {
	if principalFrom(r.Context()).Can(auth.CapReadAudit) {
		return true
	}
	s.audit(r.Context(), "authz.denied", r.Method+" "+r.URL.Path+" reason:needs-read-audit")
	writeError(w, http.StatusForbidden, "managing a recording collection needs read_audit as well as manage_users")
	return false
}

// recordingCollectionOut is a collection as the managing side sees it.
type recordingCollectionOut struct {
	store.RecordingCollection
	// Expired says the collection no longer admits anybody; it is listed all
	// the same, because who could read what until when is the record.
	Expired bool `json:"expired"`
}

// listRecordingCollections returns every collection with its recordings and
// members (`read_audit`: an auditor may see how recording access was handed
// out, even though only a manager may change it).
func (s *Server) listRecordingCollections(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListRecordingCollections(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	now := time.Now()
	out := make([]recordingCollectionOut, 0, len(all))
	for _, c := range all {
		out = append(out, recordingCollectionOut{RecordingCollection: c, Expired: c.Expired(now)})
	}
	writeJSON(w, http.StatusOK, out)
}

// createRecordingCollection creates an empty collection.
func (s *Server) createRecordingCollection(w http.ResponseWriter, r *http.Request) {
	if !s.collectionManager(w, r) {
		return
	}
	var in struct {
		Name        string     `json:"name"`
		Description string     `json:"description"`
		ExpiresAt   *time.Time `json:"expires_at"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !checkName(w, "name", in.Name) {
		return
	}
	if len(in.Description) > maxCollectionDescription {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("description is longer than %d characters", maxCollectionDescription))
		return
	}
	// An expiry already in the past would create a collection that admits
	// nobody and looks, in a list, like one that once did.
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		writeError(w, http.StatusUnprocessableEntity, "expires_at must be in the future")
		return
	}
	c := &store.RecordingCollection{
		Name: in.Name, Description: in.Description, CreatedBy: actorFrom(r.Context()), ExpiresAt: in.ExpiresAt,
	}
	if err := s.store.CreateRecordingCollection(r.Context(), c); err != nil {
		storeError(w, err)
		return
	}
	expires := "never"
	if c.ExpiresAt != nil {
		expires = c.ExpiresAt.UTC().Format(time.RFC3339)
	}
	s.audit(r.Context(), "recording.collection.create", fmt.Sprintf("collection:%d name:%s expires:%s", c.ID, c.Name, expires))
	writeJSON(w, http.StatusCreated, recordingCollectionOut{RecordingCollection: *c})
}

// loadCollection reads the collection named by the {id} path value.
func (s *Server) loadCollection(w http.ResponseWriter, r *http.Request) (*store.RecordingCollection, bool) {
	id, ok := idParam(w, r)
	if !ok {
		return nil, false
	}
	c, err := s.store.GetRecordingCollection(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return nil, false
	}
	return c, true
}

// deleteRecordingCollection removes a collection, ending every member's access.
func (s *Server) deleteRecordingCollection(w http.ResponseWriter, r *http.Request) {
	if !s.collectionManager(w, r) {
		return
	}
	c, ok := s.loadCollection(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteRecordingCollection(r.Context(), c.ID); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "recording.collection.delete",
		fmt.Sprintf("collection:%d name:%s recordings:%d members:%d", c.ID, c.Name, len(c.Recordings), len(c.Members)))
	w.WriteHeader(http.StatusNoContent)
}

// recordingOnDisk reports whether name is a stored recording right now.
func (s *Server) recordingOnDisk(name string) (os.FileInfo, bool) {
	if s.recordingDir == "" || !recordingNameRe.MatchString(name) {
		return nil, false
	}
	fi, err := os.Stat(filepath.Join(s.recordingDir, name)) // #nosec G304 -- name is validated against recordingNameRe above and joined under the recording directory
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	return fi, true
}

// addRecordingCollectionItem names a stored recording in a collection.
func (s *Server) addRecordingCollectionItem(w http.ResponseWriter, r *http.Request) {
	if !s.collectionManager(w, r) {
		return
	}
	c, ok := s.loadCollection(w, r)
	if !ok {
		return
	}
	var in struct {
		Recording string `json:"recording"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !recordingNameRe.MatchString(in.Recording) {
		writeError(w, http.StatusUnprocessableEntity, "not a recording name")
		return
	}
	// It must exist NOW. A collection may outlive a recording — that is a
	// record of what was once evidence — but it must not be seeded with a
	// name that never was one: a member would be told they hold evidence
	// that does not exist, and a file later written under that name would
	// fall into a collection nobody chose it for.
	if _, ok := s.recordingOnDisk(in.Recording); !ok {
		writeError(w, http.StatusNotFound, "no such recording")
		return
	}
	if err := s.store.AddRecordingCollectionItem(r.Context(), c.ID, in.Recording, actorFrom(r.Context())); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "recording.collection.item_add", fmt.Sprintf("collection:%d name:%s file:%s", c.ID, c.Name, in.Recording))
	w.WriteHeader(http.StatusNoContent)
}

// removeRecordingCollectionItem takes a recording out of a collection.
func (s *Server) removeRecordingCollectionItem(w http.ResponseWriter, r *http.Request) {
	if !s.collectionManager(w, r) {
		return
	}
	c, ok := s.loadCollection(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !recordingNameRe.MatchString(name) {
		writeError(w, http.StatusUnprocessableEntity, "not a recording name")
		return
	}
	if err := s.store.RemoveRecordingCollectionItem(r.Context(), c.ID, name); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "recording.collection.item_remove", fmt.Sprintf("collection:%d name:%s file:%s", c.ID, c.Name, name))
	w.WriteHeader(http.StatusNoContent)
}

// addRecordingCollectionMember lets a username read a collection. The name is
// not checked against the user list: a directory user has no local row until
// they log in, and membership is inert until somebody proves they are that
// name — the same reason a target grant may name a user who has never logged in.
func (s *Server) addRecordingCollectionMember(w http.ResponseWriter, r *http.Request) {
	if !s.collectionManager(w, r) {
		return
	}
	c, ok := s.loadCollection(w, r)
	if !ok {
		return
	}
	var in struct {
		Username string `json:"username"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !checkName(w, "username", in.Username) {
		return
	}
	in.Username = personName(in.Username) // one name per person (Phase 9)
	if err := s.store.AddRecordingCollectionMember(r.Context(), c.ID, in.Username, actorFrom(r.Context())); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "recording.collection.member_add", fmt.Sprintf("collection:%d name:%s user:%s", c.ID, c.Name, in.Username))
	w.WriteHeader(http.StatusNoContent)
}

// removeRecordingCollectionMember ends a username's access to a collection.
func (s *Server) removeRecordingCollectionMember(w http.ResponseWriter, r *http.Request) {
	if !s.collectionManager(w, r) {
		return
	}
	c, ok := s.loadCollection(w, r)
	if !ok {
		return
	}
	username := r.PathValue("username")
	if !checkName(w, "username", username) {
		return
	}
	username = personName(username) // as it was added (Phase 9)
	if err := s.store.RemoveRecordingCollectionMember(r.Context(), c.ID, username); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "recording.collection.member_remove", fmt.Sprintf("collection:%d name:%s user:%s", c.ID, c.Name, username))
	w.WriteHeader(http.StatusNoContent)
}

// --- the reading side: membership is the authorization ---

// collectionReader refuses the one signed-in identity that must not read
// evidence: an MFA-enrollment session, which exists to finish setup and
// nothing else. Everyone else who reaches an X-API-Key route is a person (or
// the bootstrap / break-glass administrator); agent, application and SCIM
// keys authenticate on their own surfaces and never arrive here.
func (s *Server) collectionReader(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p := principalFrom(r.Context())
	if p.EnrollOnly {
		s.audit(r.Context(), "authz.denied", r.Method+" "+r.URL.Path+" reason:enroll-only-session")
		writeError(w, http.StatusForbidden, "finish MFA enrollment first")
		return nil, false
	}
	return p, true
}

// myCollectionRecording is one recording in a collection, as a member sees it.
type myCollectionRecording struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Available is false for a recording that has since been pruned or
	// purged: the collection still names it, and it can no longer be replayed.
	Available bool       `json:"available"`
	Size      int64      `json:"size,omitempty"`
	Modified  *time.Time `json:"modified,omitempty"`
}

// myRecordingCollection is a collection as one of its members sees it: what
// they may replay and until when. No member list — who else is on a case is
// not something membership entitles a reader to.
type myRecordingCollection struct {
	ID          int64                   `json:"id"`
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	ExpiresAt   *time.Time              `json:"expires_at,omitempty"`
	Recordings  []myCollectionRecording `json:"recordings"`
}

// myRecordingCollections lists the unexpired collections the caller is a
// member of, with the recordings each lets them replay.
func (s *Server) myRecordingCollections(w http.ResponseWriter, r *http.Request) {
	p, ok := s.collectionReader(w, r)
	if !ok {
		return
	}
	all, err := s.store.ListRecordingCollections(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	now := time.Now()
	out := []myRecordingCollection{}
	for _, c := range all {
		if c.Expired(now) || !slices.Contains(c.Members, p.Name) {
			continue
		}
		mine := myRecordingCollection{ID: c.ID, Name: c.Name, Description: c.Description, ExpiresAt: c.ExpiresAt,
			Recordings: make([]myCollectionRecording, 0, len(c.Recordings))}
		for _, name := range c.Recordings {
			rec := myCollectionRecording{Name: name, Kind: recordingKind(name)}
			if fi, ok := s.recordingOnDisk(name); ok {
				mod := fi.ModTime().UTC()
				rec.Available, rec.Size, rec.Modified = true, fi.Size(), &mod
			}
			mine.Recordings = append(mine.Recordings, rec)
		}
		out = append(out, mine)
	}
	writeJSON(w, http.StatusOK, out)
}

// playCollectionRecording replays one recording to a member of a collection
// that names it. Authorization is store.RecordingCollection.Admits and nothing
// else; everything after it is playRecording unchanged — the same hash check,
// the same fail-closed `session.playback` row, the same decryption.
//
// Every refusal is ONE answer, 404 "no such recording": the collection does
// not exist, the caller is not in it, it has expired, or it does not name
// that file. A non-member must not be able to learn which collection ids
// exist, what a collection holds, or — by probing names — which recordings
// are on disk. The reason is in the audit row, where the people entitled to
// it can read it.
func (s *Server) playCollectionRecording(w http.ResponseWriter, r *http.Request) {
	p, ok := s.collectionReader(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	refuse := func(reason string) {
		s.audit(r.Context(), "recording.collection.denied",
			fmt.Sprintf("collection:%d file:%s reason:%s", id, auditField(name, 200), reason))
		writeError(w, http.StatusNotFound, "no such recording")
	}
	if !recordingNameRe.MatchString(name) {
		refuse("not-a-recording-name")
		return
	}
	c, err := s.store.GetRecordingCollection(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		refuse("no-such-collection")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	now := time.Now()
	switch {
	case !slices.Contains(c.Members, p.Name):
		refuse("not-a-member")
		return
	case c.Expired(now):
		refuse("collection-expired")
		return
	case !c.Admits(p.Name, name, now):
		refuse("not-in-collection")
		return
	}
	// A recording the collection still names but that has since been pruned:
	// refused here, so the trail does not gain a "viewed" row for a file
	// that was never served.
	if _, ok := s.recordingOnDisk(name); !ok {
		refuse("recording-gone")
		return
	}
	// Recorded before a byte leaves, and fail closed like the playback row
	// that follows: this is the row that says under WHICH authority the
	// recording was read, and `session.playback` alone cannot tell a
	// collection member from a `read_audit` holder.
	if !s.mustAudit(w, r.Context(), "recording.collection.view",
		fmt.Sprintf("collection:%d name:%s file:%s", c.ID, c.Name, name)) {
		return
	}
	s.playRecording(w, r)
}
