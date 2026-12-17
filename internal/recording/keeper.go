package recording

// Keeper keeps a finished recording somewhere beside the directory it was
// written to (PAMv2's Phase 32: a bucket with Object Lock, internal/worm).
// Keep is called once per recording, when it is closed and its SHA-256 known:
// path is the file, exactly as it is on disk (sealed when PAM_RECORDING_ENCRYPT
// is on), and sha256hex is the digest its row in the trail carries. Keep must
// not block, because the session that made the recording is ending; what it
// cannot keep it says itself. A nil Keeper keeps nothing.
type Keeper interface {
	Keep(path, sha256hex string)
}
