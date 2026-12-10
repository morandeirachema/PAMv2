package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/store"
)

// A person's own keys for the SSH proxy (PAMv2's Phase 12,
// PAM_PROXY_PUBLICKEY_LOGIN): an OpenSSH public key or a FIDO2 security key
// (sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com), in the
// authorized_keys format `ssh-keygen` writes. A key signs its owner in, read
// from their row at each login; it is registered, listed and removed by its
// owner only, and every step is on record.

// sshLoginKeyTypes are the key types a person may register.
var sshLoginKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519: true, ssh.KeyAlgoECDSA256: true, ssh.KeyAlgoECDSA384: true, ssh.KeyAlgoECDSA521: true,
	ssh.KeyAlgoRSA: true, ssh.KeyAlgoSKED25519: true, ssh.KeyAlgoSKECDSA256: true,
}

// addSSHLoginKey is POST /api/me/ssh-keys {name, public_key}.
func (s *Server) addSSHLoginKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenOwner(w, r)
	if !ok {
		return
	}
	var in struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	if !readJSON(w, r, &in) || !checkName(w, "name", in.Name) {
		return
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(in.PublicKey)))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "public_key is not an authorized_keys line: "+err.Error())
		return
	}
	if !sshLoginKeyTypes[key.Type()] {
		writeError(w, http.StatusUnprocessableEntity, "a key of type "+key.Type()+" cannot sign in here")
		return
	}
	if key.Type() == ssh.KeyAlgoRSA {
		if ck, ok := key.(ssh.CryptoPublicKey); ok {
			if rk, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && rk.Size()*8 < 3072 {
				writeError(w, http.StatusUnprocessableEntity, "an RSA key must be at least 3072 bits")
				return
			}
		}
	}
	k := store.SSHLoginKey{Username: u.Username, Name: in.Name, Fingerprint: ssh.FingerprintSHA256(key),
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))}
	if err := s.store.CreateSSHLoginKey(r.Context(), &k); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "this key, or a key of this name of yours, is registered already")
			return
		}
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "ssh_key.add", fmt.Sprintf("user:%s key:%s type:%s name:%s", auditField(u.Username, 128), k.Fingerprint, key.Type(), auditField(k.Name, 128)))
	writeJSON(w, http.StatusCreated, k)
}

// listSSHLoginKeys is GET /api/me/ssh-keys.
func (s *Server) listSSHLoginKeys(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenOwner(w, r)
	if !ok {
		return
	}
	keys, err := s.store.ListSSHLoginKeys(r.Context(), u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

// removeSSHLoginKey is DELETE /api/me/ssh-keys/{id}: one of the caller's own.
func (s *Server) removeSSHLoginKey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenOwner(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.store.DeleteSSHLoginKey(r.Context(), id, u.Username); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "ssh_key.remove", fmt.Sprintf("user:%s id:%d", auditField(u.Username, 128), id))
	w.WriteHeader(http.StatusNoContent)
}
