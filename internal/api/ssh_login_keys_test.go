package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"golang.org/x/crypto/ssh"
)

// skED25519Line is an authorized_keys line for a FIDO2 security key
// (sk-ssh-ed25519@openssh.com), in the wire format OpenSSH writes: the type,
// the key, the application.
func skED25519Line(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wire := ssh.Marshal(struct {
		Name        string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, pub, "ssh:"})
	return ssh.KeyAlgoSKED25519 + " " + base64.StdEncoding.EncodeToString(wire) + " yubikey"
}

// TestAPersonRegistersTheirSSHKeys is PAMv2's Phase 12 at the API: a person
// registers an OpenSSH key and a FIDO2 (sk-) key, lists and removes them;
// the bootstrap key has none; a weak RSA key and text that is no key are
// refused; a key registered by anyone is not registered twice.
func TestAPersonRegistersTheirSSHKeys(t *testing.T) {
	srv, _ := newTestServerStore(t)
	code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "ada", "role": "user"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	ada := jsonMap(t, body)["token"].(string)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	ed := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	add := func(key, name, line string) int {
		code, _ := do(t, srv, http.MethodPost, "/api/me/ssh-keys", key, map[string]any{"name": name, "public_key": line})
		return code
	}
	if c := add(testAPIKey, "x", ed); c != http.StatusForbidden {
		t.Fatalf("the bootstrap key registered a key: %d", c)
	}
	if c := add(ada, "laptop", ed); c != http.StatusCreated {
		t.Fatalf("an ed25519 key: %d", c)
	}
	if c := add(ada, "again", ed); c != http.StatusConflict {
		t.Fatalf("the same key twice: %d", c)
	}
	if c := add(ada, "yubikey", skED25519Line(t)); c != http.StatusCreated {
		t.Fatalf("a FIDO2 sk- key: %d", c)
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	weakPub, _ := ssh.NewPublicKey(&weak.PublicKey)
	if c := add(ada, "old", string(ssh.MarshalAuthorizedKey(weakPub))); c != http.StatusUnprocessableEntity {
		t.Fatalf("a 2048-bit RSA key: %d", c)
	}
	if c := add(ada, "junk", "not a key"); c != http.StatusUnprocessableEntity {
		t.Fatalf("text that is no key: %d", c)
	}
	code, body = do(t, srv, http.MethodGet, "/api/me/ssh-keys", ada, nil)
	var keys []map[string]any
	if code != http.StatusOK {
		t.Fatalf("list: %d", code)
	}
	keys = jsonList(t, body)
	if len(keys) != 2 {
		t.Fatalf("ada's keys: %v", keys)
	}
	id := int64(keys[0]["id"].(float64))
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/ssh-keys/%d", id), ada, nil); code != http.StatusNoContent {
		t.Fatalf("remove: %d", code)
	}
}

func jsonList(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("not a JSON list: %v: %s", err, data)
	}
	return out
}
