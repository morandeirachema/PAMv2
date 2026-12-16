package sshca_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/morandeirachema/pamv2/internal/sshca"
)

// TestAProviderHasNoWayToReadAKeyOut is PAMv2's Phase 27: the signers that
// hold the authority's key elsewhere answer its public key and signatures,
// and nothing else that could carry the key. A method or a field added to
// either fails here until somebody says why it carries no key.
func TestAProviderHasNoWayToReadAKeyOut(t *testing.T) {
	allowed := map[string][]string{
		"TransitSigner": {"PublicKey", "Sign", "Version"},
		"PKCS11Signer":  {"Close", "PublicKey", "Sign"},
	}
	for _, v := range []any{&sshca.TransitSigner{}, &sshca.PKCS11Signer{}} {
		ty := reflect.TypeOf(v)
		name := ty.Elem().Name()
		for i := 0; i < ty.NumMethod(); i++ {
			if m := ty.Method(i).Name; !slices.Contains(allowed[name], m) {
				t.Errorf("%s.%s: a method a key could leave by", name, m)
			}
		}
		for i := 0; i < ty.Elem().NumField(); i++ {
			if f := ty.Elem().Field(i); f.IsExported() && f.Name != "Made" {
				t.Errorf("%s.%s: an exported field a key could leave by", name, f.Name)
			}
		}
	}
}
