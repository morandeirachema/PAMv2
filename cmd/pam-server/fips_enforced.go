// The FIPS build enforces (PAMv2's Phase 22): built with GOFIPS140=v1.0.0,
// which sets the fips140v1.0 build tag, pam-server runs the Go Cryptographic
// Module v1.0.0 in its enforcing mode by default, with no GODEBUG to
// remember. The standard build does not compile this file.

//go:build fips140v1.0

//go:debug fips140=only

package main
