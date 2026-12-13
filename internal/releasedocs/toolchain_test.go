package releasedocs

import (
	"regexp"
	"testing"
)

var (
	toolchainRe  = regexp.MustCompile(`(?m)^toolchain go(\d+\.\d+\.\d+)\s*$`)
	buildImageRe = regexp.MustCompile(`(?m)^FROM golang:([^\s@]+)(@sha256:[0-9a-f]{64})?\s+AS build\s*$`)
	goPatchTagRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)-`)
)

// TestTheBuildImagesAreTheToolchain holds the Go each Dockerfile builds the
// binary with to the module's toolchain line (finding EF, PAMv2's Phase 14).
// CI's vulnerability gate reads the module under the toolchain's Go; a build
// image on another Go made the gate a statement about a binary nobody ships:
// the images were on Go 1.27.4 while the gate passed under 1.27.5, and six
// advisories the code reaches were fixed only in the newer one. So each build
// stage names Go's patch release in its tag, that release is go.mod's, and the
// image is pinned by digest.
func TestTheBuildImagesAreTheToolchain(t *testing.T) {
	m := toolchainRe.FindStringSubmatch(read(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod names no toolchain go<major>.<minor>.<patch>")
	}
	want := m[1]
	for _, f := range []string{"deploy/docker/Dockerfile", "deploy/docker/Dockerfile.pkcs11"} {
		from := buildImageRe.FindStringSubmatch(read(t, f))
		if from == nil {
			t.Errorf("%s: no `FROM golang:<tag>@sha256:<digest> AS build` stage", f)
			continue
		}
		tag, digest := from[1], from[2]
		v := goPatchTagRe.FindStringSubmatch(tag)
		switch {
		case v == nil:
			t.Errorf("%s: the build image golang:%s does not name Go's patch release; name it (golang:%s-…), as go.mod's toolchain does", f, tag, want)
		case v[1] != want:
			t.Errorf("%s: the build image is Go %s and go.mod's toolchain is go%s; raise both together", f, v[1], want)
		}
		if digest == "" {
			t.Errorf("%s: the build image golang:%s is not pinned by digest", f, tag)
		}
	}
}
