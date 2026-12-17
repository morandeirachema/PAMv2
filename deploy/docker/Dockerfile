# Base images are pinned BY DIGEST, not only by tag. A tag is a moving pointer:
# `golang:1.27-alpine` is a different image next week, so two builds of the same
# commit produce different binaries and neither the SBOM nor the SLSA provenance
# describes what the other shipped. Dependabot watches this directory weekly and
# raises the digest, so the pin is maintained rather than merely frozen — which is
# the same bargain the deployment manifests make with the server's image tag itself.
#
# The tag names Go's patch release, and it is the `toolchain` line of go.mod:
# CI's vulnerability gate reads the module under that Go, and the binary a release
# ships is compiled by this image, so the two must be one Go
# (TestTheBuildImagesAreTheToolchain, internal/releasedocs; finding EF, Phase 14).
# Raise both together.
FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
# VERSION and COMMIT are stamped into the binary so a running container can say
# what it is (`pam-server -version`, the startup log, and the pam_build_info
# metric). They default to a local-build marker; the release workflow passes the
# real values.
ARG VERSION=dev
ARG COMMIT=none
# The FIPS build (PAMv2's Phase 22): --build-arg GOFIPS140=v1.0.0 builds with
# the toolchain's FIPS 140-3 module, the Go Cryptographic Module v1.0.0
# (CMVP certificate #5247), which that build runs in its enforcing mode
# (cmd/pam-server/fips_enforced.go); "off", the default, is the standard build.
ARG GOFIPS140=off
WORKDIR /src
COPY go.mod go.sum ./
# Cache the module downloads and the Go build cache across builds. Without the
# second mount every build compiles the standard library and every dependency
# from scratch, which is most of the wall clock: the layer cache only helps when
# nothing above it changed, and the whole point of the layer below is that the
# source DID change. `sharing=locked` because two concurrent builds writing one
# module cache corrupt it.
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOFIPS140=${GOFIPS140} go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/pam-server ./cmd/pam-server

# Distroless, static, non-root: minimal attack surface for a credential vault.
# Debian 13: distroless updates only its debian13 images, and stopped updating
# the debian12 tags this used to pin. Dependabot raises the digest within a tag,
# never the Debian release, so moving to the next one is a deliberate edit here.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/pam-server /pam-server
# Every listener the server can open, at its default address: the portal/API,
# the SSH session proxy, the PostgreSQL proxy and the SQL Server proxy. EXPOSE is
# documentation rather than enforcement, so an incomplete list is a reader
# quietly concluding a proxy does not exist. The database proxies default to
# `off`; they listen here only when PAM_DB_ADDR / PAM_MSSQL_ADDR / PAM_MYSQL_ADDR
# / PAM_WEB_ADDR are set.
EXPOSE 8080 2222 5433 1433 3306 8444
# Numeric UID (distroless nonroot = 65532) so Kubernetes runAsNonRoot can verify
# the container is non-root without resolving a username.
USER 65532:65532
# Distroless has no shell/curl, so probe via the binary's own -healthcheck flag.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
	CMD ["/pam-server", "-healthcheck"]
ENTRYPOINT ["/pam-server"]
