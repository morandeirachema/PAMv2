# The agent broker's container image (the code that was PAMvMCP). Two stages:
# build a static binary, ship it on a distroless, non-root base with no shell.
# The HEALTHCHECK uses the binary's own -healthcheck flag because there is no
# curl or wget in the image.
#
# The build context is the REPOSITORY ROOT, where go.mod lives since PAMv2 made
# the agent broker and the server one module:
#   docker build -f agentbroker/deploy/docker/Dockerfile .
# The root .dockerignore keeps both trees' secrets, docs and manifests out of it.
#
# Base images are pinned BY DIGEST, the same two the server's image uses
# (deploy/docker/Dockerfile says why): a tag moves, so two builds of one commit
# would differ and neither the SBOM nor the provenance would describe the other.
# Dependabot raises the digests weekly. The configuration directory keeps the
# name /etc/pamvmcp: deployments mount their policy there, and a rename would
# leave a mount that no longer replaces the example policy.
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/pam-broker ./agentbroker/cmd/pam-broker

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/pam-broker /pam-broker
COPY agentbroker/deploy/policy.example.yaml /etc/pamvmcp/policy.yaml
COPY agentbroker/deploy/command-deny.example.txt /etc/pamvmcp/command-deny.txt
USER nonroot:nonroot
EXPOSE 8080 8443
ENV PAM_LISTEN_ADDR=:8080 \
    PAM_MCP_ADDR=:8443 \
    PAM_POLICY_FILE=/etc/pamvmcp/policy.yaml \
    PAM_COMMAND_DENY_FILE=/etc/pamvmcp/command-deny.txt
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s CMD ["/pam-broker", "-healthcheck"]
ENTRYPOINT ["/pam-broker"]
