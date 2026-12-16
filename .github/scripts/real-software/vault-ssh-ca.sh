#!/usr/bin/env bash
# The SSH certificate authority's key in a real Vault (PAMv2's Phase 27): a
# Vault dev server in Docker, its Transit engine holding the authority's key,
# and a real OpenSSH server, run unprivileged by the test, that accepts the
# certificates Vault signed and nothing else. The process under test holds a
# Vault token and no CA key at all.
#
# Needs go and an sshd (openssh-server) besides lib.sh's; run from the
# repository's root. VAULT_IMAGE names the Vault image.
. "$(dirname "$0")/lib.sh"

VAULT_IMAGE=${VAULT_IMAGE:-hashicorp/vault:1.21}
VAULT=$RUN_ID-vault TOKEN=pamv2-real-software-root
# sshd is in /usr/sbin, which is not on every PATH a CI step runs with; and
# lib.sh has a function of that name, which command -v would answer with.
SSHD=${PAM_TEST_SSHD:-$(PATH="$PATH:/usr/sbin:/sbin" type -P sshd || echo /usr/sbin/sshd)}
[ -x "$SSHD" ] || fail "no sshd: install openssh-server, or set PAM_TEST_SSHD"

say "a Vault dev server ($VAULT_IMAGE)"
docker pull -q "$VAULT_IMAGE" >/dev/null
run "$VAULT" -p 127.0.0.1:18200:8200 --cap-add=IPC_LOCK -e VAULT_DEV_ROOT_TOKEN_ID="$TOKEN" "$VAULT_IMAGE"
wait_http "http://127.0.0.1:18200/v1/sys/health"
pass "Vault answers"

say "certificates signed in Vault, accepted by a real OpenSSH"
PAM_TEST_VAULT_ADDR=http://127.0.0.1:18200 PAM_TEST_VAULT_TOKEN=$TOKEN PAM_TEST_SSHD=$SSHD \
	go test -count=1 -v ./internal/sshca/ -run 'TestTheCAKeyInARealVault|TestARealOpenSSHAcceptsTheCertificate' 2>&1 | tee /tmp/$RUN_ID-sshca.log
grep -q -- '--- PASS: TestTheCAKeyInARealVault' /tmp/$RUN_ID-sshca.log || fail "the authority in a real Vault did not pass"
PAM_TEST_SSHD=$SSHD go test -count=1 ./internal/proxy/ -run TestASessionCertificateFromVault || fail "the gateway with a certificate Vault signed"
pass "the authority's key never left Vault, and OpenSSH took what it signed"
