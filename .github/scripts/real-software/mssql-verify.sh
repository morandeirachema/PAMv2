#!/usr/bin/env bash
# PAM_MSSQL_TLS=verify against a real SQL Server (PAMv2's Phase 15): SQL Server
# 2022 presents a certificate of its own, issued by a throwaway CA, and the
# agent broker's live SQL Server tests pass when PAM_TEST_MSSQL_CA names that
# CA and fail, on the certificate, when it names another. (strict, TDS 8.0, is
# not here: SQL Server on Linux closes every strict connection, error 17821,
# and it needs a SQL Server on Windows; docs/MAC-MINI.md.) Needs go and openssl
# besides lib.sh's; run from the repository's root.
. "$(dirname "$0")/lib.sh"

WORK=$(mktemp -d)
# SQL Server runs as its own user (uid 10001) in the container: on Linux it
# must be able to enter the folder the certificate is mounted from, which
# mktemp makes 0700. It holds throwaway test material only.
chmod 0755 "$WORK"
NAME=$RUN_ID-mssql

say "a CA and a certificate for the server"
(
	cd "$WORK"
	openssl req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.pem -days 2 -subj '/CN=PAMv2 test CA' \
		-addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
	openssl req -newkey rsa:3072 -nodes -keyout mssql.key -out mssql.csr -subj '/CN=mssql-test' 2>/dev/null
	printf 'subjectAltName=DNS:mssql-test,IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=CA:FALSE\n' >ext.cnf
	openssl x509 -req -in mssql.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out mssql.pem -days 2 -extfile ext.cnf 2>/dev/null
	openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other-ca.pem -days 1 -subj '/CN=Not the CA' 2>/dev/null
	printf '[network]\ntlscert = /etc/pamtls/mssql.pem\ntlskey = /etc/pamtls/mssql.key\ntlsprotocols = 1.2\nforceencryption = 0\n' >mssql.conf
	chmod 0644 ./*
)
pass "issued for mssql-test and 127.0.0.1"

say "SQL Server 2022 with it"
docker pull -q --platform linux/amd64 mcr.microsoft.com/mssql/server:2022-latest >/dev/null
run "$NAME" --hostname mssql-test --platform linux/amd64 -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Pam-Test-Pa55-2022' \
	-p 127.0.0.1:11433:1433 -v "$WORK:/etc/pamtls:ro" -v "$WORK/mssql.conf:/var/opt/mssql/mssql.conf:ro" \
	mcr.microsoft.com/mssql/server:2022-latest
for _ in $(seq 1 120); do
	docker exec "$NAME" /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P 'Pam-Test-Pa55-2022' -Q 'SELECT 1' -b -o /dev/null >/dev/null 2>&1 && break
	sleep 2
done
logs_have "$NAME" 'was successfully loaded for encryption' || fail "SQL Server did not load the certificate"
for _ in $(seq 1 30); do (exec 3<>/dev/tcp/127.0.0.1/11433) 2>/dev/null && break; sleep 1; done
pass "the certificate is loaded"

export PAM_TEST_MSSQL_URL='sqlserver://sa:Pam-Test-Pa55-2022@127.0.0.1:11433?database=master&encrypt=true&TrustServerCertificate=true'
say "verify, with the server's CA"
PAM_TEST_MSSQL_TLS=verify PAM_TEST_MSSQL_CA="$WORK/ca.pem" go test -count=1 -p 1 ./internal/agents/mssqlexec ./internal/agents/api -run 'TestMSSQLLive' >"$WORK/verify.log" 2>&1 ||
	{ tail -30 "$WORK/verify.log"; fail "the live tests under verify"; }
pass "TestMSSQLLive passes under PAM_MSSQL_TLS=verify"
say "verify, with another CA"
if PAM_TEST_MSSQL_TLS=verify PAM_TEST_MSSQL_CA="$WORK/other-ca.pem" go test -count=1 -p 1 ./internal/agents/mssqlexec -run 'TestMSSQLLiveQuery' >"$WORK/wrong.log" 2>&1; then
	fail "verify accepted a certificate another CA did not sign"
fi
grep -q 'certificate signed by unknown authority' "$WORK/wrong.log" || { tail -20 "$WORK/wrong.log"; fail "the refusal is not the certificate's"; }
pass "refused: certificate signed by unknown authority"

say "PAM_MSSQL_TLS=verify passes against a real SQL Server"
