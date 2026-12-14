#!/usr/bin/env bash
# Runs the e2e tests against a real omega server and agent.
#
# Phase 1: omega server over plain HTTP with an agent; the AuthZEN client and
#          the Workload API are tested against them.
# Phase 2: the same server (same CA) restarted with TLS and --require-auth;
#          the client presents the X.509-SVID it read from the agent.
#
# OMEGA_BIN is the omega binary (default: omega on PATH). Run from the repo
# root: scripts/e2e.sh
set -euo pipefail

OMEGA_BIN="${OMEGA_BIN:-omega}"
PORT="${OMEGA_E2E_PORT:-18480}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/omega-e2e.XXXXXX")"
APP_ID="spiffe://omega.local/py/app"
POLICIES="$(cd "$(dirname "$0")/../tests/e2e/policies" && pwd)"
PIDS=()

cleanup() {
	for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	if [[ "${KEEP:-}" == "" ]]; then rm -rf "$WORK"; else echo "kept $WORK"; fi
}
trap cleanup EXIT

wait_for() { # description, command...
	for _ in $(seq 1 100); do
		if "${@:2}" >/dev/null 2>&1; then return 0; fi
		sleep 0.1
	done
	echo "timed out waiting for $1" >&2
	cat "$WORK"/*.log >&2 || true
	exit 1
}

stop_all() {
	for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	PIDS=()
	rm -f "$WORK/agent.sock"
}

server_flags=(--http-addr "127.0.0.1:$PORT" --data-dir "$WORK/data"
	--policy-dir "$POLICIES" --authzen-search-entity-store)

echo "[e2e] phase 1: plain HTTP"
"$OMEGA_BIN" server "${server_flags[@]}" >"$WORK/server-http.log" 2>&1 &
PIDS+=($!)
wait_for "server health" curl -fsS "http://127.0.0.1:$PORT/healthz"
"$OMEGA_BIN" agent --socket "$WORK/agent.sock" --server "http://127.0.0.1:$PORT" \
	--map "uid=$(id -u),id=$APP_ID" >"$WORK/agent-http.log" 2>&1 &
PIDS+=($!)
wait_for "agent socket" test -S "$WORK/agent.sock"

OMEGA_E2E_URL="http://127.0.0.1:$PORT" \
	SPIFFE_ENDPOINT_SOCKET="unix://$WORK/agent.sock" \
	OMEGA_E2E_SPIFFE_ID="$APP_ID" \
	uv run --all-extras pytest -m e2e -p no:cacheprovider tests/e2e/test_http.py

stop_all

echo "[e2e] phase 2: mTLS with --require-auth"
PKI="$WORK/pki"
mkdir -p "$PKI"
# A CA for the server's TLS certificate and the agent's client certificate.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=e2e-ca" \
	-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
	-days 1 -keyout "$PKI/ca.key" -out "$PKI/ca.pem" 2>/dev/null
issue() { # name, subjectAltName
	# Python 3.13+ verifies with VERIFY_X509_STRICT, which needs the key
	# identifiers.
	printf '%s\n' "basicConstraints=CA:FALSE" "keyUsage=digitalSignature" \
		"extendedKeyUsage=serverAuth,clientAuth" "subjectAltName=$2" \
		"subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" >"$PKI/$1.ext"
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
		-keyout "$PKI/$1.key" -out "$PKI/$1.csr" 2>/dev/null
	openssl x509 -req -in "$PKI/$1.csr" -CA "$PKI/ca.pem" -CAkey "$PKI/ca.key" \
		-CAcreateserial -days 1 -extfile "$PKI/$1.ext" -out "$PKI/$1.pem" 2>/dev/null
}
issue server "IP:127.0.0.1"
# With --require-auth the agent may only renew its own identity, so it is
# given the identity it maps the workload to.
issue agent "URI:$APP_ID"
# Client certificates are either the agent's (e2e CA) or SVIDs signed by
# omega's own CA, created in phase 1.
cat "$PKI/ca.pem" "$WORK/data/ca/ca.crt" >"$PKI/clients.pem"

"$OMEGA_BIN" server "${server_flags[@]}" \
	--tls-cert "$PKI/server.pem" --tls-key "$PKI/server.key" \
	--client-ca "$PKI/clients.pem" --client-cert-optional --require-auth \
	--issuer-url "https://127.0.0.1:$PORT" >"$WORK/server-tls.log" 2>&1 &
PIDS+=($!)
wait_for "TLS server health" curl -fsS --cacert "$PKI/ca.pem" "https://127.0.0.1:$PORT/healthz"
"$OMEGA_BIN" agent --socket "$WORK/agent.sock" --server "https://127.0.0.1:$PORT" \
	--server-ca "$PKI/ca.pem" --client-cert "$PKI/agent.pem" --client-key "$PKI/agent.key" \
	--map "uid=$(id -u),id=$APP_ID" >"$WORK/agent-tls.log" 2>&1 &
PIDS+=($!)
wait_for "agent socket" test -S "$WORK/agent.sock"

OMEGA_E2E_TLS_URL="https://127.0.0.1:$PORT" \
	OMEGA_E2E_SERVER_CA="$PKI/ca.pem" \
	SPIFFE_ENDPOINT_SOCKET="unix://$WORK/agent.sock" \
	OMEGA_E2E_SPIFFE_ID="$APP_ID" \
	uv run --all-extras pytest -m e2e -p no:cacheprovider tests/e2e/test_mtls.py

echo "[e2e] ok"
