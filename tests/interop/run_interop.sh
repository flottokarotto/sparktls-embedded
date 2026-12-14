#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
CERTS="$SCRIPT_DIR/certs"
PORT_BASE=18440
PASS=0
FAIL=0

cleanup() {
  jobs -p | xargs -r kill 2>/dev/null || true
}
trap cleanup EXIT

run_client_to_openssl() {
  local name="$1"
  local pq="$2"
  local port="$3"
  local srv_args="$4"
  local cli_args="$5"
  local expect_substr="$6"
  local srv_log cli_log

  srv_log=$(mktemp)
  cli_log=$(mktemp)

  # shellcheck disable=SC2086
  timeout 15 openssl s_server -accept "$port" -naccept 1 -tls1_3 -rev \
    $srv_args < <(sleep 8) >"$srv_log" 2>&1 &
  local srv_pid=$!

  # Wait for port ready
  for _ in $(seq 1 40); do
    if grep -q "ACCEPT" "$srv_log" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  if timeout 10 "$SCRIPT_DIR/bin/$pq/tls_client_bin" --host localhost --port "$port" $cli_args >"$cli_log" 2>&1; then
    if grep -q "$expect_substr" "$cli_log" && grep -q "ECHO=SLTKRAPS_MORF_GNIP" "$cli_log"; then
      echo "  [PASS] $name"
      PASS=$((PASS + 1))
    else
      echo "  [FAIL] $name (unexpected output)"
      cat "$cli_log"
      cat "$srv_log"
      FAIL=$((FAIL + 1))
    fi
  else
    echo "  [FAIL] $name (client exited non-zero)"
    cat "$cli_log"
    cat "$srv_log"
    FAIL=$((FAIL + 1))
  fi

  kill "$srv_pid" 2>/dev/null || true
  wait "$srv_pid" 2>/dev/null || true
  rm -f "$srv_log" "$cli_log"
}

run_openssl_to_server() {
  local name="$1"
  local pq="$2"
  local port="$3"
  local srv_args="$4"
  local cli_args="$5"
  local expect_substr="$6"
  local srv_log cli_log

  srv_log=$(mktemp)
  cli_log=$(mktemp)

  # shellcheck disable=SC2086
  timeout 15 "$SCRIPT_DIR/bin/$pq/tls_server_bin" --port "$port" $srv_args >"$srv_log" 2>&1 &
  local srv_pid=$!

  for _ in $(seq 1 40); do
    if grep -q "READY" "$srv_log" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  # shellcheck disable=SC2086
  if (printf "HELLO_FROM_OPENSSL\n"; sleep 0.5) | timeout 10 openssl s_client -connect "127.0.0.1:$port" -tls1_3 \
      -CAfile "$CERTS/ca.crt" $cli_args >"$cli_log" 2>&1; then
    if grep -q "$expect_substr" "$srv_log" && grep -q "HELLO_FROM_OPENSSL" "$cli_log"; then
      echo "  [PASS] $name"
      PASS=$((PASS + 1))
    else
      echo "  [FAIL] $name (unexpected output)"
      echo "--- server ---"; cat "$srv_log"
      echo "--- client ---"; cat "$cli_log"
      FAIL=$((FAIL + 1))
    fi
  else
    echo "  [FAIL] $name (openssl s_client failed)"
    echo "--- server ---"; cat "$srv_log"
    echo "--- client ---"; cat "$cli_log"
    FAIL=$((FAIL + 1))
  fi

  kill "$srv_pid" 2>/dev/null || true
  wait "$srv_pid" 2>/dev/null || true
  rm -f "$srv_log" "$cli_log"
}

run_negative_client_to_untrusted_openssl() {
  local pq="$1"
  local port="$2"
  local srv_log cli_log
  srv_log=$(mktemp)
  cli_log=$(mktemp)

  timeout 10 openssl s_server -accept "$port" -naccept 1 -tls1_3 \
    -cert "$CERTS/untrusted_server.crt" -key "$CERTS/untrusted_server.key" < <(sleep 5) >"$srv_log" 2>&1 &
  local srv_pid=$!
  for _ in $(seq 1 40); do grep -q "ACCEPT" "$srv_log" 2>/dev/null && break; sleep 0.1; done

  if timeout 10 "$SCRIPT_DIR/bin/$pq/tls_client_bin" --host localhost --port "$port" >"$cli_log" 2>&1; then
    echo "  [FAIL] ($pq) Client rejected untrusted OpenSSL server (unexpectedly succeeded)"
    FAIL=$((FAIL + 1))
  else
    if grep -q "ALERT=ALERT_UNKNOWN_CA" "$cli_log"; then
      echo "  [PASS] ($pq) Client rejected untrusted OpenSSL server (ALERT_UNKNOWN_CA)"
      PASS=$((PASS + 1))
    else
      echo "  [FAIL] ($pq) Wrong alert on untrusted cert:"
      cat "$cli_log"
      FAIL=$((FAIL + 1))
    fi
  fi
  kill "$srv_pid" 2>/dev/null || true
  wait "$srv_pid" 2>/dev/null || true
  rm -f "$srv_log" "$cli_log"
}

run_negative_mtls_server_rejects_no_cert() {
  local pq="$1"
  local port="$2"
  local srv_log cli_log
  srv_log=$(mktemp)
  cli_log=$(mktemp)

  timeout 10 "$SCRIPT_DIR/bin/$pq/tls_server_bin" --port "$port" --mtls >"$srv_log" 2>&1 &
  local srv_pid=$!
  for _ in $(seq 1 40); do grep -q "READY" "$srv_log" 2>/dev/null && break; sleep 0.1; done

  printf "SHOULD_FAIL\n" | timeout 5 openssl s_client -connect "127.0.0.1:$port" -tls1_3 \
    -CAfile "$CERTS/ca.crt" >"$cli_log" 2>&1 || true
  wait "$srv_pid" 2>/dev/null || true

  if grep -q "ALERT=ALERT_CERTIFICATE_REQUIRED" "$srv_log"; then
    echo "  [PASS] ($pq) mTLS Server rejected s_client without cert (ALERT_CERTIFICATE_REQUIRED)"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] ($pq) mTLS Server did not report ALERT_CERTIFICATE_REQUIRED"
    cat "$srv_log"
    FAIL=$((FAIL + 1))
  fi
  rm -f "$srv_log" "$cli_log"
}

echo "=== Building Interop Binaries ==="
gprbuild -P "$SCRIPT_DIR/interop.gpr" -XTLS_PQ_KEX=disabled -XTLS_BUILD_MODE=size
gprbuild -P "$SCRIPT_DIR/interop.gpr" -XTLS_PQ_KEX=enabled  -XTLS_BUILD_MODE=size

echo ""
echo "=== Classic Profile (TLS_PQ_KEX=disabled) OpenSSL 3.5 Interop ==="
run_client_to_openssl "Client -> OpenSSL (X25519, ChaCha20)" "disabled" $((PORT_BASE + 1)) \
  "-cert $CERTS/server.crt -key $CERTS/server.key -groups X25519" "" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519"

run_client_to_openssl "Client -> OpenSSL (X25519, AES-128-GCM)" "disabled" $((PORT_BASE + 2)) \
  "-cert $CERTS/server.crt -key $CERTS/server.key -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256" "--aes" \
  "CONNECTED suite=SUITE_AES_128_GCM_SHA256 group=GROUP_X25519"

run_client_to_openssl "Client -> OpenSSL (X25519, mTLS)" "disabled" $((PORT_BASE + 3)) \
  "-cert $CERTS/server.crt -key $CERTS/server.key -Verify 1 -CAfile $CERTS/ca.crt -groups X25519" "--mtls" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519"

run_openssl_to_server "OpenSSL -> Server (X25519, ChaCha20, ALPN)" "disabled" $((PORT_BASE + 4)) \
  "--alpn modbus" "-groups X25519 -alpn modbus" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519"

run_openssl_to_server "OpenSSL -> Server (X25519, AES-128-GCM)" "disabled" $((PORT_BASE + 5)) \
  "--aes" "-groups X25519" \
  "CONNECTED suite=SUITE_AES_128_GCM_SHA256 group=GROUP_X25519"

run_openssl_to_server "OpenSSL -> Server (X25519, mTLS)" "disabled" $((PORT_BASE + 6)) \
  "--mtls" "-groups X25519 -cert $CERTS/client.crt -key $CERTS/client.key" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519"

run_negative_client_to_untrusted_openssl "disabled" $((PORT_BASE + 7))
run_negative_mtls_server_rejects_no_cert "disabled" $((PORT_BASE + 8))

echo ""
echo "=== PQ Profile (TLS_PQ_KEX=enabled) OpenSSL 3.5 Interop ==="
run_client_to_openssl "PQ Client -> OpenSSL (X25519MLKEM768, ChaCha20)" "enabled" $((PORT_BASE + 11)) \
  "-cert $CERTS/server.crt -key $CERTS/server.key -groups X25519MLKEM768" "" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519MLKEM768"

run_client_to_openssl "PQ Client -> OpenSSL Classic Server Fallback (X25519)" "enabled" $((PORT_BASE + 12)) \
  "-cert $CERTS/server.crt -key $CERTS/server.key -groups X25519" "" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519"

run_client_to_openssl "PQ Client -> OpenSSL (X25519MLKEM768, AES-128-GCM, mTLS)" "enabled" $((PORT_BASE + 13)) \
  "-cert $CERTS/server.crt -key $CERTS/server.key -Verify 1 -CAfile $CERTS/ca.crt -groups X25519MLKEM768 -ciphersuites TLS_AES_128_GCM_SHA256" "--aes --mtls" \
  "CONNECTED suite=SUITE_AES_128_GCM_SHA256 group=GROUP_X25519MLKEM768"

run_openssl_to_server "OpenSSL -> PQ Server (X25519MLKEM768, ChaCha20)" "enabled" $((PORT_BASE + 14)) \
  "" "-groups X25519MLKEM768" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519MLKEM768"

run_openssl_to_server "OpenSSL Classic -> PQ Server Fallback (X25519)" "enabled" $((PORT_BASE + 15)) \
  "" "-groups X25519" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519"

run_openssl_to_server "OpenSSL -> PQ Server HRR Upgrade (X25519:X25519MLKEM768)" "enabled" $((PORT_BASE + 16)) \
  "--mtls" "-groups X25519:X25519MLKEM768 -cert $CERTS/client.crt -key $CERTS/client.key" \
  "CONNECTED suite=SUITE_CHACHA20_POLY1305_SHA256 group=GROUP_X25519MLKEM768"

echo ""
echo "=== Summary: PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
