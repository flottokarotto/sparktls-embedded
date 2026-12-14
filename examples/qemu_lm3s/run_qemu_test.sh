#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GPR="$SCRIPT_DIR/qemu_lm3s.gpr"
BIN_DIR="$SCRIPT_DIR/bin"

echo "=== Building Classic Client-only (light-lm3s, ChaCha20-only) ==="
gprbuild -P "$GPR" -XMAIN=client_size -XTARGET=lm3s6965evb \
  -XTLS_PQ_KEX=disabled -XTLS_CIPHER_AES_GCM=disabled -XTLS_ARCH=arm_lm3s
arm-eabi-size "$BIN_DIR/main_client_size.elf"

echo ""
echo "=== Building Classic Client-only (light-lm3s, ChaCha20 + AES-128-GCM) ==="
gprbuild -P "$GPR" -XMAIN=client_size -XTARGET=lm3s6965evb \
  -XTLS_PQ_KEX=disabled -XTLS_CIPHER_AES_GCM=enabled -XTLS_ARCH=arm_lm3s
arm-eabi-size "$BIN_DIR/main_client_size.elf"

echo ""
echo "=== Building PQ Client-only (light-stm32f4, X25519MLKEM768 + ChaCha20 + AES-128-GCM) ==="
gprbuild -P "$GPR" -XMAIN=client_size -XTARGET=stm32f4 \
  -XTLS_PQ_KEX=enabled -XTLS_CIPHER_AES_GCM=enabled -XTLS_ARCH=arm_stm32f4
arm-eabi-size "$BIN_DIR/main_client_size.elf"

echo ""
echo "=== Building & Running QEMU lm3s6965evb mTLS Loopback ==="
gprbuild -P "$GPR" -XMAIN=loopback -XTARGET=lm3s6965evb \
  -XTLS_PQ_KEX=disabled -XTLS_CIPHER_AES_GCM=enabled -XTLS_ARCH=arm_lm3s
arm-eabi-size "$BIN_DIR/main_loopback.elf"

OUT=$(timeout 30 qemu-system-arm -M lm3s6965evb -nographic -monitor none -serial none \
  -semihosting-config enable=on,target=native \
  -kernel "$BIN_DIR/main_loopback.elf" </dev/null 2>&1)
echo "$OUT"
echo "$OUT" | grep -F "=== ALL TESTS PASSED ===" >/dev/null
