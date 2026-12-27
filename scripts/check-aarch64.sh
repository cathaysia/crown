#!/bin/sh
# Build and run the crown unit tests for aarch64 on this x86_64 host through
# QEMU user emulation.
#
# Requirements (Debian/Ubuntu names):
#   rustup target add aarch64-unknown-linux-gnu
#   apt install gcc-aarch64-linux-gnu qemu-user-binfmt
#
# Usage:
#   scripts/check-aarch64.sh [cargo test args...]
#   CPU=max scripts/check-aarch64.sh              # default: every feature the
#                                                 # emulated CPU can expose
#   CPU=cortex-a72 scripts/check-aarch64.sh       # no SHA3/SM4/SVE: exercises
#                                                 # the scalar/NEON fallbacks
set -eu

TARGET=aarch64-unknown-linux-gnu
SYSROOT=${SYSROOT:-/usr/aarch64-linux-gnu}
CPU=${CPU:-max}
FEATURES=${FEATURES:-asm-experimental}
QEMU_AARCH64=${QEMU_AARCH64:-$(command -v qemu-aarch64-static || command -v qemu-aarch64 || true)}

if [ -z "$QEMU_AARCH64" ]; then
    echo "no qemu-aarch64 or qemu-aarch64-static in PATH" >&2
    exit 1
fi

export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$QEMU_AARCH64 -L $SYSROOT -cpu $CPU"

exec cargo test -p crown --features "$FEATURES" --target "$TARGET" "$@"
