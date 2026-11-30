#!/usr/bin/env bash
# shellcheck shell=bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# shellcheck source=scripts/binary-versions.sh
. "$ROOT/scripts/binary-versions.sh"

if ! command -v protoc >/dev/null 2>&1 && [ -z "${PROTOC:-}" ]; then
	echo "Error: protoc not found in PATH and PROTOC is not set." >&2
	echo "Install protobuf compiler and ensure protoc is in PATH or PROTOC is set." >&2
	exit 1
fi

echo "Regenerating Xray proto API for Xray $XRAY_VERSION..."
XRAY_VERSION="$XRAY_VERSION" cargo run --manifest-path "$ROOT/scripts/gen-xray-proto/Cargo.toml"
