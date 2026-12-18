#!/usr/bin/env bash
# ============================================================
# scripts/fetch-binaries.sh
# Download the proxy core binaries (xray, sing-box, tun2socks, hev-socks5-tunnel)
# for one platform
# and stage them where the build expects, plus the build's other binaries. Two modes:
#
#   fetch-binaries.sh android
#     → module/bin/{arm64-v8a,x86_64}/<binary>        (Magisk module payload)
#
#   fetch-binaries.sh test-cores [target-triple]      (default: host triple)
#     → src-tauri/binaries/{xray,sing-box}-<triple>   (no sidecars: only what the
#       real-core test harness runs, so CI can stage it on every PR)
#
#   fetch-binaries.sh desktop [target-triple]         (default: host triple)
#     → src-tauri/binaries/<binary>-<triple>[.exe]    (Tauri externalBin sidecars)
#       plus the desktop-only extras next to the cores: libcronet (sing-box naive
#       outbound), wintun.dll (Windows tun2socks), msys-2.0.dll (Windows hev), and
#       geodat2srs (built from source at the pinned GEODAT2SRS_REV — it ships no
#       release artifacts).
#
# The prebuilt cores' release-asset layout is read from scripts/binaries.json (the
# single source of truth, shared with nix/binaries.nix and update-binary-hashes.sh);
# versions come from scripts/binary-versions.sh. These binaries are NOT committed
# (.gitignore).
#
# Honours PROJECT_ROOT so the flake `nix run` wrapper can point at the caller's
# working tree (the in-store $0 copy is read-only).
# ============================================================
set -euo pipefail
# Command substitutions (`d=$(stage_core ...)`) otherwise clear errexit, so a
# failed download/extract/copy inside stage_core would be swallowed. Bash 3.2
# (macOS) has no inherit_errexit; keep running there.
shopt -s inherit_errexit 2>/dev/null || true

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/binary-versions.sh
. "$HERE/binary-versions.sh"
CATALOG="$HERE/binaries.json"
ROOT="${PROJECT_ROOT:-$(cd "$HERE/.." && pwd)}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# A relative TMPDIR would make every archive path relative; the 7z branch cds
# into the destination, so make TMP absolute up front. Prefixing the working
# directory keeps mktemp's own resolution instead of asking cd to re-resolve it
# (no CDPATH lookup, no failure on a symlinked TMPDIR after the directory exists).
case "$TMP" in
/*) ;;
# Only a Windows shell treats a drive-letter path as absolute; on Unix it is a
# relative name and must stay anchored to the working directory. On Windows,
# prefixing $PWD would name a directory mktemp never created (and the EXIT trap
# would then remove the wrong path).
[A-Za-z]:[/\\]*)
	case "$OSTYPE" in
	msys* | cygwin* | win32* | mingw*) ;;
	*) TMP="$PWD/$TMP" ;;
	esac
	;;
*) TMP="$PWD/$TMP" ;;
esac

need() { command -v "$1" >/dev/null 2>&1 || {
	echo "❌ missing dependency: $1" >&2
	exit 1
}; }
need curl
need jq
need tar
need go # geodat2srs is built from source (both modes)

# Windows runners no longer ship unzip (Git for Windows dropped it), but 7-Zip is
# on PATH there — the portable-zip steps already call `7z`. Keep Unix on unzip
# (what the Nix devshell and CONTRIBUTING require) and use 7z only as its Windows
# fallback, so the workflows still invoke this script the same way on both OSes.
if command -v unzip >/dev/null 2>&1; then
	ZIP_EXTRACTOR=unzip
elif command -v 7z >/dev/null 2>&1; then
	ZIP_EXTRACTOR=7z
else
	echo "❌ missing dependency: unzip (or 7z on Windows)" >&2
	exit 1
fi

dl() {
	echo "  ↓ $1" >&2
	curl -fL --retry 3 -o "$2" "$1"
}

extract() { # <archive> <kind:zip|tgz> <destdir>
	mkdir -p "$3"
	case "$2" in
	zip)
		case "$ZIP_EXTRACTOR" in
		unzip) unzip -o -q "$1" -d "$3" || return 1 ;;
		# Run inside the destination: a native 7z on Git Bash mangles -o<posix-path>.
		7z) (cd "$3" && 7z x -y "$1" >/dev/null) || return 1 ;;
		esac
		;;
	tgz) tar -xzf "$1" -C "$3" || return 1 ;;
	*)
		echo "❌ unknown archive kind: $2" >&2
		exit 1
		;;
	esac
}

# First file matching the member glob (or member+.exe on Windows). head -1 because
# a blind `find -exec cp` would silently clobber on multiple hits.
locate() { # <dir> <member-glob> <ext>
	local src
	src=$(find "$1" -type f \( -name "$2" -o -name "$2$3" \) | head -n1)
	[ -n "$src" ] || {
		echo "❌ no match for '$2' under $1" >&2
		exit 1
	}
	printf '%s' "$src"
}

# Download + extract the core's archive for <arch> into $TMP/<core>-<arch>/, then
# copy the located binary to <dest>. A 'raw' asset IS the binary — downloaded
# straight to <dest>, nothing to extract. Echoes the extract dir (sing-box's holds
# libcronet and hev's win64 zip holds msys-2.0.dll, which the desktop path stages
# too).
stage_core() { # <core> <arch> <dest> <ext>
	local core="$1" arch="$2" dest="$3" ext="$4"
	local repo vvar member file archive tag ver url dir
	repo=$(jq -r --arg c "$core" '.[$c].repo' "$CATALOG")
	vvar=$(jq -r --arg c "$core" '.[$c].version_var' "$CATALOG")
	member=$(jq -r --arg c "$core" '.[$c].member' "$CATALOG")
	file=$(jq -r --arg c "$core" --arg a "$arch" '.[$c].assets[$a].file' "$CATALOG")
	archive=$(jq -r --arg c "$core" --arg a "$arch" '.[$c].assets[$a].archive' "$CATALOG")
	tag="${!vvar}"
	ver="${tag#v}"
	file="${file//\{ver\}/$ver}"
	url="https://github.com/$repo/releases/download/$tag/$file"
	dir="$TMP/$core-$arch"
	if [ "$archive" = "raw" ]; then
		dl "$url" "$dest" || return 1
	else
		dl "$url" "$dir.ar" || return 1
		extract "$dir.ar" "$archive" "$dir" || return 1
		cp "$(locate "$dir" "$member" "$ext")" "$dest" || return 1
	fi
	printf '%s' "$dir"
}

# geodat2srs ships no release artifacts → build from source at the pinned rev.
# CGO_ENABLED=0 keeps it static and lets the host Go cross-compile any GOARCH
# with no NDK. The source tarball is fetched + extracted once, then reused.
G2S_SRC=""
build_geodat2srs() { # <goos> <goarch> <dest>
	if [ -z "$G2S_SRC" ]; then
		echo "• building geodat2srs (rev ${GEODAT2SRS_REV})" >&2
		dl "https://github.com/loss-and-quick/geodat2srs/archive/${GEODAT2SRS_REV}.tar.gz" "$TMP/g2s.tar.gz"
		extract "$TMP/g2s.tar.gz" tgz "$TMP/g2s"
		G2S_SRC=$(find "$TMP/g2s" -mindepth 1 -maxdepth 1 -type d | head -1)
		[ -n "$G2S_SRC" ] || {
			echo "❌ geodat2srs source not found" >&2
			exit 1
		}
	fi
	(cd "$G2S_SRC" && CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath -o "$3" .)
}

CORES="xray tun2socks sing-box hev-socks5-tunnel"

# Desktop target → arch key in scripts/binaries.json, binary suffix, cronet library,
# whether the Windows tun sidecars apply, and geodat2srs' GOOS/GOARCH.
target_parts() { # <target-triple>
	case "$1" in
	x86_64-unknown-linux-gnu) echo "linux-amd64||libcronet.so|0|linux|amd64" ;;
	x86_64-pc-windows-msvc) echo "windows-amd64|.exe|libcronet.dll|1|windows|amd64" ;;
	*) return 1 ;;
	esac
}

host_target() {
	rustc -vV 2>/dev/null | sed -n 's/^host: //p'
}

fetch_android() {
	local out="$ROOT/module/bin"
	echo "→ android binaries → module/bin/"
	# abi (module dir) : catalog arch : Go GOARCH (geodat2srs is a static linux
	# cross — runs root-invoked on the rooted device).
	for triple in "arm64-v8a:android-arm64:arm64" "x86_64:android-amd64:amd64"; do
		local abi="${triple%%:*}" rest="${triple#*:}"
		local arch="${rest%%:*}" goarch="${rest##*:}"
		mkdir -p "$out/$abi"
		for core in $CORES; do
			stage_core "$core" "$arch" "$out/$abi/$core" "" >/dev/null
		done
		build_geodat2srs linux "$goarch" "$out/$abi/geodat2srs"
		chmod 755 "$out/$abi"/xray "$out/$abi"/tun2socks "$out/$abi"/sing-box \
			"$out/$abi"/hev-socks5-tunnel "$out/$abi"/geodat2srs
	done
	echo "✅ module/bin/ populated:"
	for abi in arm64-v8a x86_64; do
		for core in $CORES geodat2srs; do
			local f="$out/$abi/$core"
			[ -f "$f" ] && printf '   %-22s %s\n' "$abi/$core" "$(du -h "$f" | cut -f1)" || echo "   ⚠️  missing: $abi/$core"
		done
	done
}

fetch_desktop() {
	local target="${1:-$(host_target)}"
	[ -n "$target" ] || {
		echo "❌ no target triple given and rustc not on PATH" >&2
		exit 1
	}
	local parts arch ext cronet wintun g2s_goos g2s_goarch
	if ! parts=$(target_parts "$target"); then
		echo "❌ unsupported desktop target: $target" >&2
		echo "   supported: x86_64-unknown-linux-gnu, x86_64-pc-windows-msvc" >&2
		exit 1
	fi
	IFS='|' read -r arch ext cronet wintun g2s_goos g2s_goarch <<<"$parts"

	local out="$ROOT/src-tauri/binaries"
	mkdir -p "$out"
	echo "→ desktop binaries for $target"
	local sbdir="" hevdir=""
	for core in $CORES; do
		local d
		d=$(stage_core "$core" "$arch" "$out/$core-$target$ext" "$ext")
		[ "$core" = "sing-box" ] && sbdir="$d"
		[ "$core" = "hev-socks5-tunnel" ] && hevdir="$d"
	done

	# libcronet — sing-box dlopen()s it from its own dir for the naive outbound;
	# it ships inside the sing-box archive. No target suffix (loaded by name).
	cp "$(locate "$sbdir" "$cronet" "")" "$out/$cronet"

	# geodat2srs (no release artifacts — built from the pinned source).
	build_geodat2srs "$g2s_goos" "$g2s_goarch" "$out/geodat2srs-$target$ext"

	# wintun.dll (Windows only) — tun2socks dlopen()s it from its dir. Staged
	# WITHOUT a target suffix: it's a Tauri bundle resource, not an externalBin.
	if [ "$wintun" = 1 ]; then
		dl "https://www.wintun.net/builds/wintun-$WINTUN_VERSION.zip" "$TMP/wintun.zip"
		extract "$TMP/wintun.zip" zip "$TMP/wintun"
		cp "$(locate "$TMP/wintun/wintun/bin/amd64" "wintun.dll" "")" "$out/wintun.dll"
		# msys-2.0.dll (Windows only) — the hev win64 build is msys2 and loads it
		# from its own directory. Staged from hev's zip WITHOUT a target suffix:
		# a Tauri bundle resource like wintun.dll. (hev's zip also carries its own
		# wintun.dll; the official one above wins.)
		cp "$(locate "$hevdir" "msys-2.0.dll" "")" "$out/msys-2.0.dll"
	fi

	[ -n "$ext" ] || chmod 755 "$out"/xray-"$target" "$out"/tun2socks-"$target" "$out"/sing-box-"$target" "$out"/hev-socks5-tunnel-"$target" "$out"/geodat2srs-"$target"

	echo "✅ staged → src-tauri/binaries/ (suffix $target$ext):"
	for c in xray sing-box tun2socks hev-socks5-tunnel geodat2srs; do
		local f="$out/$c-$target$ext"
		[ -f "$f" ] && printf '   %-12s %s\n' "$c" "$(du -h "$f" | cut -f1)" || echo "   ⚠️  missing: $c"
	done
	local f="$out/$cronet"
	[ -f "$f" ] && printf '   %-12s %s\n' "$cronet" "$(du -h "$f" | cut -f1)" || echo "   ⚠️  missing: $cronet"
	if [ "$wintun" = 1 ]; then
		for f in wintun.dll msys-2.0.dll; do
			[ -f "$out/$f" ] && printf '   %-12s %s\n' "$f" "$(du -h "$out/$f" | cut -f1)" || echo "   ⚠️  missing: $f"
		done
	fi
}

# Only the cores the config/traffic harness runs. The real-core tests find them under
# src-tauri/binaries and skip when absent, so a plain CI checkout never exercised them
# — only a developer who had staged the sidecars did.
fetch_test_cores() {
	local target="${1:-$(host_target)}"
	[ -n "$target" ] || {
		echo "❌ no target triple given and rustc not on PATH" >&2
		exit 1
	}
	local parts arch ext cronet
	if ! parts=$(target_parts "$target"); then
		echo "❌ unsupported target for test cores: $target" >&2
		exit 1
	fi
	IFS='|' read -r arch ext cronet _ <<<"$parts"
	local out="$ROOT/src-tauri/binaries"
	mkdir -p "$out"
	echo "→ test cores for $target → src-tauri/binaries/"
	local sbdir=""
	for core in xray sing-box; do
		local d
		d=$(stage_core "$core" "$arch" "$out/$core-$target$ext" "$ext")
		[ "$core" = "sing-box" ] && sbdir="$d"
		[ -n "$ext" ] || chmod 755 "$out/$core-$target"
		printf '   %-22s %s\n' "$core-$target" "$(du -h "$out/$core-$target$ext" | cut -f1)"
	done
	# sing-box dlopen()s cronet for its naive outbound, and the config sweep
	# validates a naive node — without the real library sing-box refuses to start.
	cp "$(locate "$sbdir" "$cronet" "")" "$out/$cronet"
	printf '   %-22s %s\n' "$cronet" "$(du -h "$out/$cronet" | cut -f1)"
}

case "${1:-}" in
android) fetch_android ;;
test-cores) shift; fetch_test_cores "${1:-}" ;;
desktop) shift; fetch_desktop "${1:-}" ;;
*)
	echo "usage: fetch-binaries.sh android | desktop [target-triple] | test-cores [target-triple]" >&2
	exit 2
	;;
esac
