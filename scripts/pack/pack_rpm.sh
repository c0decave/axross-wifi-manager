#!/usr/bin/env bash
# The .rpm (x86_64), with rpmbuild.
# Usage: scripts/pack/pack_rpm.sh BINDIR VERSION OUTDIR
set -euo pipefail
umask 022
BIN="${1:?usage: pack_rpm.sh BINDIR VERSION OUTDIR}"
VERSION="${2:?version}"
OUT="${3:?outdir}"
HERE="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
[ -f "$BIN/axross-wifi-manager" ] || { echo "no $BIN/axross-wifi-manager: a release holds the window" >&2; exit 1; }
TOP="$(mktemp -d)"
trap 'rm -rf -- "$TOP"' EXIT
"$HERE/scripts/stage_files.sh" "$BIN" "$TOP/stage"
rm "$TOP/stage/usr/share/axross-wifi-manager/uninstall.sh"
mkdir -p "$OUT"
rpmbuild -bb --define "_topdir $TOP" --define "axw_stage $TOP/stage" --define "axw_version $VERSION" \
    "$HERE/dist/rpm/axross-wifi-manager.spec"
cp "$TOP"/RPMS/x86_64/*.rpm "$OUT/axross-wifi-manager-$VERSION-1.x86_64.rpm"
echo ">>> $OUT/axross-wifi-manager-$VERSION-1.x86_64.rpm"
