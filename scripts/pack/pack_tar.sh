#!/usr/bin/env bash
# The release archive: install.sh, uninstall.sh and the files below root/.
# Usage: scripts/pack/pack_tar.sh BINDIR VERSION OUTDIR
set -euo pipefail
umask 022
BIN="${1:?usage: pack_tar.sh BINDIR VERSION OUTDIR}"
VERSION="${2:?version}"
OUT="${3:?outdir}"
HERE="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
[ -f "$BIN/axross-wifi-manager" ] || { echo "no $BIN/axross-wifi-manager: a release holds the window" >&2; exit 1; }
NAME="axross-wifi-manager-$VERSION-linux-x86_64"
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
DIR="$STAGE/$NAME"
"$HERE/scripts/stage_files.sh" "$BIN" "$DIR/root"
install -m 0755 -- "$HERE/dist/install.sh" "$HERE/dist/uninstall.sh" "$HERE/dist/apparmor.sh" "$HERE/dist/notice.sh" "$DIR/"
install -m 0644 -- "$HERE/dist/i18n.sh" "$HERE/LICENSE" "$HERE/README.md" "$HERE/THIRD_PARTY_LICENSES.md" "$DIR/"
mkdir -p -- "$OUT"
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner --sort=name -czf "$OUT/$NAME.tar.gz" "$NAME"
echo ">>> $OUT/$NAME.tar.gz"
