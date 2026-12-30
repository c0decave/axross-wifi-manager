#!/usr/bin/env bash
# The .deb (amd64), with dpkg-deb.
# Usage: scripts/pack/pack_deb.sh BINDIR VERSION OUTDIR
set -euo pipefail
umask 022
BIN="${1:?usage: pack_deb.sh BINDIR VERSION OUTDIR}"
VERSION="${2:?version}"
OUT="${3:?outdir}"
HERE="$(cd -- "$(dirname -- "$0")/../.." && pwd)"
[ -f "$BIN/axross-wifi-manager" ] || { echo "no $BIN/axross-wifi-manager: a release holds the window" >&2; exit 1; }
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
chmod 0755 "$STAGE"
"$HERE/scripts/stage_files.sh" "$BIN" "$STAGE"
mv "$STAGE/usr/share/doc/axross-wifi-manager/LICENSE" "$STAGE/usr/share/doc/axross-wifi-manager/copyright"
# (the archive's uninstall script has no business in a package)
rm "$STAGE/usr/share/axross-wifi-manager/uninstall.sh"
mkdir -p "$STAGE/DEBIAN"
SIZE="$(du -sk --exclude=DEBIAN "$STAGE" | cut -f1)"
sed -e "s/@VERSION@/$VERSION/" -e "s/@SIZE@/$SIZE/" "$HERE/dist/deb/control" > "$STAGE/DEBIAN/control"
for s in preinst postinst prerm postrm; do install -m 0755 "$HERE/dist/deb/$s" "$STAGE/DEBIAN/$s"; done
mkdir -p "$OUT"
FILE="$OUT/axross-wifi-manager_${VERSION}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$FILE" >/dev/null
echo ">>> $FILE"
