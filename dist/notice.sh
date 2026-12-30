#!/bin/sh
# After an installation: says when a stored autostart profile is not switched on (an earlier removal,
# or the move from the archive to a package, switched it off). AXW_DESTDIR: a prefix for the tests.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=i18n.sh
. "$HERE/i18n.sh"
D=${AXW_DESTDIR:-}
[ -f "$D/var/lib/axross-wifi/autostart.toml" ] || exit 0
[ -L "$D/etc/systemd/system/multi-user.target.wants/axross-wifi-autostart.service" ] || msg autostart_off
