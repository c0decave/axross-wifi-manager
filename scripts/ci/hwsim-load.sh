#!/bin/sh
# Load mac80211_hwsim on a GitHub-hosted Ubuntu runner (CI only; needs sudo).
#
#   scripts/ci/hwsim-load.sh RADIOS
#
# 1. the module of the running kernel, when it is there (linux-modules);
# 2. else from linux-modules-extra-$(uname -r) (Ubuntu's signed archive);
# 3. else built from the kernel source of the running version's upstream tag
#    (git.kernel.org; some runner kernels ship without it: actions/
#    runner-images#15026). The SHA-256 of what was fetched is logged.
# Fails loudly when none works: the hwsim job never passes without radios.
set -eu
RADIOS="${1:-3}"
KREL="$(uname -r)"
echo "kernel: $KREL"
if ! modinfo mac80211_hwsim >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq "linux-modules-extra-$KREL" || true
fi
if modinfo mac80211_hwsim >/dev/null 2>&1; then
  sudo modprobe mac80211_hwsim radios="$RADIOS"
else
  echo "mac80211_hwsim not packaged for $KREL: building it from the kernel source"
  sudo apt-get install -y -qq "linux-headers-$KREL" make
  VER="$(echo "$KREL" | cut -d. -f1,2)"
  WORK="$(mktemp -d)"
  BASE="https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/drivers/net/wireless/virtual"
  for f in mac80211_hwsim.c mac80211_hwsim.h; do
    curl -fsSL --retry 3 -o "$WORK/$f" "$BASE/$f?h=v$VER"
    sha256sum "$WORK/$f"
  done
  echo 'obj-m := mac80211_hwsim.o' > "$WORK/Kbuild"
  make -C "/lib/modules/$KREL/build" M="$WORK" modules
  sudo modprobe mac80211
  sudo modprobe cfg80211
  sudo insmod "$WORK/mac80211_hwsim.ko" radios="$RADIOS"
fi
for i in $(seq 1 20); do
  n="$(ls /sys/class/ieee80211 2>/dev/null | wc -l)"
  [ "$n" -ge "$RADIOS" ] && break
  sleep 0.5
done
ls -l /sys/class/ieee80211
[ "$(ls /sys/class/ieee80211 | wc -l)" -ge "$RADIOS" ] || { echo "hwsim radios did not appear"; exit 1; }
