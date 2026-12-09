#!/bin/sh
# Load mac80211_hwsim on a GitHub-hosted Ubuntu runner (CI only; needs sudo).
#
#   scripts/ci/hwsim-load.sh RADIOS
#
# 1. the module of the running kernel, when it is there (linux-modules);
# 2. else from linux-modules-extra-$(uname -r) (Ubuntu's signed archive);
# 3. else built from the hwsim source of the running kernel's mainline
#    tag (some runner kernels ship without it: actions/runner-images#15026),
#    checked against the SHA-256 pinned below; a kernel version without a
#    pin fails (add its pin after reading the diff).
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
  # preflight: an unsigned module cannot load under lockdown or Secure
  # Boot, and hwsim needs mac80211 as a module
  if grep -q '\[integrity\]\|\[confidentiality\]' /sys/kernel/security/lockdown 2>/dev/null; then
    echo "the kernel is locked down ($(cat /sys/kernel/security/lockdown)): a module built here cannot be loaded"; exit 1
  fi
  if command -v mokutil > /dev/null && mokutil --sb-state 2>/dev/null | grep -q 'SecureBoot enabled'; then
    echo "Secure Boot is on: a module built here cannot be loaded"; exit 1
  fi
  if [ -f "/boot/config-$KREL" ] && ! grep -q '^CONFIG_MAC80211=m' "/boot/config-$KREL"; then
    echo "this kernel has no modular mac80211 ($(grep '^CONFIG_MAC80211=' "/boot/config-$KREL" || echo 'not set')): hwsim cannot be built for it"; exit 1
  fi
  sudo apt-get install -y -qq "linux-headers-$KREL" make
  VER="$(echo "$KREL" | cut -d. -f1,2)"
  WORK="$(mktemp -d)"
  # drivers/net/wireless/virtual/mac80211_hwsim.{c,h} at torvalds/linux vVER
  case "$VER" in
    6.8) SUMS="2ecb8b3e654540d8c19ce0b7a083a619ff87048ce5799b8a032bc4dac6cfc8cf  mac80211_hwsim.c
6c6d6b21e62670f575d46b572aae324fc186d2d7808e6c6cd313a97a7a170851  mac80211_hwsim.h" ;;
    6.11) SUMS="4349336896c981248b141f345f177862bb483a49c8ce69ec443e504cc9d48ed1  mac80211_hwsim.c
5572eed505c508ed7814291f248415808598550671e962805452720a28870b71  mac80211_hwsim.h" ;;
    6.14) SUMS="db60b70d76c3eccff4d73e3293b427407d2cbd290070d0abe794e80bc880e7d5  mac80211_hwsim.c
5572eed505c508ed7814291f248415808598550671e962805452720a28870b71  mac80211_hwsim.h" ;;
    6.17) SUMS="9b615232287116e8e6ed77c2186b463092ad484680d077b5bba701afff27d61c  mac80211_hwsim.c
7af744b9478d561b874aa3b60382656efafb629c9e297c9c7aefa7ee5f733da7  mac80211_hwsim.h" ;;
    *) echo "no pinned hwsim source for kernel $VER: add its SHA-256 here"; exit 1 ;;
  esac
  BASE="https://raw.githubusercontent.com/torvalds/linux/v$VER/drivers/net/wireless/virtual"
  for f in mac80211_hwsim.c mac80211_hwsim.h; do
    curl -fsSL --retry 3 -o "$WORK/$f" "$BASE/$f"
  done
  (cd "$WORK" && printf '%s\n' "$SUMS" | sha256sum -c -)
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
