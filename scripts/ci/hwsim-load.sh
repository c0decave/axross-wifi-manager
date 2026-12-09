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

# preflight for a module built here (review 3, CI-M5): an unsigned module
# cannot be loaded under lockdown, with Secure Boot (Ubuntu's kernels lock
# down then) or when signatures are enforced; hwsim needs mac80211 and
# cfg80211 in the kernel (built in or as modules)
preflight() {
  CONF="/boot/config-$KREL"
  LOCK="$(cat /sys/kernel/security/lockdown 2>/dev/null || echo 'unknown (no /sys/kernel/security/lockdown)')"
  if command -v mokutil > /dev/null; then
    SB="$(mokutil --sb-state 2>&1 || true)"
  else
    SB="unknown (no mokutil)"
  fi
  SIG="$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null || echo unknown)"
  if [ -f "$CONF" ]; then
    MAC="$(grep '^CONFIG_MAC80211=' "$CONF" || echo 'CONFIG_MAC80211 not set')"
    CFG="$(grep '^CONFIG_CFG80211=' "$CONF" || echo 'CONFIG_CFG80211 not set')"
    FORCE="$(grep '^CONFIG_MODULE_SIG_FORCE=' "$CONF" || echo 'CONFIG_MODULE_SIG_FORCE not set')"
  else
    MAC="unknown (no $CONF)"; CFG="$MAC"; FORCE="$MAC"
  fi
  echo "preflight for a self-built mac80211_hwsim:"
  echo "  lockdown:           $LOCK"
  echo "  Secure Boot:        $SB"
  echo "  sig_enforce:        $SIG"
  echo "  kernel config:      $MAC, $CFG, $FORCE"
  case "$LOCK" in
    *"[integrity]"*|*"[confidentiality]"*)
      echo "the kernel is locked down ($LOCK): a module built here cannot be loaded. Use a runner whose kernel packages mac80211_hwsim (linux-modules-extra), or one without lockdown."
      exit 1 ;;
  esac
  case "$SB" in
    *"SecureBoot enabled"*)
      echo "Secure Boot is on: the kernel accepts only signed modules, and a module built here is not signed. Use a runner whose kernel packages mac80211_hwsim."
      exit 1 ;;
  esac
  if [ "$SIG" = Y ] || [ "$FORCE" = "CONFIG_MODULE_SIG_FORCE=y" ]; then
    echo "the kernel enforces module signatures: a module built here cannot be loaded"
    exit 1
  fi
  case "$MAC" in
    CONFIG_MAC80211=m|CONFIG_MAC80211=y|unknown*) ;;
    *) echo "this kernel has no mac80211 ($MAC): hwsim cannot work on it"; exit 1 ;;
  esac
  case "$CFG" in
    CONFIG_CFG80211=m|CONFIG_CFG80211=y|unknown*) ;;
    *) echo "this kernel has no cfg80211 ($CFG): hwsim cannot work on it"; exit 1 ;;
  esac
}
if ! modinfo mac80211_hwsim >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq "linux-modules-extra-$KREL" || true
fi
if modinfo mac80211_hwsim >/dev/null 2>&1; then
  sudo modprobe mac80211_hwsim radios="$RADIOS"
else
  echo "mac80211_hwsim not packaged for $KREL: building it from the kernel source"
  preflight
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
  # (built in, they need no modprobe)
  case "$MAC" in CONFIG_MAC80211=y) ;; *) sudo modprobe mac80211 || { echo "mac80211 cannot be loaded: hwsim cannot work"; sudo dmesg | tail -n 20; exit 1; } ;; esac
  case "$CFG" in CONFIG_CFG80211=y) ;; *) sudo modprobe cfg80211 || { echo "cfg80211 cannot be loaded: hwsim cannot work"; sudo dmesg | tail -n 20; exit 1; } ;; esac
  if ! sudo insmod "$WORK/mac80211_hwsim.ko" radios="$RADIOS"; then
    echo "insmod of the self-built mac80211_hwsim failed (lockdown, signatures, or a module built against other headers); the kernel says:"
    sudo dmesg | tail -n 20
    exit 1
  fi
fi
for i in $(seq 1 20); do
  n="$(ls /sys/class/ieee80211 2>/dev/null | wc -l)"
  [ "$n" -ge "$RADIOS" ] && break
  sleep 0.5
done
ls -l /sys/class/ieee80211
[ "$(ls /sys/class/ieee80211 | wc -l)" -ge "$RADIOS" ] || { echo "hwsim radios did not appear"; exit 1; }
