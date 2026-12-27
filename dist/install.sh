#!/bin/sh
# Install axross-wifi-manager's helper, its D-Bus, polkit and systemd files.
# Run as root from a checkout or an unpacked release:
#   sudo dist/install.sh [BINDIR]        (default: target/release)
# Packages do the same with their own paths.
set -eu
BIN="${1:-target/release}"
HERE="$(dirname "$0")"
install -D -m 0755 "$BIN/axross-wifi-helper" /usr/libexec/axross-wifi-helper
install -D -m 0755 "$BIN/axross-wifi" /usr/bin/axross-wifi
if [ -f "$BIN/axross-wifi-manager" ]; then
  install -D -m 0755 "$BIN/axross-wifi-manager" /usr/bin/axross-wifi-manager
  # the menu entry and the store texts (de, en, pl, es), with the window
  install -D -m 0644 "$HERE/desktop/io.github.c0decave.axross-wifi-manager.desktop" /usr/share/applications/io.github.c0decave.axross-wifi-manager.desktop
  install -D -m 0644 "$HERE/metainfo/io.github.c0decave.axross-wifi-manager.metainfo.xml" /usr/share/metainfo/io.github.c0decave.axross-wifi-manager.metainfo.xml
fi
install -D -m 0644 "$HERE/dbus/io.github.c0decave.AxrossWifi1.conf" /usr/share/dbus-1/system.d/io.github.c0decave.AxrossWifi1.conf
install -D -m 0644 "$HERE/dbus/io.github.c0decave.AxrossWifi1.service" /usr/share/dbus-1/system-services/io.github.c0decave.AxrossWifi1.service
install -D -m 0644 "$HERE/polkit/io.github.c0decave.axross-wifi.policy" /usr/share/polkit-1/actions/io.github.c0decave.axross-wifi.policy
install -D -m 0644 "$HERE/systemd/axross-wifi-helper.service" /usr/lib/systemd/system/axross-wifi-helper.service
install -D -m 0644 "$HERE/systemd/axross-wifi-autostart.service" /usr/lib/systemd/system/axross-wifi-autostart.service
# AppArmor: where the distribution confines dnsmasq (Ubuntu's
# usr.sbin.dnsmasq), its profile must let our instances use their files
# below /run/axross-wifi. Our rules go into a file of our own, included from
# the profile's local override; the profile is reloaded only when it is
# loaded (one an admin disabled stays disabled).
AA=/etc/apparmor.d
if [ -f "$AA/usr.sbin.dnsmasq" ]; then
  if ! grep -q 'local/usr.sbin.dnsmasq>' "$AA/usr.sbin.dnsmasq"; then
    echo "AppArmor: $AA/usr.sbin.dnsmasq has no local override; add the rules of $HERE/apparmor/usr.sbin.dnsmasq.axross-wifi to it by hand, else dnsmasq cannot serve our networks"
  else
    install -D -m 0644 "$HERE/apparmor/usr.sbin.dnsmasq.axross-wifi" "$AA/local/usr.sbin.dnsmasq.d/axross-wifi"
    AA_LOCAL="$AA/local/usr.sbin.dnsmasq"
    AA_LINE="include if exists <local/usr.sbin.dnsmasq.d/axross-wifi>"
    [ -f "$AA_LOCAL" ] || touch "$AA_LOCAL"
    AA_ADDED=0
    if ! grep -qxF "$AA_LINE" "$AA_LOCAL"; then
      printf '%s\n' "$AA_LINE" >> "$AA_LOCAL"
      AA_ADDED=1
    fi
    if ! grep -qE '^(/usr/s?bin/)?dnsmasq \(' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
      echo "AppArmor: dnsmasq's profile is not loaded; our rules apply once it is"
    elif ! command -v apparmor_parser > /dev/null; then
      echo "AppArmor: no apparmor_parser; reload dnsmasq's profile yourself: apparmor_parser -r $AA/usr.sbin.dnsmasq"
    elif apparmor_parser -r "$AA/usr.sbin.dnsmasq"; then
      echo "AppArmor: dnsmasq's profile reloaded; it allows /run/axross-wifi"
    else
      echo "AppArmor: dnsmasq's profile could not be reloaded with our rules; dnsmasq cannot serve our networks until it is (apparmor_parser -r $AA/usr.sbin.dnsmasq)"
      if [ "$AA_ADDED" = 1 ]; then
        # (our line out again: the profile must load as it did before)
        grep -vxF "$AA_LINE" "$AA_LOCAL" > "$AA_LOCAL.axw-tmp" || true
        cat "$AA_LOCAL.axw-tmp" > "$AA_LOCAL"
        rm -f "$AA_LOCAL.axw-tmp"
        echo "AppArmor: our include was taken out of $AA_LOCAL again"
      fi
    fi
  fi
fi
systemctl daemon-reload
systemctl reload dbus 2>/dev/null || true
echo "installed; the helper starts on demand. Programs needed: hostapd wpa_supplicant dnsmasq dhcpcd nft udevadm"
