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
[ -f "$BIN/axross-wifi-manager" ] && install -D -m 0755 "$BIN/axross-wifi-manager" /usr/bin/axross-wifi-manager
install -D -m 0644 "$HERE/dbus/io.github.c0decave.AxrossWifi1.conf" /usr/share/dbus-1/system.d/io.github.c0decave.AxrossWifi1.conf
install -D -m 0644 "$HERE/dbus/io.github.c0decave.AxrossWifi1.service" /usr/share/dbus-1/system-services/io.github.c0decave.AxrossWifi1.service
install -D -m 0644 "$HERE/polkit/io.github.c0decave.axross-wifi.policy" /usr/share/polkit-1/actions/io.github.c0decave.axross-wifi.policy
install -D -m 0644 "$HERE/systemd/axross-wifi-helper.service" /usr/lib/systemd/system/axross-wifi-helper.service
install -D -m 0644 "$HERE/systemd/axross-wifi-autostart.service" /usr/lib/systemd/system/axross-wifi-autostart.service
# AppArmor: where the distribution confines dnsmasq, its profile must let
# our instances read their files below /run/axross-wifi
if [ -f /etc/apparmor.d/usr.sbin.dnsmasq ]; then
  mkdir -p /etc/apparmor.d/local
  touch /etc/apparmor.d/local/usr.sbin.dnsmasq
  if ! grep -q '/run/axross-wifi/' /etc/apparmor.d/local/usr.sbin.dnsmasq; then
    cat "$HERE/apparmor/usr.sbin.dnsmasq.axross-wifi" >> /etc/apparmor.d/local/usr.sbin.dnsmasq
  fi
  if command -v apparmor_parser > /dev/null; then
    apparmor_parser -r /etc/apparmor.d/usr.sbin.dnsmasq || echo "dnsmasq's AppArmor profile could not be reloaded: run apparmor_parser -r /etc/apparmor.d/usr.sbin.dnsmasq"
  fi
fi
systemctl daemon-reload
systemctl reload dbus 2>/dev/null || true
echo "installed; the helper starts on demand. Programs needed: hostapd wpa_supplicant dnsmasq dhcpcd nft udevadm"
