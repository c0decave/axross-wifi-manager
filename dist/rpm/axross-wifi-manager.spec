# Packs the files scripts/stage_files.sh laid out (scripts/pack/pack_rpm.sh).
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
Name:       axross-wifi-manager
Version:    %{axw_version}
Release:    1
Summary:    Several Wi-Fi networks at once
License:    Apache-2.0
URL:        https://github.com/c0decave/axross-wifi-manager
ExclusiveArch: x86_64
Requires:   systemd systemd-udev dbus polkit hostapd wpa_supplicant dnsmasq dhcpcd nftables iw
Recommends: libglvnd-glx libglvnd-egl libxkbcommon libxkbcommon-x11 libwayland-client libwayland-egl libX11 libX11-xcb libXcursor libXi

%description
Access points with several SSIDs per card, Wi-Fi uplinks, 802.11s mesh and IBSS,
addresses, DHCP, DNS and nftables rules; a window and a command line. A small
helper runs as root under systemd and asks polkit before every change.

%install
cp -a %{axw_stage}/. %{buildroot}/

%files
/usr/bin/axross-wifi
/usr/bin/axross-wifi-manager
/usr/libexec/axross-wifi-helper
/usr/lib/systemd/system/axross-wifi-helper.service
/usr/lib/systemd/system/axross-wifi-autostart.service
/usr/share/applications/io.github.c0decave.axross-wifi-manager.desktop
/usr/share/metainfo/io.github.c0decave.axross-wifi-manager.metainfo.xml
/usr/share/dbus-1/system.d/io.github.c0decave.AxrossWifi1.conf
/usr/share/dbus-1/system-services/io.github.c0decave.AxrossWifi1.service
/usr/share/polkit-1/actions/io.github.c0decave.axross-wifi.policy
/usr/share/icons/hicolor/*/apps/io.github.c0decave.axross-wifi-manager.*
/usr/share/man/man1/axross-wifi.1*
/usr/share/man/man1/axross-wifi-manager.1*
/usr/share/man/man8/axross-wifi-helper.8*
/usr/share/axross-wifi-manager/
%dir /usr/share/doc/axross-wifi-manager
%doc /usr/share/doc/axross-wifi-manager/README.md
%doc /usr/share/doc/axross-wifi-manager/THIRD_PARTY_LICENSES.md
%license /usr/share/doc/axross-wifi-manager/LICENSE

%pre
if [ -e /var/lib/axross-wifi-install/manifest ]; then
  echo "axross-wifi-manager: zuerst die Archiv-Installation entfernen / remove the installation from the archive first /" >&2
  echo "najpierw usuń instalację z archiwum / quita primero la instalación del archivo:" >&2
  echo "  sudo /usr/share/axross-wifi-manager/uninstall.sh" >&2
  exit 1
fi

%post
/usr/share/axross-wifi-manager/apparmor.sh add || :
/usr/share/axross-wifi-manager/notice.sh || :
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  systemctl reload dbus.service 2>/dev/null || :
fi

%preun
if [ "$1" = 0 ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable axross-wifi-autostart.service 2>/dev/null || :
    systemctl stop axross-wifi-autostart.service axross-wifi-helper.service 2>/dev/null || :
    if systemctl is-active --quiet axross-wifi-helper.service; then
      (. /usr/share/axross-wifi-manager/i18n.sh; msg stop_failed) >&2
      exit 1
    fi
    if [ -d /run/axross-wifi ]; then /usr/libexec/axross-wifi-helper --cleanup || :; fi
  fi
  rm -f /run/axross-wifi/boot-up
  /usr/share/axross-wifi-manager/apparmor.sh remove || :
fi

%postun
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  systemctl reload dbus.service 2>/dev/null || :
fi
