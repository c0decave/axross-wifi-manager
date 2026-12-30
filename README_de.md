[English](README.md) | **Deutsch** | [Polski](README_pl.md) | [Español](README_es.md)

# axross-wifi-manager

Starte und verwalte **mehrere WLAN-Netzwerke gleichzeitig** unter Linux. Du bekommst Zugangspunkte mit mehreren SSIDs pro Karte, WLAN-Uplinks, 802.11s-Mesh und IBSS sowie eine Kanalmessung zur Planung.

Das Programm prüft, was jeder USB-Stick und jede PCIe-Karte kann, plant Adressen, DHCP und DNS, schlägt Routen vor und setzt nftables-Regeln dafür, „was wohin geht“. Es gibt eine egui-Oberfläche mit einer Leinwand, auf der du das Setup aufbaust, und eine Kommandozeile mit denselben Aktionen. Änderungen laufen über einen kleinen privilegierten Helfer (systemd + polkit) mit einer Positivliste.

**Status: 0.1.0, eine Vorschau.** Alles ist gebaut und per Unit-Tests geprüft; die CI lässt die Szenarien gegen simulierte Radios laufen (mac80211_hwsim, mit echtem hostapd, wpa_supplicant, dnsmasq, dhcpcd und nft), aber es lief **noch nie mit echten WLAN-Karten**. Probiere es dort aus, wo du den Rechner auch ohne WLAN erreichst.

![Die Leinwand: Radios, Netzwerke, Zonen und Uplinks mit den Richtlinien dazwischen](docs/screenshots/canvas-de.png)

| Netzwerke | Was wohin geht | Radios |
|---|---|---|
| ![Netzwerke](docs/screenshots/networks-de.png) | ![Firewall](docs/screenshots/firewall-de.png) | ![Radios](docs/screenshots/radios-de.png) |

(Der Demomodus auf simulierten Radios; die CI zeichnet diese Bilder mit einem Software-Rasterizer und prüft, dass die eingecheckten aktuell sind.)

**Sprachen:** Deutsch, Englisch, Polnisch und Spanisch, im Fenster, auf der Kommandozeile (auch `--help`) und in diesen READMEs. Die Sprache ist die deines Systems (Deutsch, wenn es keine der vier ist); `--lang xx`, sonst `AXROSS_LANG`, sonst die Liste in der oberen Leiste des Fensters ändern sie (in dieser Reihenfolge; das Fenster schaltet sofort um und merkt es sich).

## Installation

Nur Linux (x86_64, systemd, glibc 2.34 oder neuer). Lade es von den [Releases](https://github.com/c0decave/axross-wifi-manager/releases):

```sh
# Debian 12+, Ubuntu 24.04+
sudo apt install ./axross-wifi-manager_0.1.0_amd64.deb
# Fedora (AlmaLinux / RHEL 9 mit EPEL)
sudo dnf install ./axross-wifi-manager-0.1.0-1.x86_64.rpm
# jede andere Distribution mit systemd
tar xzf axross-wifi-manager-0.1.0-linux-x86_64.tar.gz
sudo ./axross-wifi-manager-0.1.0-linux-x86_64/install.sh
sudo /usr/share/axross-wifi-manager/uninstall.sh    # entfernt es wieder (--purge: auch das Autostart-Profil)
```

Die Skripte des Archivs zeigen jede Datei und fragen erst; sie überschreiben nie eine Datei, die sie nicht selbst geschrieben haben. Die Pakete installieren die nötigen Programme mit; beim Archiv installierst du hostapd, wpa_supplicant, dnsmasq, dhcpcd, nftables und iw selbst. Das Programm sucht nie nach Updates und ersetzt sich nie selbst: aktualisiere mit deiner Paketverwaltung oder einem neuen Download.

## Bekannte Grenzen von 0.1.0

- Nur mit simulierten Radios ausprobiert. Echte Karten und Treiber (vor allem USB-Sticks) können sich anders verhalten.
- Kein arm64-Build.
- Beim Wechsel vom Archiv zum Paket (oder nach Entfernen und neuem Installieren) ist der Autostart aus: führe `axross-wifi autostart enable NAME` erneut aus.
- Nach einem Absturz oder Neustart des Helfers kommt das Autostart-Profil nur wieder, wenn genau es lief, höchstens 3-mal in 10 Minuten (nicht nach `down`, `systemctl stop` oder einem anderen Profil).
- Ubuntu 22.04: dort lässt sich das .deb nicht installieren (kein Paket dhcpcd-base); ab 24.04.
- Jeder lokale Benutzer kann Zustand und Protokoll des Helfers lesen (Netzwerknamen und Regeln, keine Passwörter).
- Clients deiner Netzwerke fragen den Namensdienst deines Rechners und können so Namen erfahren, die er kennt (VPN, /etc/hosts).
- `apt remove` und `dnf remove` behalten das Autostart-Profil mit seinen Passwörtern: `sudo rm -rf /var/lib/axross-wifi` (oder `apt purge`).
- Wenn du das Netz verlierst: `sudo axross-wifi down` (über SSH braucht `axross-wifi` immer `sudo`) oder `sudo systemctl stop axross-wifi-helper`; ein Neustart macht alles rückgängig außer dem Autostart (`sudo systemctl disable axross-wifi-autostart`).

## Schnellstart

Aus dem Quelltext (Rust 1.95 oder neuer, Linux), mit installierten hostapd, wpa_supplicant, dnsmasq, dhcpcd und nftables (die deiner Distribution; ein fehlendes Programm wird mit seinem Paket genannt):

```sh
cargo build --release
sudo dist/install.sh target/release          # Helfer, D-Bus-, polkit- und systemd-Dateien

axross-wifi caps                             # was jedes Radio kann
axross-wifi-manager --demo                   # die Oberfläche mit simulierten Radios
axross-wifi-manager                          # die Oberfläche mit deinen (aus einem Terminal geht sie in den Hintergrund; -F hält sie dort)

axross-wifi profile new lab
axross-wifi radio add lab r1 --phy phy1 --channel 6 --country DE
axross-wifi zone add lab guest
axross-wifi zone add lab wan --uplink --if eth0
axross-wifi net add lab guest --role ap --radio r1 --ssid Guest --zone guest --security wpa2-wpa3 --secret guest-psk
axross-wifi secret set guest-psk                # in deinen Schlüsselbund (Secret Service), sonst eine 0600-Datei
axross-wifi policy add lab guest wan internet
axross-wifi up lab                           # fragt polkit; die ganze Änderung wird zurückgesetzt, wenn du sie nicht behältst
axross-wifi down
```

Mehr: **[das lange README](docs/README-full_de.md)**, der [Entwurf](docs/DESIGN.md) und die [Entscheidungen](docs/QUESTIONS.md) (englisch).

## Lizenz

Apache-2.0, siehe [LICENSE](LICENSE).
