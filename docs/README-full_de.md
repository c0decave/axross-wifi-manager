[English](README-full.md) | **Deutsch** | [Polski](README-full_pl.md) | [Español](README-full_es.md)

# axross-wifi-manager: das lange README

Kurzfassung: [../README_de.md](../README_de.md). Alle Einzelheiten (jede Option, jeder Schlüssel der Profildatei): [README-full.md](README-full.md) und [DESIGN.md](DESIGN.md), beide englisch.

## Was es tut

- Zugangspunkte, mehrere SSIDs auf einer Karte, wo die Hardware es erlaubt;
- Stationen, also WLAN-Uplinks;
- 802.11s-Mesh und IBSS (Ad-hoc);
- eine Kanalmessung zur Planung;
- Adressen, DHCP, DNS, Routen und nftables-Regeln für „was wohin geht“, aus einem Profil.

Es gibt eine Oberfläche (egui, mit einer Leinwand) und eine Kommandozeile, die alles kann, was die Oberfläche kann.

## Wie es funktioniert

- `axross-wifi` (Kommandozeile) und `axross-wifi-manager` (Oberfläche) laufen als du. Beide lesen die Radios und bearbeiten Profile: TOML-Dateien in `~/.config/axross-wifi/`.
- `axross-wifi-helper` läuft als root unter systemd, wird bei Bedarf über D-Bus gestartet, fragt vor jeder Änderung polkit und tut nur, was seine Positivliste erlaubt (`axw*`-Schnittstellen, hostapd, wpa_supplicant, dnsmasq und dhcpcd, Adressen, Routen, Weiterleitung, Bridges `axwbr*`, die nftables-Tabellen `inet axross_wifi` und `bridge axross_wifi`, Karten von NetworkManager, systemd-networkd oder (mit deiner Erlaubnis) iwd übernehmen und zurückgeben).
- Dein Profil geht als Text an den Helfer; er prüft es noch einmal und baut denselben Plan, den du gesehen hast.

## Installation

- Aus deiner Distribution: `hostapd`, `wpa_supplicant`, `dnsmasq`, `dhcpcd`, `nftables`, `iw`, systemd, polkit und D-Bus. Nichts davon wird mitgeliefert; fehlt eines, nennen `profile check` und `up` das Paket.
- **AppArmor:** Wo ein erzwungenes AppArmor-Profil dnsmasq einsperrt, muss es den Ordner unserer Instanzen erlauben (`/run/axross-wifi/** rw`). `dist/install.sh` richtet das ein, aber nur, wenn das Profil geladen ist (ein von dir deaktiviertes bleibt deaktiviert). Ohne diese Regel scheitert dnsmasq beim Start und die Anwendung wird zurückgesetzt.
- Aus dem Quelltext: `cargo build --release`, dann `sudo dist/install.sh target/release`.
- Der Helfer startet, wenn der erste Befehl ihn braucht, und endet nach fünf Minuten Leerlauf, wenn nichts läuft.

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

### Bekannte Grenzen von 0.1.0

- Nur mit simulierten Radios ausprobiert. Echte Karten und Treiber (vor allem USB-Sticks) können sich anders verhalten.
- Kein arm64-Build.
- Beim Wechsel vom Archiv zum Paket (oder nach Entfernen und neuem Installieren) ist der Autostart aus: führe `axross-wifi autostart enable NAME` erneut aus.
- Nach einem Absturz oder Neustart des Helfers kommt das Autostart-Profil nur wieder, wenn genau es lief, höchstens 3-mal in 10 Minuten (nicht nach `down`, `systemctl stop` oder einem anderen Profil).
- Ubuntu 22.04: dort lässt sich das .deb nicht installieren (kein Paket dhcpcd-base); ab 24.04.
- Jeder lokale Benutzer kann Zustand und Protokoll des Helfers lesen (Netzwerknamen und Regeln, keine Passwörter).
- Clients deiner Netzwerke fragen den Namensdienst deines Rechners und können so Namen erfahren, die er kennt (VPN, /etc/hosts).
- `apt remove` und `dnf remove` behalten das Autostart-Profil mit seinen Passwörtern: `sudo rm -rf /var/lib/axross-wifi` (oder `apt purge`).
- Wenn du das Netz verlierst: `sudo axross-wifi down` (über SSH braucht `axross-wifi` immer `sudo`) oder `sudo systemctl stop axross-wifi-helper`; ein Neustart macht alles rückgängig außer dem Autostart (`sudo systemctl disable axross-wifi-autostart`).

## Radios, Profile, Netzwerke

- `axross-wifi caps` zeigt pro Radio, was der Kernel über nl80211 meldet: Schnittstellentypen, Kombinationen (wie viele Zugangspunkte, Stationen und Meshes gleichzeitig laufen), Bänder, Kanäle, Verfahren, die Regulierungsdomäne und ein Urteil je Rolle und Sicherheitsmodus (ja, „wahrscheinlich“ oder nein, jeweils mit Grund). Dafür braucht es keine Rechte.
- Ein Profil ist `~/.config/axross-wifi/profiles/NAME.toml` (0600) und enthält **keine Geheimnisse**, nur ihre Namen. Die Geheimnisse liegen im Schlüsselbund deines Desktops (Secret Service), sonst in `~/.config/axross-wifi/secrets.toml` (0600); `AXW_SECRETS=file` oder `keyring` wählt aus.
- Wähle ein Radio über seine **MAC-Adresse** (`--mac`): Der Name `phy2` ändert sich, wenn du den Stick neu einsteckst.
- Rollen: `ap`, `station`, `mesh`, `ibss`. Sicherheit: `open` (mit Warnung), `owe`, `owe-transition`, `wpa2`, `wpa3`, `wpa2-wpa3`, `wpa2-enterprise`, `wpa3-enterprise` und `wep` (**gebrochen**, nur mit `accept_broken_wep = true`).
- Passphrasen: WPA2 8–63 druckbare ASCII-Zeichen, SAE 8–128 ohne `|`, EAP-Passwörter 8–128. Das wird geprüft, bevor etwas läuft.
- Ein Enterprise-Uplink ohne `server_domain` nimmt jedes Zertifikat der CA an: Ein falscher Zugangspunkt mit einem Zertifikat derselben CA könnte dein Passwort einsammeln; der Plan warnt.

## Zonen und Richtlinien: was wohin geht

- Netzwerke in einer Zone erreichen sich. **Zwischen Zonen geht nichts durch**, außer eine Richtlinie erlaubt es: `allow`, `nat`, `internet` (NAT, aber nie zu privaten Adressen und nie ins LAN des Uplinks: das Gastmuster) oder `deny`.
- Zugriff auf den Rechner pro Zone: `none` (nur DHCP, DNS und ICMP), `ssh` oder `all`. Client-Isolation in einer SSID: `isolate_clients = true`.
- Die Firewall ist **eine** nftables-Tabelle `inet axross_wifi`, atomar ersetzt und entfernt. Die Tabelle lässt standardmäßig durch und verwirft nur Verkehr, der unsere Schnittstellen ohne Richtlinie berührt: Docker, VMs und deine eigenen Regeln bleiben unberührt. Der Rechner nimmt von unseren Netzwerken keine Router-Advertisements und keine Redirects an.
- Verwirft **eine andere Firewall** (firewalld, ufw, Dockers FORWARD-Policy) weitergeleiteten Verkehr oder das, was unsere Clients an den Rechner senden (kein DHCP, kein DNS), kann unser Accept das nicht überstimmen. Der Plan nennt die Chain und den genauen Befehl (`firewall-cmd …`, `ufw allow …`).
- Ein Netzwerk kann statt eines eigenen Subnetzes dem **kabelgebundenen LAN beitreten** (`--bridge br0` oder `--bridge eth1`): Seine Clients sind dann vollwertige Mitglieder dieses LANs. Ein Port mit Adressen (oder mit deiner SSH-Sitzung) wird abgelehnt.

## Ein Profil starten: behalten oder zurücksetzen

- `axross-wifi up lab` fragt polkit (dein Passwort) und startet das Profil. Danach fragt es: „Diese Änderungen behalten? Sonst geht alles in 30 s auf den letzten bestätigten Stand zurück“. „Nein“ setzt sofort zurück, keine Antwort setzt nach Ablauf der Zeit zurück. Zurücksetzen betrifft **die ganze Änderung**: Netzwerke, Programme, übernommene Karten, sysctls, Routen und die Firewall.
- **Deine eigene Verbindung:** Eine Karte, die gerade eine Verbindung von einem anderen Rechner trägt (deine SSH-Sitzung, auch über ein VPN auf dieser Karte), wird nie übernommen, außer das Radio sagt `force_session_takeover = true`, und dann nur mit der Rückfrage. Die Karte mit deinem Internet bleibt deine, außer `allow_uplink_takeover = true`. Mit `--yes` wird eine Änderung, die so eine Karte übernimmt, nie sofort behalten.
- Über SSH, auf der reinen Konsole oder ohne polkit-Agent kann niemand nach dem Passwort fragen: nimm `sudo` (root hat eigene Profile; `sudo axross-wifi down` braucht keins).
- `axross-wifi down` beendet alles und gibt die Karten zurück. Stürzt der Helfer ab, räumt er beim nächsten Start anhand seines Journals auf.
- Ohne Autostart (`axross-wifi autostart enable NAME`) überlebt nichts einen Neustart.

## Die Oberfläche

- Obere Leiste: Profil, Neu, Speichern, Löschen (fragt noch einmal), **Anwenden**, Stoppen, der Zustand des Helfers und die **Sprachliste**.
- Reiter: **Leinwand** (Wires von Port zu Port ziehen: Netzwerk zu Radio, Netzwerk zu Zone, Zone zu Zone oder Uplink = eine Richtlinie), **Netzwerke**, **Firewall** (die Matrix von × nach, Zugriff auf den Rechner, NAT66, das erzeugte Regelwerk), **Radios** (inklusive Kanalmessung) und **Protokoll**.
- Unter jedem Reiter erscheinen die Befunde live. Bei einer ausstehenden Änderung fragt ein Dialog „Diese Änderungen behalten?“ mit **Behalten** und **Jetzt zurücksetzen** und zählt mit der Uhr des Helfers herunter.
- Aus einem Terminal gestartet, geht das Fenster in den Hintergrund; `--foreground` (`-F`) hält es im Terminal.

## Datenschutz und Sicherheit

- Keine Telemetrie und kein eigener Netzwerkzugriff.
- Geringste Rechte: Oberfläche und Kommandozeile laufen als du; der Helfer läuft als root, polkit fragt zuerst, er folgt einer Positivliste und prüft jeden Parameter.
- Geheimnisse erscheinen nie in einer Kommandozeile, einer Umgebung, einer Logzeile oder einem Plan, den du ausgibst. SSIDs, EAP-Kennungen und Passwörter werden als Hex geschrieben.

## Sprachen

Das Fenster, die Kommandozeile (`--help` und jede Meldung) und die polkit-Abfragen sprechen Deutsch, Englisch, Polnisch und Spanisch. Die Reihenfolge: `--lang de|en|pl|es`, dann `AXROSS_LANG`, dann die im Fenster gewählte Sprache (`~/.config/axross-wifi/settings.json`), dann die Systemsprache, sonst Deutsch. SSIDs, Schnittstellennamen, MAC-Adressen, Ländercodes und das, was hostapd, wpa_supplicant, nl80211 und das System sagen, werden unverändert gezeigt. Was ein Programm liest (`--json`, Log und Journal des Helfers) bleibt englisch.

## Bauen und testen

```sh
cargo build --release
cargo test --workspace          # ohne Hardware, ohne root
cargo clippy --workspace --all-targets -- -D warnings
```

Die CI führt außerdem das Supply-Chain-Gate, die mac80211_hwsim-Szenarien, den D-Bus-/polkit-Weg, die Prüfung der Bilder und die Prüfung der Texte (`scripts/kit/check_catalogs.py`: alle vier Sprachen vollständig) aus.
