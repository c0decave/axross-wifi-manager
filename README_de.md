[English](README.md) | **Deutsch** | [Polski](README_pl.md) | [Español](README_es.md)

# axross-wifi-manager

Starte und verwalte **mehrere WLAN-Netzwerke gleichzeitig** unter Linux. Du bekommst Zugangspunkte mit mehreren SSIDs pro Karte, WLAN-Uplinks, 802.11s-Mesh und IBSS sowie eine Kanalmessung zur Planung.

Das Programm prüft, was jeder USB-Stick und jede PCIe-Karte kann, plant Adressen, DHCP und DNS, schlägt Routen vor und setzt nftables-Regeln dafür, „was wohin geht“. Es gibt eine egui-Oberfläche mit einer Leinwand, auf der du das Setup aufbaust, und eine Kommandozeile mit denselben Aktionen. Änderungen laufen über einen kleinen privilegierten Helfer (systemd + polkit) mit einer Positivliste.

**Status: vor dem ersten Release.** Alles ist gebaut und per Unit-Tests geprüft; die CI lässt die Szenarien gegen simulierte Radios laufen (mac80211_hwsim, mit echtem hostapd, wpa_supplicant, dnsmasq, dhcpcd und nft), aber es wurde **noch nicht mit echten Sticks ausprobiert**.

![Die Leinwand: Radios, Netzwerke, Zonen und Uplinks mit den Richtlinien dazwischen](docs/screenshots/canvas-de.png)

| Netzwerke | Was wohin geht | Radios |
|---|---|---|
| ![Netzwerke](docs/screenshots/networks-de.png) | ![Firewall](docs/screenshots/firewall-de.png) | ![Radios](docs/screenshots/radios-de.png) |

(Der Demomodus auf simulierten Radios; die CI zeichnet diese Bilder mit einem Software-Rasterizer und prüft, dass die eingecheckten aktuell sind.)

**Sprachen:** Deutsch, Englisch, Polnisch und Spanisch, im Fenster, auf der Kommandozeile (auch `--help`) und in diesen READMEs. Die Sprache ist die deines Systems (Deutsch, wenn es keine der vier ist); `--lang xx`, sonst `AXROSS_LANG`, sonst die Liste in der oberen Leiste des Fensters ändern sie (in dieser Reihenfolge; das Fenster schaltet sofort um und merkt es sich).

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
