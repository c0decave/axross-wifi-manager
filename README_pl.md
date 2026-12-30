[English](README.md) | [Deutsch](README_de.md) | **Polski** | [Español](README_es.md)

# axross-wifi-manager

Uruchamiaj i zarządzaj **kilkoma sieciami Wi-Fi naraz** w systemie Linux. Dostajesz punkty dostępu z wieloma SSID na jednej karcie, uplinki Wi-Fi, sieć mesh 802.11s i IBSS oraz pomiar kanałów do planowania.

Program sprawdza, co potrafi każda karta USB i PCIe, planuje adresy, DHCP i DNS, podpowiada trasy i ustawia reguły nftables określające, „co dokąd może trafiać”. Jest interfejs graficzny w egui z kanwą, na której budujesz konfigurację, oraz wiersz poleceń z tymi samymi czynnościami. Zmiany przechodzą przez mały uprzywilejowany program pomocniczy (systemd + polkit) z listą dozwolonych działań.

**Status: 0.1.0, wersja zapoznawcza.** Wszystko jest zbudowane i objęte testami jednostkowymi; CI uruchamia scenariusze na symulowanych radiach (mac80211_hwsim, z prawdziwymi hostapd, wpa_supplicant, dnsmasq, dhcpcd i nft), ale program **nigdy nie działał na prawdziwych kartach Wi-Fi**. Wypróbuj go tam, gdzie dostaniesz się do komputera także bez Wi-Fi.

![Kanwa: radia, sieci, strefy i uplinki z politykami między nimi](docs/screenshots/canvas-pl.png)

| Sieci | Co dokąd trafia | Radia |
|---|---|---|
| ![Sieci](docs/screenshots/networks-pl.png) | ![Zapora](docs/screenshots/firewall-pl.png) | ![Radia](docs/screenshots/radios-pl.png) |

(Tryb demo na symulowanych radiach; CI rysuje te obrazy programowym rasteryzerem i sprawdza, czy zapisane w repozytorium są aktualne.)

**Języki:** niemiecki, angielski, polski i hiszpański, w oknie, w wierszu poleceń (także `--help`) i w tych plikach README. Język to język twojego systemu (niemiecki, jeśli nie jest to żaden z czterech); zmieniają go, w tej kolejności, `--lang xx`, `AXROSS_LANG` i lista na górnym pasku okna (okno przełącza się od razu i zapamiętuje wybór).

## Instalacja

Tylko Linux (x86_64, systemd, glibc 2.34 lub nowsza). Pobierz z [wydań](https://github.com/c0decave/axross-wifi-manager/releases):

```sh
# Debian 12+, Ubuntu 24.04+
sudo apt install ./axross-wifi-manager_0.1.0_amd64.deb
# Fedora (AlmaLinux / RHEL 9 z EPEL)
sudo dnf install ./axross-wifi-manager-0.1.0-1.x86_64.rpm
# każda inna dystrybucja z systemd
tar xzf axross-wifi-manager-0.1.0-linux-x86_64.tar.gz
sudo ./axross-wifi-manager-0.1.0-linux-x86_64/install.sh
sudo /usr/share/axross-wifi-manager/uninstall.sh    # usuwa go (--purge: także profil autostartu)
```

Skrypty z archiwum pokazują każdy plik i najpierw pytają; nigdy nie nadpisują pliku, którego same nie zapisały. Pakiety instalują potrzebne programy; przy archiwum zainstaluj sam hostapd, wpa_supplicant, dnsmasq, dhcpcd, nftables i iw. Program nigdy nie szuka aktualizacji i sam się nie podmienia: aktualizuj menedżerem pakietów albo nowym pobraniem.

## Znane ograniczenia 0.1.0

- Sprawdzony tylko na symulowanych radiach. Prawdziwe karty i sterowniki (zwłaszcza klucze USB) mogą zachowywać się inaczej.
- Brak wersji arm64.
- Po przejściu z archiwum na pakiet (albo po usunięciu i ponownej instalacji) autostart jest wyłączony: uruchom ponownie `axross-wifi autostart enable NAME`.
- Po awarii lub restarcie pomocnika profil autostartu wraca tylko wtedy, gdy to właśnie on działał, najwyżej 3 razy w 10 minut (nie po `down`, `systemctl stop` ani innym profilu).
- Ubuntu 22.04: pakiet .deb się tam nie zainstaluje (brak pakietu dhcpcd-base); od 24.04.
- Każdy lokalny użytkownik może odczytać stan i dziennik pomocnika (nazwy sieci i reguły, bez haseł).
- Klienci twoich sieci pytają resolver nazw twojego komputera, więc mogą poznać nazwy, które on zna (VPN, /etc/hosts).
- `apt remove` i `dnf remove` zostawiają profil autostartu z hasłami: `sudo rm -rf /var/lib/axross-wifi` (albo `apt purge`).
- Jeśli stracisz sieć: `sudo axross-wifi down` (przez SSH `axross-wifi` wymaga `sudo`) albo `sudo systemctl stop axross-wifi-helper`; restart cofa wszystko poza autostartem (`sudo systemctl disable axross-wifi-autostart`).

## Szybki start

Ze źródeł (Rust 1.95 lub nowszy, Linux), przy zainstalowanych hostapd, wpa_supplicant, dnsmasq, dhcpcd i nftables (z twojej dystrybucji; brakujący program jest wymieniany razem z pakietem):

```sh
cargo build --release
sudo dist/install.sh target/release          # pomocnik, pliki D-Bus, polkit i systemd

axross-wifi caps                             # co obsługuje każde radio
axross-wifi-manager --demo                   # interfejs na symulowanych radiach
axross-wifi-manager                          # interfejs na twoich radiach (z terminala przechodzi do tła; -F zostawia go w terminalu)

axross-wifi profile new lab
axross-wifi radio add lab r1 --phy phy1 --channel 6 --country DE
axross-wifi zone add lab guest
axross-wifi zone add lab wan --uplink --if eth0
axross-wifi net add lab guest --role ap --radio r1 --ssid Guest --zone guest --security wpa2-wpa3 --secret guest-psk
axross-wifi secret set guest-psk                # do twojego pęku kluczy (Secret Service), w przeciwnym razie do pliku 0600
axross-wifi policy add lab guest wan internet
axross-wifi up lab                           # pyta polkit; cała zmiana jest cofana, jeśli jej nie zachowasz
axross-wifi down
```

Więcej: **[długi README](docs/README-full_pl.md)**, [projekt](docs/DESIGN.md) i [decyzje](docs/QUESTIONS.md) (po angielsku).

## Licencja

Apache-2.0, zobacz [LICENSE](LICENSE).
