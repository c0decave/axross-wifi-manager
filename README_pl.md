[English](README.md) | [Deutsch](README_de.md) | **Polski** | [Español](README_es.md)

# axross-wifi-manager

Uruchamiaj i zarządzaj **kilkoma sieciami Wi-Fi naraz** w systemie Linux. Dostajesz punkty dostępu z wieloma SSID na jednej karcie, uplinki Wi-Fi, sieć mesh 802.11s i IBSS oraz pomiar kanałów do planowania.

Program sprawdza, co potrafi każda karta USB i PCIe, planuje adresy, DHCP i DNS, podpowiada trasy i ustawia reguły nftables określające, „co dokąd może trafiać”. Jest interfejs graficzny w egui z kanwą, na której budujesz konfigurację, oraz wiersz poleceń z tymi samymi czynnościami. Zmiany przechodzą przez mały uprzywilejowany program pomocniczy (systemd + polkit) z listą dozwolonych działań.

**Stan: przed pierwszym wydaniem.** Wszystko jest zbudowane i objęte testami jednostkowymi; CI uruchamia scenariusze na symulowanych radiach (mac80211_hwsim, z prawdziwymi hostapd, wpa_supplicant, dnsmasq, dhcpcd i nft), ale **nie sprawdzono tego jeszcze na prawdziwych kartach**.

![Kanwa: radia, sieci, strefy i uplinki z politykami między nimi](docs/screenshots/canvas-pl.png)

| Sieci | Co dokąd trafia | Radia |
|---|---|---|
| ![Sieci](docs/screenshots/networks-pl.png) | ![Zapora](docs/screenshots/firewall-pl.png) | ![Radia](docs/screenshots/radios-pl.png) |

(Tryb demo na symulowanych radiach; CI rysuje te obrazy programowym rasteryzerem i sprawdza, czy zapisane w repozytorium są aktualne.)

**Języki:** niemiecki, angielski, polski i hiszpański, w oknie, w wierszu poleceń (także `--help`) i w tych plikach README. Język to język twojego systemu (niemiecki, jeśli nie jest to żaden z czterech); zmieniają go, w tej kolejności, `--lang xx`, `AXROSS_LANG` i lista na górnym pasku okna (okno przełącza się od razu i zapamiętuje wybór).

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
