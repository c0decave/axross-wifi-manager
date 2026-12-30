[English](README-full.md) | [Deutsch](README-full_de.md) | **Polski** | [Español](README-full_es.md)

# axross-wifi-manager: długi README

Wersja skrócona: [../README_pl.md](../README_pl.md). Wszystkie szczegóły (każda opcja, każdy klucz pliku profilu): [README-full.md](README-full.md) i [DESIGN.md](DESIGN.md), oba po angielsku.

## Co robi

- punkty dostępu, kilka SSID na jednej karcie, tam gdzie pozwala na to sprzęt;
- stacje, czyli uplinki Wi-Fi;
- sieć mesh 802.11s i IBSS (ad hoc);
- pomiar kanałów do planowania;
- adresy, DHCP, DNS, trasy i reguły nftables określające „co dokąd może trafiać”, z jednego profilu.

Jest interfejs graficzny (egui, z kanwą) i wiersz poleceń, który potrafi wszystko, co interfejs graficzny.

## Jak to działa

- `axross-wifi` (wiersz poleceń) i `axross-wifi-manager` (interfejs graficzny) działają jako ty. Odczytują radia i edytują profile: pliki TOML w `~/.config/axross-wifi/`.
- `axross-wifi-helper` działa jako root pod systemd, jest uruchamiany na żądanie przez D-Bus, przed każdą zmianą pyta polkit i robi tylko to, na co pozwala jego lista (interfejsy `axw*`, hostapd, wpa_supplicant, dnsmasq i dhcpcd, adresy, trasy, przekazywanie, mosty `axwbr*`, tabele nftables `inet axross_wifi` i `bridge axross_wifi`, przejmowanie kart od NetworkManager, systemd-networkd lub (za twoją zgodą) iwd i oddawanie ich).
- Twój profil trafia do pomocnika jako tekst; sprawdza go jeszcze raz i buduje ten sam plan, który widziałeś.

## Instalacja

- Z twojej dystrybucji: `hostapd`, `wpa_supplicant`, `dnsmasq`, `dhcpcd`, `nftables`, `iw`, systemd, polkit i D-Bus. Nic z tego nie jest dołączone; gdy czegoś brakuje, `profile check` i `up` podają pakiet.
- **AppArmor:** tam, gdzie wymuszony profil AppArmor ogranicza dnsmasq, musi on zezwalać na katalog naszych instancji (`/run/axross-wifi/** rw`). `dist/install.sh` to konfiguruje, ale tylko wtedy, gdy profil jest załadowany (wyłączony przez ciebie pozostaje wyłączony). Bez tej reguły dnsmasq nie startuje, a zastosowanie zmiany jest cofane.
- Ze źródeł: `cargo build --release`, potem `sudo dist/install.sh target/release`.
- Pomocnik startuje, gdy pierwsze polecenie go potrzebuje, i kończy po pięciu minutach bezczynności, jeśli nic nie działa.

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

### Znane ograniczenia 0.1.0

- Sprawdzony tylko na symulowanych radiach. Prawdziwe karty i sterowniki (zwłaszcza klucze USB) mogą zachowywać się inaczej.
- Brak wersji arm64.
- Po przejściu z archiwum na pakiet (albo po usunięciu i ponownej instalacji) autostart jest wyłączony: uruchom ponownie `axross-wifi autostart enable NAME`.
- Po awarii lub restarcie pomocnika profil autostartu wraca tylko wtedy, gdy to właśnie on działał, najwyżej 3 razy w 10 minut (nie po `down`, `systemctl stop` ani innym profilu).
- Ubuntu 22.04: pakiet .deb się tam nie zainstaluje (brak pakietu dhcpcd-base); od 24.04.
- Każdy lokalny użytkownik może odczytać stan i dziennik pomocnika (nazwy sieci i reguły, bez haseł).
- Klienci twoich sieci pytają resolver nazw twojego komputera, więc mogą poznać nazwy, które on zna (VPN, /etc/hosts).
- `apt remove` i `dnf remove` zostawiają profil autostartu z hasłami: `sudo rm -rf /var/lib/axross-wifi` (albo `apt purge`).
- Jeśli stracisz sieć: `sudo axross-wifi down` (przez SSH `axross-wifi` wymaga `sudo`) albo `sudo systemctl stop axross-wifi-helper`; restart cofa wszystko poza autostartem (`sudo systemctl disable axross-wifi-autostart`).

## Radia, profile, sieci

- `axross-wifi caps` pokazuje dla każdego radia to, co jądro zgłasza przez nl80211: typy interfejsów, kombinacje (ile punktów dostępu, stacji i sieci mesh działa naraz), pasma, kanały, szyfry, domenę regulacyjną oraz werdykt dla każdej roli i trybu zabezpieczeń (tak, „prawdopodobnie” albo nie, zawsze z powodem). Nie wymaga to uprawnień.
- Profil to `~/.config/axross-wifi/profiles/NAME.toml` (0600) i **nie zawiera sekretów**, tylko ich nazwy. Sekrety są w pęku kluczy twojego pulpitu (Secret Service), w przeciwnym razie w `~/.config/axross-wifi/secrets.toml` (0600); `AXW_SECRETS=file` lub `keyring` wybiera jawnie.
- Radio wybieraj po jego **adresie MAC** (`--mac`): nazwa `phy2` zmienia się po ponownym włożeniu karty.
- Role: `ap`, `station`, `mesh`, `ibss`. Zabezpieczenia: `open` (z ostrzeżeniem), `owe`, `owe-transition`, `wpa2`, `wpa3`, `wpa2-wpa3`, `wpa2-enterprise`, `wpa3-enterprise` i `wep` (**złamany**, tylko z `accept_broken_wep = true`).
- Hasła: WPA2 8–63 drukowalne znaki ASCII, SAE 8–128 bez `|`, hasła EAP 8–128. Sprawdzane jest to, zanim cokolwiek ruszy.
- Uplink Enterprise bez `server_domain` przyjmuje każdy certyfikat urzędu CA: fałszywy punkt dostępu z certyfikatem tego samego urzędu mógłby przechwycić twoje hasło; plan ostrzega.

## Strefy i polityki: co dokąd trafia

- Sieci w jednej strefie widzą się nawzajem. **Między strefami nic nie przechodzi**, chyba że pozwoli na to polityka: `allow`, `nat`, `internet` (NAT, ale nigdy do adresów prywatnych ani do sieci LAN samego uplinku: wzorzec dla gości) albo `deny`.
- Dostęp do hosta według stref: `none` (tylko DHCP, DNS i ICMP), `ssh` lub `all`. Izolacja klientów w jednym SSID: `isolate_clients = true`.
- Zapora to **jedna** tabela nftables `inet axross_wifi`, wymieniana i usuwana atomowo. Domyślnie przepuszcza i odrzuca tylko ruch dotykający naszych interfejsów bez polityki: Docker, maszyny wirtualne i twoje własne reguły pozostają nietknięte. Host nie przyjmuje z naszych sieci ogłoszeń routera ani przekierowań.
- Jeśli **inna zapora** (firewalld, ufw, polityka FORWARD Dockera) odrzuca ruch przekazywany albo to, co nasi klienci wysyłają do hosta (brak DHCP, brak DNS), nasze accept nie może tego zmienić. Plan podaje łańcuch i dokładne polecenie (`firewall-cmd …`, `ufw allow …`).
- Sieć może zamiast własnej podsieci **dołączyć do przewodowej sieci LAN** (`--bridge br0` lub `--bridge eth1`): jej klienci są wtedy pełnoprawnymi członkami tej sieci LAN. Port z adresami (lub z twoją sesją SSH) zostaje odrzucony.

## Uruchamianie profilu: zachowaj lub cofnij

- `axross-wifi up lab` pyta polkit (o twoje hasło) i uruchamia profil. Potem pyta: „Zachować te zmiany? W przeciwnym razie za 30 s wszystko wróci do ostatniego potwierdzonego stanu”. „Nie” cofa od razu, brak odpowiedzi cofa po upływie czasu. Cofnięcie dotyczy **całej zmiany**: sieci, programów, przejętych kart, sysctl, tras i zapory.
- **Twoje własne połączenie:** karta, która właśnie obsługuje połączenie z innego komputera (twoja sesja SSH, także przez VPN na tej karcie), nigdy nie jest przejmowana, chyba że radio ma `force_session_takeover = true`, i wtedy tylko z pytaniem o zachowanie. Karta z twoim internetem pozostaje twoja, chyba że `allow_uplink_takeover = true`. Z `--yes` zmiana przejmująca taką kartę nigdy nie jest zachowywana od razu.
- Przez SSH, na samej konsoli lub bez agenta polkit nie ma jak zapytać o hasło: użyj `sudo` (root ma własne profile; `sudo axross-wifi down` nie potrzebuje żadnego).
- `axross-wifi down` zatrzymuje wszystko i oddaje karty. Gdy pomocnik się zawiesi, przy następnym starcie posprząta według swojego dziennika.
- Bez autostartu (`axross-wifi autostart enable NAME`) nic nie przetrwa ponownego uruchomienia.

## Interfejs graficzny

- Górny pasek: profil, Nowy, Zapisz, Usuń (pyta jeszcze raz), **Zastosuj**, Zatrzymaj, stan pomocnika i **lista języków**.
- Karty: **Kanwa** (przeciągaj przewody od portu do portu: sieć do radia, sieć do strefy, strefa do strefy lub uplinku = polityka), **Sieci**, **Zapora** (macierz z × do, dostęp do hosta, NAT66, wygenerowany zestaw reguł), **Radia** (z pomiarem kanałów) i **Dziennik**.
- Pod każdą kartą uwagi odświeżają się na żywo. Przy oczekującej zmianie okno pyta „Zachować te zmiany?” z przyciskami **Zachowaj** i **Cofnij teraz** i odlicza według zegara pomocnika.
- Uruchomione z terminala okno przechodzi do tła; `--foreground` (`-F`) zostawia je w terminalu.

## Prywatność i bezpieczeństwo

- Brak telemetrii i brak własnego dostępu do sieci.
- Najmniejsze uprawnienia: interfejs i wiersz poleceń działają jako ty; pomocnik działa jako root, najpierw pyta polkit, trzyma się listy dozwolonych działań i sprawdza każdy parametr.
- Sekrety nigdy nie pojawiają się w wierszu poleceń, w środowisku, w linii dziennika ani w planie, który wypisujesz. SSID, tożsamości EAP i hasła są zapisywane szesnastkowo.

## Języki

Okno, wiersz poleceń (`--help` i każdy komunikat) oraz monity polkit mówią po niemiecku, angielsku, polsku i hiszpańsku. Kolejność: `--lang de|en|pl|es`, potem `AXROSS_LANG`, potem język wybrany w oknie (`~/.config/axross-wifi/settings.json`), potem język systemu, w przeciwnym razie niemiecki. SSID, nazwy interfejsów, adresy MAC, kody krajów oraz to, co mówią hostapd, wpa_supplicant, nl80211 i system, są pokazywane bez zmian. To, co czyta program (`--json`, dziennik i journal pomocnika), pozostaje po angielsku.

## Budowanie i testy

```sh
cargo build --release
cargo test --workspace          # bez sprzętu, bez roota
cargo clippy --workspace --all-targets -- -D warnings
```

CI uruchamia ponadto bramkę łańcucha dostaw, scenariusze mac80211_hwsim, ścieżkę D-Bus/polkit, sprawdzenie obrazów oraz sprawdzenie tekstów (`scripts/kit/check_catalogs.py`: wszystkie cztery języki kompletne).
