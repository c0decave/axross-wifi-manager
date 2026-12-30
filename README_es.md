[English](README.md) | [Deutsch](README_de.md) | [Polski](README_pl.md) | **Español**

# axross-wifi-manager

Levanta y gestiona **varias redes Wi-Fi a la vez** en Linux. Obtienes puntos de acceso con varios SSID por tarjeta, uplinks Wi-Fi, mesh 802.11s e IBSS, y un sondeo de canales para planificar.

El programa comprueba qué puede hacer cada tarjeta USB o PCIe, planifica direcciones, DHCP y DNS, sugiere rutas y establece reglas de nftables sobre «qué va adónde». Hay una interfaz gráfica en egui con un lienzo donde construyes la configuración, y una línea de órdenes con las mismas acciones. Los cambios pasan por un pequeño asistente con privilegios (systemd + polkit) con una lista de acciones permitidas.

**Estado: antes de la primera versión.** Todo está construido y probado con pruebas unitarias; la CI ejecuta los escenarios con radios simulados (mac80211_hwsim, con hostapd, wpa_supplicant, dnsmasq, dhcpcd y nft reales), pero **aún no se ha probado con tarjetas reales**.

![El lienzo: radios, redes, zonas y uplinks, con las políticas entre ellos](docs/screenshots/canvas-es.png)

| Redes | Qué va adónde | Radios |
|---|---|---|
| ![Redes](docs/screenshots/networks-es.png) | ![Cortafuegos](docs/screenshots/firewall-es.png) | ![Radios](docs/screenshots/radios-es.png) |

(El modo demo con radios simulados; la CI dibuja estas imágenes con un rasterizador por software y comprueba que las guardadas en el repositorio están al día.)

**Idiomas:** alemán, inglés, polaco y español, en la ventana, en la línea de órdenes (también `--help`) y en estos README. El idioma es el de tu sistema (alemán si no es ninguno de los cuatro); lo cambian, por este orden, `--lang xx`, `AXROSS_LANG` o la lista de la barra superior de la ventana (la ventana cambia al instante y lo recuerda).

## Inicio rápido

Desde el código fuente (Rust 1.95 o posterior, Linux), con hostapd, wpa_supplicant, dnsmasq, dhcpcd y nftables instalados (los de tu distribución; si falta uno se nombra con su paquete):

```sh
cargo build --release
sudo dist/install.sh target/release          # asistente, archivos de D-Bus, polkit y systemd

axross-wifi caps                             # qué admite cada radio
axross-wifi-manager --demo                   # la interfaz con radios simulados
axross-wifi-manager                          # la interfaz con los tuyos (desde un terminal pasa a segundo plano; -F la deja en el terminal)

axross-wifi profile new lab
axross-wifi radio add lab r1 --phy phy1 --channel 6 --country DE
axross-wifi zone add lab guest
axross-wifi zone add lab wan --uplink --if eth0
axross-wifi net add lab guest --role ap --radio r1 --ssid Guest --zone guest --security wpa2-wpa3 --secret guest-psk
axross-wifi secret set guest-psk                # en tu llavero (Secret Service), si no en un archivo 0600
axross-wifi policy add lab guest wan internet
axross-wifi up lab                           # pregunta a polkit; todo el cambio se revierte si no lo conservas
axross-wifi down
```

Más: **[el README largo](docs/README-full_es.md)**, el [diseño](docs/DESIGN.md) y las [decisiones](docs/QUESTIONS.md) (en inglés).

## Licencia

Apache-2.0, véase [LICENSE](LICENSE).
