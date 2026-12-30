[English](README.md) | [Deutsch](README_de.md) | [Polski](README_pl.md) | **Español**

# axross-wifi-manager

Levanta y gestiona **varias redes Wi-Fi a la vez** en Linux. Obtienes puntos de acceso con varios SSID por tarjeta, uplinks Wi-Fi, mesh 802.11s e IBSS, y un sondeo de canales para planificar.

El programa comprueba qué puede hacer cada tarjeta USB o PCIe, planifica direcciones, DHCP y DNS, sugiere rutas y establece reglas de nftables sobre «qué va adónde». Hay una interfaz gráfica en egui con un lienzo donde construyes la configuración, y una línea de órdenes con las mismas acciones. Los cambios pasan por un pequeño asistente con privilegios (systemd + polkit) con una lista de acciones permitidas.

**Estado: 0.1.0, una versión preliminar.** Todo está construido y probado con pruebas unitarias; la CI ejecuta los escenarios con radios simuladas (mac80211_hwsim, con hostapd, wpa_supplicant, dnsmasq, dhcpcd y nft reales), pero **nunca ha funcionado con tarjetas Wi-Fi reales**. Pruébalo donde puedas llegar al equipo también sin Wi-Fi.

![El lienzo: radios, redes, zonas y uplinks, con las políticas entre ellos](docs/screenshots/canvas-es.png)

| Redes | Qué va adónde | Radios |
|---|---|---|
| ![Redes](docs/screenshots/networks-es.png) | ![Cortafuegos](docs/screenshots/firewall-es.png) | ![Radios](docs/screenshots/radios-es.png) |

(El modo demo con radios simulados; la CI dibuja estas imágenes con un rasterizador por software y comprueba que las guardadas en el repositorio están al día.)

**Idiomas:** alemán, inglés, polaco y español, en la ventana, en la línea de órdenes (también `--help`) y en estos README. El idioma es el de tu sistema (alemán si no es ninguno de los cuatro); lo cambian, por este orden, `--lang xx`, `AXROSS_LANG` o la lista de la barra superior de la ventana (la ventana cambia al instante y lo recuerda).

## Instalación

Solo Linux (x86_64, systemd, glibc 2.34 o posterior). Descárgalo de las [versiones publicadas](https://github.com/c0decave/axross-wifi-manager/releases):

```sh
# Debian 12+, Ubuntu 24.04+
sudo apt install ./axross-wifi-manager_0.1.0_amd64.deb
# Fedora (AlmaLinux / RHEL 9 con EPEL)
sudo dnf install ./axross-wifi-manager-0.1.0-1.x86_64.rpm
# cualquier otra distribución con systemd
tar xzf axross-wifi-manager-0.1.0-linux-x86_64.tar.gz
sudo ./axross-wifi-manager-0.1.0-linux-x86_64/install.sh
sudo /usr/share/axross-wifi-manager/uninstall.sh    # lo quita (--purge: también el perfil de arranque)
```

Los scripts del archivo muestran cada fichero y preguntan antes; nunca sobrescriben un fichero que no hayan escrito ellos. Los paquetes instalan los programas necesarios; con el archivo, instala tú hostapd, wpa_supplicant, dnsmasq, dhcpcd, nftables e iw. El programa nunca busca actualizaciones ni se sustituye a sí mismo: actualiza con tu gestor de paquetes o con una nueva descarga.

## Límites conocidos de 0.1.0

- Probado solo con radios simuladas. Las tarjetas y controladores reales (sobre todo las memorias USB Wi-Fi) pueden comportarse de otra forma.
- No hay compilación para arm64.
- Al pasar del archivo a un paquete (o al quitar e instalar de nuevo) el arranque automático queda desactivado: ejecuta otra vez `axross-wifi autostart enable NAME`.
- Tras un fallo o reinicio del asistente, el perfil de arranque vuelve solo si era lo que estaba en marcha, como máximo 3 veces en 10 minutos (no tras `down`, `systemctl stop` u otro perfil).
- Ubuntu 22.04: el .deb no se instala allí (no existe el paquete dhcpcd-base); a partir de 24.04.
- Cualquier usuario local puede leer el estado y el registro del asistente (nombres de red y reglas, sin contraseñas).
- Los clientes de tus redes consultan el resolutor de nombres de tu equipo y pueden averiguar nombres que este conoce (VPN, /etc/hosts).
- `apt remove` y `dnf remove` conservan el perfil de arranque con sus contraseñas: `sudo rm -rf /var/lib/axross-wifi` (o `apt purge`).
- Si pierdes la red: `sudo axross-wifi down` (por SSH, `axross-wifi` necesita `sudo`) o `sudo systemctl stop axross-wifi-helper`; un reinicio lo deshace todo salvo el arranque automático (`sudo systemctl disable axross-wifi-autostart`).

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
