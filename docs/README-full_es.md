[English](README-full.md) | [Deutsch](README-full_de.md) | [Polski](README-full_pl.md) | **Español**

# axross-wifi-manager: el README largo

Versión corta: [../README_es.md](../README_es.md). Todos los detalles (cada opción, cada clave del archivo de perfil): [README-full.md](README-full.md) y [DESIGN.md](DESIGN.md), ambos en inglés.

## Qué hace

- puntos de acceso, varios SSID en una tarjeta donde el hardware lo permite;
- estaciones, es decir, uplinks Wi-Fi;
- mesh 802.11s e IBSS (ad hoc);
- un sondeo de canales para planificar;
- direcciones, DHCP, DNS, rutas y reglas de nftables sobre «qué va adónde», a partir de un perfil.

Hay una interfaz gráfica (egui, con un lienzo) y una línea de órdenes que hace todo lo que hace la interfaz.

## Cómo funciona

- `axross-wifi` (línea de órdenes) y `axross-wifi-manager` (interfaz gráfica) se ejecutan como tú. Leen los radios y editan perfiles: archivos TOML en `~/.config/axross-wifi/`.
- `axross-wifi-helper` se ejecuta como root bajo systemd, se inicia a demanda por D-Bus, pregunta a polkit antes de cada cambio y hace solo lo que permite su lista (interfaces `axw*`, hostapd, wpa_supplicant, dnsmasq y dhcpcd, direcciones, rutas, reenvío, puentes `axwbr*`, las tablas de nftables `inet axross_wifi` y `bridge axross_wifi`, tomar tarjetas de NetworkManager, systemd-networkd o (con tu permiso) iwd y devolverlas).
- Tu perfil llega al asistente como texto; él lo comprueba de nuevo y construye el mismo plan que viste.

## Instalación

- De tu distribución: `hostapd`, `wpa_supplicant`, `dnsmasq`, `dhcpcd`, `nftables`, `iw`, systemd, polkit y D-Bus. Nada de esto se incluye; si falta algo, `profile check` y `up` indican el paquete.
- **AppArmor:** donde un perfil de AppArmor en modo obligatorio confina dnsmasq, debe permitir la carpeta de nuestras instancias (`/run/axross-wifi/** rw`). `dist/install.sh` lo configura, pero solo si el perfil está cargado (uno que desactivaste sigue desactivado). Sin esta regla dnsmasq falla al arrancar y la aplicación del cambio se revierte.
- Desde el código fuente: `cargo build --release`, luego `sudo dist/install.sh target/release`.
- El asistente arranca cuando el primer comando lo necesita y termina tras cinco minutos de inactividad si no hay nada en marcha.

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

### Límites conocidos de 0.1.0

- Probado solo con radios simuladas. Las tarjetas y controladores reales (sobre todo las memorias USB Wi-Fi) pueden comportarse de otra forma.
- No hay compilación para arm64.
- Al pasar del archivo a un paquete (o al quitar e instalar de nuevo) el arranque automático queda desactivado: ejecuta otra vez `axross-wifi autostart enable NAME`.
- Tras un fallo o reinicio del asistente, el perfil de arranque vuelve solo si era lo que estaba en marcha, como máximo 3 veces en 10 minutos (no tras `down`, `systemctl stop` u otro perfil).
- Ubuntu 22.04: el .deb no se instala allí (no existe el paquete dhcpcd-base); a partir de 24.04.
- Cualquier usuario local puede leer el estado y el registro del asistente (nombres de red y reglas, sin contraseñas).
- Los clientes de tus redes consultan el resolutor de nombres de tu equipo y pueden averiguar nombres que este conoce (VPN, /etc/hosts).
- `apt remove` y `dnf remove` conservan el perfil de arranque con sus contraseñas: `sudo rm -rf /var/lib/axross-wifi` (o `apt purge`).
- Si pierdes la red: `sudo axross-wifi down` (por SSH, `axross-wifi` necesita `sudo`) o `sudo systemctl stop axross-wifi-helper`; un reinicio lo deshace todo salvo el arranque automático (`sudo systemctl disable axross-wifi-autostart`).

## Radios, perfiles, redes

- `axross-wifi caps` muestra por radio lo que el núcleo comunica por nl80211: tipos de interfaz, combinaciones (cuántos puntos de acceso, estaciones y mallas funcionan a la vez), bandas, canales, cifrados, el dominio regulatorio y un veredicto por cada rol y modo de seguridad (sí, «probable» o no, siempre con el motivo). No necesita privilegios.
- Un perfil es `~/.config/axross-wifi/profiles/NAME.toml` (0600) y **no contiene secretos**, solo sus nombres. Los secretos están en el llavero de tu escritorio (Secret Service), si no en `~/.config/axross-wifi/secrets.toml` (0600); `AXW_SECRETS=file` o `keyring` lo elige explícitamente.
- Elige un radio por su **dirección MAC** (`--mac`): el nombre `phy2` cambia al volver a conectar la tarjeta.
- Roles: `ap`, `station`, `mesh`, `ibss`. Seguridad: `open` (con advertencia), `owe`, `owe-transition`, `wpa2`, `wpa3`, `wpa2-wpa3`, `wpa2-enterprise`, `wpa3-enterprise` y `wep` (**roto**, solo con `accept_broken_wep = true`).
- Contraseñas: WPA2 de 8 a 63 caracteres ASCII imprimibles, SAE de 8 a 128 sin `|`, contraseñas EAP de 8 a 128. Esto se comprueba antes de que arranque nada.
- Un uplink Enterprise sin `server_domain` acepta cualquier certificado de la CA: un punto de acceso falso con un certificado de la misma CA podría capturar tu contraseña; el plan lo advierte.

## Zonas y políticas: qué va adónde

- Las redes de una misma zona se alcanzan entre sí. **Entre zonas no pasa nada** salvo que una política lo permita: `allow`, `nat`, `internet` (NAT, pero nunca hacia direcciones privadas ni hacia la propia LAN del uplink: el patrón de invitados) o `deny`.
- Acceso al equipo por zona: `none` (solo DHCP, DNS e ICMP), `ssh` o `all`. Aislamiento de clientes dentro de un SSID: `isolate_clients = true`.
- El cortafuegos es **una** tabla de nftables, `inet axross_wifi`, reemplazada y eliminada de forma atómica. Por defecto deja pasar y solo descarta el tráfico que toca nuestras interfaces sin una política: Docker, las máquinas virtuales y tus propias reglas no se tocan. El equipo no acepta anuncios de router ni redirecciones de nuestras redes.
- Si **otro cortafuegos** (firewalld, ufw, la política FORWARD de Docker) descarta el tráfico reenviado o lo que nuestros clientes envían al equipo (sin DHCP, sin DNS), nuestro accept no puede anularlo. El plan nombra la cadena y da la orden exacta (`firewall-cmd …`, `ufw allow …`).
- En lugar de una subred propia, una red puede **unirse a la LAN cableada** (`--bridge br0` o `--bridge eth1`): sus clientes son entonces miembros de pleno derecho de esa LAN. Un puerto con direcciones (o con tu sesión SSH) se rechaza.

## Levantar un perfil: conservar o revertir

- `axross-wifi up lab` pregunta a polkit (tu contraseña) y levanta el perfil. Después pregunta: «¿Conservar estos cambios? Si no, todo vuelve al último estado confirmado en 30 s». «No» revierte al instante; sin respuesta revierte al agotarse el tiempo. Revertir afecta a **todo el cambio**: redes, programas, tarjetas tomadas, sysctl, rutas y el cortafuegos.
- **Tu propia conexión:** una tarjeta que lleva ahora mismo una conexión desde otro equipo (tu sesión SSH, también a través de una VPN sobre esa tarjeta) no se toma nunca, salvo que el radio diga `force_session_takeover = true`, y entonces solo con la pregunta de conservar. La tarjeta que lleva tu internet sigue siendo tuya, salvo `allow_uplink_takeover = true`. Con `--yes`, un cambio que toma una tarjeta así nunca se conserva al instante.
- Por SSH, en una consola simple o sin agente de polkit nadie puede pedir la contraseña: usa `sudo` (root tiene sus propios perfiles; `sudo axross-wifi down` no necesita ninguno).
- `axross-wifi down` lo detiene todo y devuelve las tarjetas. Si el asistente se cae, limpia al arrancar de nuevo según su diario.
- Sin inicio automático (`axross-wifi autostart enable NAME`) nada sobrevive a un reinicio.

## La interfaz gráfica

- Barra superior: perfil, Nuevo, Guardar, Eliminar (pregunta otra vez), **Aplicar**, Detener, el estado del asistente y la **lista de idiomas**.
- Pestañas: **Lienzo** (arrastra cables de un puerto a otro: red a radio, red a zona, zona a zona o uplink = una política), **Redes**, **Cortafuegos** (la matriz de × a, acceso al equipo, NAT66, el conjunto de reglas generado), **Radios** (con el sondeo de canales) y **Registro**.
- Bajo cada pestaña los hallazgos se actualizan en vivo. Con un cambio pendiente, un diálogo pregunta «¿Conservar estos cambios?» con **Conservar** y **Revertir ahora** y cuenta atrás con el reloj del asistente.
- Iniciada desde un terminal, la ventana pasa a segundo plano; `--foreground` (`-F`) la deja en el terminal.

## Privacidad y seguridad

- Sin telemetría y sin acceso propio a la red.
- Mínimo privilegio: la interfaz y la línea de órdenes se ejecutan como tú; el asistente se ejecuta como root, polkit pregunta primero, sigue una lista de acciones permitidas y valida cada parámetro.
- Los secretos nunca aparecen en una línea de órdenes, un entorno, una línea de registro ni un plan que imprimas. Los SSID, las identidades EAP y las contraseñas se escriben en hexadecimal.

## Idiomas

La ventana, la línea de órdenes (`--help` y cada mensaje) y los avisos de polkit hablan alemán, inglés, polaco y español. El orden: `--lang de|en|pl|es`, luego `AXROSS_LANG`, luego el idioma elegido en la ventana (`~/.config/axross-wifi/settings.json`), luego el idioma del sistema, si no alemán. Los SSID, los nombres de interfaz, las direcciones MAC, los códigos de país y lo que dicen hostapd, wpa_supplicant, nl80211 y el sistema se muestran tal cual. Lo que lee un programa (`--json`, el registro y el diario del asistente) sigue en inglés.

## Compilar y probar

```sh
cargo build --release
cargo test --workspace          # sin hardware, sin root
cargo clippy --workspace --all-targets -- -D warnings
```

La CI ejecuta además la puerta de la cadena de suministro, los escenarios de mac80211_hwsim, el camino D-Bus/polkit, la comprobación de las imágenes y la de los textos (`scripts/kit/check_catalogs.py`: los cuatro idiomas completos).
