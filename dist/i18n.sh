# The texts of install.sh and uninstall.sh in de, en, pl and es (sourced by both).
# The language: AXROSS_LANG, LC_ALL, LC_MESSAGES, LANG; German when it is none of the four.
axw_lang=de
for v in "${AXROSS_LANG:-}" "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANG:-}"; do
  [ -n "$v" ] || continue
  case $v in de*) axw_lang=de ;; en*|C|C.*|POSIX) axw_lang=en ;; pl*) axw_lang=pl ;; es*) axw_lang=es ;; esac
  break
done

# msg KEY [ARG]: one line; %s in the text is ARG.
msg() {
  key=$1; arg=${2:-}
  case "$axw_lang:$key" in
    de:need_root) axw_t="Bitte als root ausführen (sudo)." ;;
    en:need_root) axw_t="Run this as root (sudo)." ;;
    pl:need_root) axw_t="Uruchom to jako root (sudo)." ;;
    es:need_root) axw_t="Ejecuta esto como root (sudo)." ;;
    de:linux) axw_t="axross-wifi-manager läuft nur unter Linux." ;;
    en:linux) axw_t="axross-wifi-manager runs on Linux only." ;;
    pl:linux) axw_t="axross-wifi-manager działa tylko w systemie Linux." ;;
    es:linux) axw_t="axross-wifi-manager solo funciona en Linux." ;;
    de:usage_install) axw_t="Aufruf: install.sh [--dry-run] [--yes] [BINDIR]" ;;
    en:usage_install) axw_t="Usage: install.sh [--dry-run] [--yes] [BINDIR]" ;;
    pl:usage_install) axw_t="Użycie: install.sh [--dry-run] [--yes] [BINDIR]" ;;
    es:usage_install) axw_t="Uso: install.sh [--dry-run] [--yes] [BINDIR]" ;;
    de:usage_uninstall) axw_t="Aufruf: uninstall.sh [--dry-run] [--yes] [--purge] [--ignore-cleanup-errors]" ;;
    en:usage_uninstall) axw_t="Usage: uninstall.sh [--dry-run] [--yes] [--purge] [--ignore-cleanup-errors]" ;;
    pl:usage_uninstall) axw_t="Użycie: uninstall.sh [--dry-run] [--yes] [--purge] [--ignore-cleanup-errors]" ;;
    es:usage_uninstall) axw_t="Uso: uninstall.sh [--dry-run] [--yes] [--purge] [--ignore-cleanup-errors]" ;;
    de:no_files) axw_t="Keine Programme gefunden in %s. Entpacke das Archiv ganz oder baue zuerst (cargo build --release)." ;;
    en:no_files) axw_t="No programs found in %s. Unpack the whole archive, or build first (cargo build --release)." ;;
    pl:no_files) axw_t="Nie znaleziono programów w %s. Rozpakuj całe archiwum albo najpierw zbuduj (cargo build --release)." ;;
    es:no_files) axw_t="No se encontraron programas en %s. Descomprime el archivo completo o compila primero (cargo build --release)." ;;
    de:refuse_owned) axw_t="Abbruch: %s gehört zu einem Paket deiner Distribution. Nutze deren Paketverwaltung." ;;
    en:refuse_owned) axw_t="Refused: %s belongs to a package of your distribution. Use its package manager." ;;
    pl:refuse_owned) axw_t="Odmowa: %s należy do pakietu twojej dystrybucji. Użyj jej menedżera pakietów." ;;
    es:refuse_owned) axw_t="Rechazado: %s pertenece a un paquete de tu distribución. Usa su gestor de paquetes." ;;
    de:refuse_foreign) axw_t="Abbruch: %s gibt es schon und stammt nicht von diesem Skript (oder wurde geändert). Es wird nicht überschrieben." ;;
    en:refuse_foreign) axw_t="Refused: %s exists already and is not from this script (or was changed). It will not be overwritten." ;;
    pl:refuse_foreign) axw_t="Odmowa: %s już istnieje i nie pochodzi z tego skryptu (albo został zmieniony). Nie zostanie nadpisany." ;;
    es:refuse_foreign) axw_t="Rechazado: %s ya existe y no es de este script (o fue modificado). No se sobrescribirá." ;;
    de:nothing_changed) axw_t="Es wurde nichts geändert." ;;
    en:nothing_changed) axw_t="Nothing was changed." ;;
    pl:nothing_changed) axw_t="Niczego nie zmieniono." ;;
    es:nothing_changed) axw_t="No se ha cambiado nada." ;;
    de:will_install) axw_t="Diese Dateien werden als root geschrieben:" ;;
    en:will_install) axw_t="These files will be written as root:" ;;
    pl:will_install) axw_t="Te pliki zostaną zapisane jako root:" ;;
    es:will_install) axw_t="Se escribirán estos archivos como root:" ;;
    de:also_install) axw_t="Außerdem: AppArmor-Regel für dnsmasq (nur wo dnsmasq eingeschränkt ist), systemd und D-Bus neu laden. Es wird nichts gestartet und kein Netzwerk angefasst." ;;
    en:also_install) axw_t="Also: an AppArmor rule for dnsmasq (only where dnsmasq is confined), reload systemd and D-Bus. Nothing is started and no network is touched." ;;
    pl:also_install) axw_t="Ponadto: reguła AppArmor dla dnsmasq (tylko gdy dnsmasq jest ograniczony), przeładowanie systemd i D-Bus. Nic nie jest uruchamiane i żadna sieć nie jest ruszana." ;;
    es:also_install) axw_t="Además: una regla de AppArmor para dnsmasq (solo donde dnsmasq está confinado) y recarga de systemd y D-Bus. No se inicia nada ni se toca ninguna red." ;;
    de:ask) axw_t="Fortfahren? [j/N] " ;;
    en:ask) axw_t="Continue? [y/N] " ;;
    pl:ask) axw_t="Kontynuować? [t/N] " ;;
    es:ask) axw_t="¿Continuar? [s/N] " ;;
    de:no_tty) axw_t="Keine Rückfrage möglich: mit --yes ausführen." ;;
    en:no_tty) axw_t="Cannot ask: run with --yes." ;;
    pl:no_tty) axw_t="Nie można zapytać: uruchom z --yes." ;;
    es:no_tty) axw_t="No se puede preguntar: ejecuta con --yes." ;;
    de:running) axw_t="Der Helfer läuft noch. Er wird nicht neu gestartet; die neue Version gilt nach: axross-wifi down && sudo systemctl restart axross-wifi-helper" ;;
    en:running) axw_t="The helper is running. It is not restarted; the new version applies after: axross-wifi down && sudo systemctl restart axross-wifi-helper" ;;
    pl:running) axw_t="Pomocnik działa. Nie jest restartowany; nowa wersja zacznie działać po: axross-wifi down && sudo systemctl restart axross-wifi-helper" ;;
    es:running) axw_t="El asistente está en marcha. No se reinicia; la nueva versión se aplica tras: axross-wifi down && sudo systemctl restart axross-wifi-helper" ;;
    de:installed) axw_t="Installiert. Der Helfer startet bei Bedarf. Deinstallieren: sudo %s" ;;
    en:installed) axw_t="Installed. The helper starts on demand. To uninstall: sudo %s" ;;
    pl:installed) axw_t="Zainstalowano. Pomocnik uruchamia się w razie potrzeby. Odinstalowanie: sudo %s" ;;
    es:installed) axw_t="Instalado. El asistente arranca cuando hace falta. Para desinstalar: sudo %s" ;;
    de:missing) axw_t="Diese Programme fehlen noch (bitte aus deiner Distribution installieren): %s" ;;
    en:missing) axw_t="These programs are still missing (install them from your distribution): %s" ;;
    pl:missing) axw_t="Brakuje jeszcze tych programów (zainstaluj je z dystrybucji): %s" ;;
    es:missing) axw_t="Aún faltan estos programas (instálalos desde tu distribución): %s" ;;
    de:failed) axw_t="Fehler bei %s. Was schon geschrieben ist, entfernt uninstall.sh." ;;
    en:failed) axw_t="Failed at %s. uninstall.sh removes what was already written." ;;
    pl:failed) axw_t="Błąd przy %s. uninstall.sh usuwa to, co już zapisano." ;;
    es:failed) axw_t="Error en %s. uninstall.sh elimina lo que ya se escribió." ;;
    de:no_manifest) axw_t="Dieses Skript hat hier nichts installiert. Wurde ein Paket (.deb/.rpm) verwendet, entferne es mit der Paketverwaltung." ;;
    en:no_manifest) axw_t="This script installed nothing here. If you used a package (.deb/.rpm), remove it with your package manager." ;;
    pl:no_manifest) axw_t="Ten skrypt niczego tu nie zainstalował. Jeśli użyto pakietu (.deb/.rpm), usuń go menedżerem pakietów." ;;
    es:no_manifest) axw_t="Este script no instaló nada aquí. Si usaste un paquete (.deb/.rpm), quítalo con tu gestor de paquetes." ;;
    de:will_remove) axw_t="Deine Netzwerke werden beendet (Karten gehen zurück ans System), der Autostart wird abgeschaltet und diese Dateien werden entfernt:" ;;
    en:will_remove) axw_t="Your networks are stopped (cards go back to the system), autostart is switched off and these files are removed:" ;;
    pl:will_remove) axw_t="Twoje sieci zostaną zatrzymane (karty wrócą do systemu), autostart wyłączony, a te pliki usunięte:" ;;
    es:will_remove) axw_t="Tus redes se detienen (las tarjetas vuelven al sistema), se desactiva el arranque automático y se eliminan estos archivos:" ;;
    de:stop_failed) axw_t="Der Helfer lässt sich nicht stoppen. Es wird nichts entfernt: journalctl -u axross-wifi-helper" ;;
    en:stop_failed) axw_t="The helper cannot be stopped. Nothing is removed: journalctl -u axross-wifi-helper" ;;
    pl:stop_failed) axw_t="Nie można zatrzymać pomocnika. Nic nie zostaje usunięte: journalctl -u axross-wifi-helper" ;;
    es:stop_failed) axw_t="No se puede detener el asistente. No se elimina nada: journalctl -u axross-wifi-helper" ;;
    de:cleanup_failed) axw_t="Das Aufräumen nach einem Absturz ist fehlgeschlagen. Es wird nichts entfernt (nach einem Neustart erneut versuchen, oder --ignore-cleanup-errors)." ;;
    en:cleanup_failed) axw_t="Cleaning up after a crash failed. Nothing is removed (try again after a reboot, or use --ignore-cleanup-errors)." ;;
    pl:cleanup_failed) axw_t="Sprzątanie po awarii się nie powiodło. Nic nie zostaje usunięte (spróbuj ponownie po restarcie albo użyj --ignore-cleanup-errors)." ;;
    es:cleanup_failed) axw_t="Falló la limpieza tras un fallo. No se elimina nada (vuelve a intentarlo tras reiniciar o usa --ignore-cleanup-errors)." ;;
    de:kept_changed) axw_t="Behalten, weil geändert: %s" ;;
    en:kept_changed) axw_t="Kept because it was changed: %s" ;;
    pl:kept_changed) axw_t="Zachowano, bo zmieniony: %s" ;;
    es:kept_changed) axw_t="Se conserva porque fue modificado: %s" ;;
    de:kept_state) axw_t="Behalten: %s (Autostart-Profil mit Passwörtern). Entfernen: uninstall.sh --purge oder sudo rm -rf %s" ;;
    en:kept_state) axw_t="Kept: %s (autostart profile with passwords). To remove: uninstall.sh --purge, or sudo rm -rf %s" ;;
    pl:kept_state) axw_t="Zachowano: %s (profil autostartu z hasłami). Usunięcie: uninstall.sh --purge albo sudo rm -rf %s" ;;
    es:kept_state) axw_t="Se conserva: %s (perfil de arranque con contraseñas). Para borrarlo: uninstall.sh --purge o sudo rm -rf %s" ;;
    de:user_files) axw_t="Deine Profile in ~/.config/axross-wifi und die Passwörter im Schlüsselbund bleiben." ;;
    en:user_files) axw_t="Your profiles in ~/.config/axross-wifi and the passwords in your keyring stay." ;;
    pl:user_files) axw_t="Twoje profile w ~/.config/axross-wifi i hasła w pęku kluczy zostają." ;;
    es:user_files) axw_t="Tus perfiles en ~/.config/axross-wifi y las contraseñas del llavero se conservan." ;;
    de:removed) axw_t="Deinstalliert." ;;
    en:removed) axw_t="Uninstalled." ;;
    pl:removed) axw_t="Odinstalowano." ;;
    es:removed) axw_t="Desinstalado." ;;
    de:aa_no_override) axw_t="AppArmor: %s hat keine lokale Ergänzung; trage die Regeln von apparmor.rules selbst ein, sonst kann dnsmasq unsere Netzwerke nicht bedienen." ;;
    en:aa_no_override) axw_t="AppArmor: %s has no local override; add the rules of apparmor.rules by hand, else dnsmasq cannot serve our networks." ;;
    pl:aa_no_override) axw_t="AppArmor: %s nie ma lokalnego uzupełnienia; dodaj reguły z apparmor.rules ręcznie, inaczej dnsmasq nie obsłuży naszych sieci." ;;
    es:aa_no_override) axw_t="AppArmor: %s no tiene anulación local; añade a mano las reglas de apparmor.rules, o dnsmasq no podrá servir nuestras redes." ;;
    de:autostart_off) axw_t="Der Autostart ist aus, das gespeicherte Profil bleibt. Wieder einschalten: axross-wifi autostart enable NAME" ;;
    de:aa_reload) axw_t="AppArmor: lade das Profil von dnsmasq selbst neu: apparmor_parser -r %s" ;;
    en:autostart_off) axw_t="Autostart is off, the stored profile is kept. To switch it on again: axross-wifi autostart enable NAME" ;;
    en:aa_reload) axw_t="AppArmor: reload the profile of dnsmasq yourself: apparmor_parser -r %s" ;;
    pl:autostart_off) axw_t="Autostart jest wyłączony, zapisany profil zostaje. Aby włączyć ponownie: axross-wifi autostart enable NAME" ;;
    pl:aa_reload) axw_t="AppArmor: przeładuj profil dnsmasq samodzielnie: apparmor_parser -r %s" ;;
    es:autostart_off) axw_t="El arranque automático está desactivado; el perfil guardado se conserva. Para activarlo: axross-wifi autostart enable NAME" ;;
    es:aa_reload) axw_t="AppArmor: recarga tú el perfil de dnsmasq: apparmor_parser -r %s" ;;
    de:aa_failed) axw_t="AppArmor: das Profil von dnsmasq ließ sich mit unseren Regeln nicht laden; unsere Zeile wurde wieder entfernt: %s" ;;
    en:aa_failed) axw_t="AppArmor: the profile of dnsmasq did not load with our rules; our line was taken out again: %s" ;;
    pl:aa_failed) axw_t="AppArmor: profil dnsmasq nie załadował się z naszymi regułami; nasz wiersz usunięto: %s" ;;
    es:aa_failed) axw_t="AppArmor: el perfil de dnsmasq no se cargó con nuestras reglas; se ha quitado nuestra línea: %s" ;;
    *) axw_t="$key" ;;
  esac
  case $axw_t in
    *%s*) # every %s is the same argument
      out=
      while :; do
        case $axw_t in *%s*) out=$out${axw_t%%"%s"*}$arg; axw_t=${axw_t#*"%s"} ;; *) break ;; esac
      done
      printf '%s\n' "$out$axw_t" ;;
    *) printf '%s\n' "$axw_t" ;;
  esac
}
