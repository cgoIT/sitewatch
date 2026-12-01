# Betrieb

## Sichern und Umziehen

- **Datensicherung:** Alles liegt im Datenverzeichnis: `sitewatch.db` (SQLite), `signing.key` und `vapid.key`. Die Datenbank sichert man im
  laufenden Betrieb mit `sqlite3 sitewatch.db "VACUUM INTO '/ziel/sitewatch.db'"`; die beiden Schlüsseldateien (Rechte 0600) gehören in
  dieselbe Sicherung. Ohne `signing.key` müssten alle Agenten den neuen öffentlichen Schlüssel erhalten, ohne `vapid.key` müssten sich
  alle Push-Geräte neu anmelden.
- **Konfiguration exportieren:** Unter „Einstellungen“ → „Sicherung“ liefert „Konfiguration exportieren“ eine JSON-Datei mit den Agenten
  (samt Token-Hash), den Schwellwerten und den Einstellungen der Erreichbarkeitsprüfung, ohne Reports und ohne Signierschlüssel. Die Datei ist so schützenswert wie die Datenbank.
  Der Export hängt am Login der Oberfläche; mit `-no-login` (nur zum Entwickeln) ist er für alle erreichbar.
- **Umzug:** Auf dem neuen Server `signing.key` ins Datenverzeichnis legen (sonst lehnen die Agenten neue Konfigurationen ab) und die Datei
  einmalig einspielen: `sitewatch serve -data … -import sitewatch-2026-11-01.json`. Das geht nur in eine Installation ohne Agenten; eine
  fehlerhafte Datei wird vollständig abgelehnt. Die Token der Agenten bleiben gültig, eine Änderung an den Agenten ist nicht nötig.
  `-import` gehört nicht dauerhaft in `SITEWATCH_ARGS` (beim zweiten Start bricht `serve` ab). Beim Paket führt man den Befehl als
  Benutzer `sitewatch` aus, damit die Dateien ihm gehören. Push-Geräte stehen nicht im Export und müssen neu angemeldet werden.

## Sites in Docker-Containern

Der Agent läuft auf dem **Host**, nicht im Container. Das Webroot ist dort per Bind-Mount lesbar (`composer.lock`, `var/logs`),
ebenso das Backup-Verzeichnis. Nur `composer`, `php` und bei Bedarf `nginx` und `mariadb` müssen im Container laufen. Dafür gibt
es Wrapper-Skripte in [`scripts/docker/`](../scripts/docker):

| Skript | ersetzt | Compose-Service |
|---|---|---|
| `composer-in-docker`, `php-in-docker` | `composer`, `php` | `php` |
| `nginx-in-docker` | `nginx` | `nginx` |
| `mariadb-in-docker` | `mariadb` | `db` |

Das Paket `sitewatch-agent` installiert sie nach `/usr/share/sitewatch-agent/docker/`; eingetragen werden sie in der `bootstrap.json`
unter `composer`, `php`, `nginx` und `mariadb`. Beim Anlegen oder Erneuern eines Agenten im Dashboard kreuzt man an, welche Programme
in Docker laufen; die anderen werden direkt auf dem Host aufgerufen. Die Wrapper finden den Container über die Compose-Labels und brauchen `SITE_DIR`, den absoluten Pfad
des Site-Verzeichnisses mit der `compose.yml`; er steht je Site in der Agentenkonfiguration (`env`). Das Arbeitsverzeichnis der
Site wird in den Container abgebildet (erwartet: Webroot unter `<SITE_DIR>/webroot`, im Container `/var/www/html`). Die Wrapper sind bei den eigenen Sites erprobt, nicht allgemein getestet.

Hat eine Site keinen nginx oder keine Datenbank, ist das je Site einstellbar (`"nginx": false`, `"mariadb": false`); der Agent
meldet dann kein Problem. Was der Agent nicht ermitteln konnte, steht in der Detailansicht unter „Nicht ermittelt".
