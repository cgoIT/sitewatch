# Sitewatch

Überwachung und Wartung von Contao- und PHP-Webseiten auf eigenen Servern.

Auf jedem Server läuft ein kleiner **Agent**. Er sammelt Zustandsdaten und schickt sie **ausgehend per HTTPS** an das
**Dashboard**. Auf den Zielservern wird kein Port geöffnet. Beides sind Go-Programme (`sitewatch` und `sitewatch-agent`);
das Dashboard rendert seine Oberfläche auf dem Server und speichert in SQLite.

## Funktionen

- **Contao und PHP:** Versionen und Support-Ende, offene Updates und Sicherheitshinweise, Fehler aus den Logs, Migrationen, Cron, Backups, Wartungsmodus
- **Server:** Speicherplatz, SMART und Software-RAID, Betriebssystem-Updates, fehlgeschlagene Dienste, Journal
- **Von außen:** Erreichbarkeit und Antwortzeit, TLS-Ablauf, Favicons
- **Bewertung** OK / Warnung / Kritisch mit Verlauf und Trends, Vergleichsseiten „Versionen“ und „Parameter“
- **Alarme** per E-Mail und Web-Push, samt Entwarnung
- **Aufträge** aus einer festen Liste, mit Freigabe im Dashboard und Live-Ausgabe

## Dokumentation

| Datei | Inhalt |
|---|---|
| [Überwachung](docs/ueberwachung.md) | was geprüft und wie bewertet wird, Schwellwerte, Prüfungen von außen |
| [Aufträge](docs/auftraege.md) | Freigabe, Aktionen, Voraussetzungen |
| [Betrieb](docs/betrieb.md) | Sicherung, Umzug, Sites in Docker |
| [Entwicklung](docs/entwicklung.md) | Bauen, lokal testen, Releases |

## Installation (Debian/Ubuntu, amd64 und arm64)

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://cgoit.github.io/sitewatch/key.asc -o /etc/apt/keyrings/sitewatch.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/sitewatch.asc] https://cgoit.github.io/sitewatch stable main" | sudo tee /etc/apt/sources.list.d/sitewatch.list
sudo apt update
sudo apt install sitewatch-agent    # auf den Servern mit Sites
sudo apt install sitewatch          # auf dem Server des Dashboards
```

Die Pakete legen Binary und systemd-Unit an (beim Dashboard auch den Benutzer `sitewatch`), **starten aber nichts**.
Updates kommen mit `apt upgrade`; die Konfiguration bleibt unangetastet. Die `.deb`-Dateien hängen außerdem an jedem
GitHub-Release.

**Reihenfolge bei Updates:** erst die Binaries austauschen (Dashboard und Agenten), dann neue Konfigurationsfelder
eintragen. Der Agent lehnt unbekannte Schlüssel in seinen lokalen Dateien ab. Dashboard und Agenten sollten dieselbe Version haben.

Ohne apt: die Binaries vom GitHub-Release laden (mit `SHA256SUMS`) oder [selbst bauen](docs/entwicklung.md#selbst-bauen), nach `/usr/bin/sitewatch`
bzw. `/usr/bin/sitewatch-agent` kopieren und die Units aus `scripts/systemd/` von Hand einrichten.

## Dashboard einrichten

`/etc/sitewatch/sitewatch.env` ausfüllen (die Vorlage liegt schon dort):

```sh
SITEWATCH_ARGS=-public-url https://sitewatch.example -allow-group sitewatch -trusted-proxy 127.0.0.1
SITEWATCH_OIDC_ISSUER=https://auth.example/application/o/sitewatch/
SITEWATCH_OIDC_CLIENT_ID=...
SITEWATCH_OIDC_CLIENT_SECRET=...
SITEWATCH_OIDC_REDIRECT_URL=https://sitewatch.example/callback
SITEWATCH_SESSION_KEY=...        # openssl rand -hex 32; fest halten, sonst verfallen alle Sitzungen
```

Dann `systemctl enable --now sitewatch`. Der Dienst lauscht auf `127.0.0.1:8080`; davor gehört ein Reverse-Proxy mit TLS
(bei nginx für `/jobs/*/stream` das Puffern ausschalten und `proxy_read_timeout` über 30 s setzen).

- **Login:** OIDC (getestet mit Authentik). Zugriff über `-allow-group`, `-allow-email` oder `-allow-sub`. Ohne Login-Konfiguration
  startet `serve` nicht; nur zum Entwickeln gibt es `-no-login` (dann ohne Aufträge). Ohne Login erreichbar sind nur die Agent-API
  unter `/api/` (mit Token), `/healthz`, die Login-Routen sowie Manifest, Icons und Skripte der installierbaren Web-App.
  Die Sitzung läuft 30 Tage, verlängert sich bei Nutzung und endet spätestens 90 Tage nach dem Login.
  `-trusted-proxy` ist die IP/das Netz des Proxys, sonst teilen sich alle Clients dessen IP und damit ein Rate-Limit.
- **Push-Nachrichten:** Unter „Einstellungen“ das Gerät aktivieren (iPhone: Sitewatch zuerst über „Teilen → Zum Home-Bildschirm“ installieren und von dort öffnen). Alarme kommen dann zusätzlich zur E-Mail als Web-Push (höchstens 20 Geräte). `-public-url` (https) dient als Kontaktadresse für den Push-Dienst; der Schlüssel liegt in `<data>/vapid.key`.
- **Alarm per E-Mail:** `-alert-to`, `-alert-from`, `-alert-smtp`; Zugang über `SITEWATCH_SMTP_USER` und `SITEWATCH_SMTP_PASSWORD`.
  Mit gesetztem `-alert-to` erscheint in der Fußzeile der Knopf „Testmail senden"; ohne Oberfläche geht es mit
  `sitewatch alert-test -alert-to … -alert-from … -alert-smtp …` (Zugang wieder über die beiden Umgebungsvariablen).
  SMTP nutzt STARTTLS, wenn angeboten; Port 465 (implizites TLS) geht nicht. Ohne `-alert-to` gehen Alarme nur per Push raus.

Schwellwerte pflegt man im Dashboard unter **Einstellungen** (siehe [Schwellwerte](docs/ueberwachung.md#schwellwerte)). Support-Enden
holt das Dashboard täglich von endoflife.date (`-eol=false` schaltet das aus). Die Daten liegen in `/var/lib/sitewatch` und gehören
in die [Sicherung](docs/betrieb.md#sichern-und-umziehen).

## Agenten einrichten

Es gibt den **Server-Agenten** und das **Contao-Bundle**. Beim Anlegen im Dashboard wählst du den Typ.

### Server-Agent

Im Dashboard unter **Agenten** einen Agenten anlegen (einer je Server). Das Token erscheint **einmalig**, zusammen mit dem
Block für die lokale Datei. Dort legst du auch die Sites fest (Art, URL, Pfade, Backup-Verzeichnis, `ignore_updates`,
„keinen nginx“, „keine Datenbank“, `SITE_DIR`).

Auf dem Server `/etc/sitewatch-agent/bootstrap.json` anlegen (`chmod 600`; Vorlagen unter
`/usr/share/doc/sitewatch-agent/examples/`):

```json
{
  "sitewatch": "https://sitewatch.example",
  "agent": "server1",
  "token": "TOKEN-DES-AGENTEN",
  "public_key": "AUSGABE-VON-sitewatch-pubkey",
  "state": "/var/lib/sitewatch-agent",
  "roots": ["/appl"],
  "composer": "/usr/share/sitewatch-agent/docker/composer-in-docker",
  "php": "/usr/share/sitewatch-agent/docker/php-in-docker"
}
```

Dann `systemctl enable --now sitewatch-agent`. Der Agent holt vor jedem Lauf die Konfiguration (Sites, Intervall) signiert vom
Dashboard; den öffentlichen Schlüssel zeigt `sitewatch pubkey -data /var/lib/sitewatch`. Programme (`composer`, `php`, `nginx`,
`mariadb`, `smartctl`), Token und `roots` bleiben lokal, aus dem Dashboard kommen nur Daten. Fällt das Dashboard aus, arbeitet der Agent
mit der zuletzt geprüften Konfiguration weiter, bis sie abläuft (30 Tage nach der Ausstellung).

Laufen `composer` oder `php` in Containern, siehe [Sites in Docker](docs/betrieb.md#sites-in-docker-containern). Das Beispiel oben nutzt
die Docker-Wrapper; ohne Docker lässt man beide Zeilen weg.

**Art einer Site (`kind`):** `contao` (Contao-Konsole, Migrationen, Cron), `php` (sonstige PHP-Site) und `host` (nur
Servermesswerte, siehe [Host-Einträge](docs/ueberwachung.md#host-einträge); erscheint als eigener Eintrag).

**Updates ausschließen:** `"ignore_updates": ["contao/*:6.*", "vendor/paket"]` je Site. Eine Regel ist `paket-glob` (jedes Update)
oder `paket-glob:versions-glob`. Treffer bleiben sichtbar („ausgeschlossen"), zählen aber nicht als offenes Update.

### Contao-Bundle

Für Hosting ohne eigene Programme (z. B. Shared Hosting). Für das Bundle gibst du Site-ID, Anzeigename und URL an und bekommst statt der
`bootstrap.json` den Block für die `config/config.yaml` mit Token (das Bundle `cgoit/contao-sitewatch-bundle` muss
installiert sein). Es meldet stündlich über den Contao-Cron, ohne Konfiguration abzurufen und ohne Aufträge. Updates,
Sicherheitshinweise, Migrationen, Backups, TLS und Serverwerte prüft es nicht (Anzeige „–“; das Zertifikat prüft Sitewatch
selbst, siehe [Weckruf und TLS-Prüfung](docs/ueberwachung.md#weckruf-und-tls-prüfung-für-contao-bundles)). Für „keine Meldung“ gilt
der Wert „Keine Meldung seit (Contao-Bundle)“ unter Einstellungen (Standard 180 Minuten) statt dem für Server-Agenten.

### Server-Agent mit lokaler Konfiguration

Für Server, die ohne Dashboard-Konfiguration laufen sollen, gibt es `sitewatch-agent -config datei.json`
(Vorlage und Unit unter `/usr/share/doc/sitewatch-agent/examples/`). Sites und Intervall (Standard 5 Minuten) stehen dann lokal. Jede
Site braucht ein eigenes Token, im Dashboard also je Site einen Server-Agenten, in dem diese Site eingetragen ist. Aufträge gibt es
in dieser Betriebsart nicht.

## Aufträge (optional)

Ohne Freigabe auf dem Server (`"actions"` in der `bootstrap.json`) fragt der Agent nie nach Aufträgen. Einrichtung und Details:
[Aufträge](docs/auftraege.md).

| Stufe | Aktionen |
|---|---|
| Anzeigen (ein Klick) | `site-status`, `site-doctor`, `site-validate-config`, `contao-snapshot-list`, `db-list`, `apt-update`, `journal-unit` |
| Ändern (Bestätigungsseite) | `contao-cache-refresh`, `contao-filesync`, `contao-snapshot`, `db-snapshot`, `site-restart`, `maintenance-off` |
| Site-ID abtippen | `maintenance-on`, `contao-update`, `apt-upgrade`, `reboot` |

## Schnell ausprobieren (Demo)

```sh
./scripts/demo.sh          # baut, startet das Dashboard auf :8099 und lässt Demo-Agenten laufen
# Browser: http://127.0.0.1:8099
kill $(cat /tmp/sitewatch-demo/sitewatch.pid)
```

Die Demo startet ohne Login (`-no-login`) und nutzt Beispieldaten aus `testdata/` sowie einen **composer-Stub**. Nichts davon sind
echte Zahlen.

## Lizenz

GNU Affero General Public License, Version 3 (AGPL-3.0, siehe [`LICENSE`](LICENSE)). Wer Sitewatch verändert und als Dienst im Netz
anbietet, muss den geänderten Quelltext den Nutzern dieses Dienstes zugänglich machen. Schwachstellen bitte wie in
[`SECURITY.md`](SECURITY.md) melden.
