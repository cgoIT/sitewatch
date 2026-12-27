# Überwachung

## Contao- und PHP-Sites

- Versionen von Contao, PHP, MariaDB und nginx, dazu das Ende der Herstellerunterstützung (endoflife.date)
- offene Composer-Updates und Sicherheitshinweise (`composer outdated/audit`), mit
  [Ausschlussregeln](../README.md#server-agent)
- letzte Fehler aus den Monolog-Logs (bekannte CSP-Meldungen aus Besucher-Browsern werden nur gezählt), offene Contao-Migrationen,
  letzter Contao-Cron-Lauf
- freier Speicherplatz, Alter des letzten Backups, Ablauf des TLS-Zertifikats, Wartungsmodus

Composer, Migrationen, Cron, Wartungsmodus und Monolog-Logs prüft der Agent nur bei Sites der Art `contao`. Was er nicht ermitteln
konnte, steht in der Detailansicht unter „Nicht ermittelt“.

### Logs und Zugriffe des Website-Stacks

Mit gesetztem `SITE_DIR` liest der Agent zusätzlich Fehler aus `logs/nginx/error.log`, `logs/php/error.log` und
`logs/php/fpm-error.log` (nur `error` und höher bzw. PHP Fatal/Parse error; die Sperrregel „access forbidden by rule“ zählt nicht)
sowie die Zugriffe der letzten 24 Stunden aus `logs/nginx/access.log` als Summen (Anfragen, 4xx, 5xx) und als Zugriffsanalyse
(siehe unten). IP-Adressen, User-Agents, Referrer, Query-Strings und Benutzerdaten verlassen den Server nicht.

Nicht gezählt werden Anfragen vom Server selbst und von Sitewatch und seinen Agenten (beim Update zuerst die Agenten
aktualisieren, ältere zählen Aufrufe von `Sitewatch/<Version>` mit). Eigene Monitore (z. B. Uptime Kuma) schließt man auf der
Agentenseite über ihren User-Agent aus (`ignore_user_agents`; ältere Agenten übergehen die Liste ohne Fehler und zählen weiter mit).

### Zugriffsanalyse (wer ruft was ab)

Die Detailseite verlinkt bei „Zugriffe“ die Unterseite mit Verteilung und Verlauf je Klasse, Top-Bots und Top-Pfaden.

- **Klassen:** Browser, Suchmaschine, KI-Training, KI-Abruf im Nutzerauftrag, KI-Suche, SEO-Bot, Monitoring, sonstiger Bot, unbekannt.
  Grundlage ist allein der User-Agent (Tabelle in `internal/collect/useragent.go`); er ist frei fälschbar.
- **Pfade:** Der Agent liest das Feld `request` (`"$request"` in nginx). Fehlt es im Logformat, steht das unter „Nicht ermittelt“.
  Er schneidet Query und Fragment ab, ersetzt E-Mail-Adressen, UUIDs, Hashes, lange Zahlen und Token durch Platzhalter, kürzt auf
  160 Zeichen und meldet einen Pfad erst ab 3 Aufrufen, je Klasse die 20 häufigsten. Namen in Pfaden (`/mitglied/max-muster`)
  erkennt keine Regel. Bei sehr vielen verschiedenen Pfaden sind die Zahlen Untergrenzen.
- **Statische Dateien** (CSS, JS, Bilder, Fonts) zählen mit, stehen aber nicht in den Top-Pfaden. Was nginx nicht loggt
  (`access_log off`), fehlt überall.
- **Speicherung:** je Verlaufspunkt die Zahlen je Klasse (jeweils das 24-Stunden-Fenster, nichts wird addiert), Pfade und Bots nur
  im letzten Stand und in den Tagesständen.
- **Update:** erst Sitewatch, dann die Agenten. Ein älteres Sitewatch nimmt die Reports an, verwirft die neuen Felder aber.

## Host-Einträge

Ein `host`-Eintrag hat eine eigene Detailseite und in der Übersicht eine eigene Tabelle. Der Agent erfasst rein lesend (Linux):

- **System:** Distribution, Kernel, Betriebszeit, Last, freier Arbeitsspeicher, Swap und ob ein Neustart aussteht (`/run/reboot-required`).
  Steht der Neustart länger aus als „Ausstehender Neustart: Warnung nach“ (Einstellungen, Standard 7 Tage), warnt Sitewatch.
- **Netzwerk:** aktive Schnittstellen mit Adressen und MAC, IPv4-Standardroute, DNS-Server. Docker-/veth-/Bridge-Schnittstellen und
  link-lokale Adressen blendet der Agent aus. Die Angaben liegen in der Datenbank von Sitewatch (hinter dem Login).
- **Betriebssystem-Updates:** `apt list --upgradable` (ohne Netzzugriff, aus den lokalen Paketlisten). Pakete, die apt wegen Phasing
  zurückstellt (laut `apt-get -s upgrade`), zählen nicht mit: ein Upgrade würde sie nicht einspielen. Sicherheitsupdates (Quelle mit
  `-security`) sind eine Warnung, normale Updates werden nur gezählt. Sind die Paketlisten älter als 3 Tage, steht ein Hinweis unter
  „Nicht ermittelt“, weil die Zahl dann zu niedrig sein kann. Ohne `apt` bleibt der Bereich leer.
- **Systemdienste:** `systemctl list-units --state=failed`; jede fehlgeschlagene Unit ist eine Warnung. Ohne systemd bleibt der Bereich leer.
- **Journal:** Kernel-Fehler der letzten 24 Stunden (`journalctl -k -p err`, gruppiert; zählen wie die Fehler einer Site) und die Zahl
  fehlgeschlagener SSH-Anmeldungen (`journalctl -t sshd -t sshd-session --grep …`, nur die Summe).

**Webshell-Link (nur `host`-Einträge):** Bietest du für einen Server eine Webshell im Browser an (z. B. über Pangolin), trägst du
im Dashboard unter „Agenten“ die „Webshell-URL“ der Site ein (nur `https`, ohne Zugangsdaten). Die Detailseite zeigt dann
„Shell öffnen“, der Link öffnet einen neuen Tab. Sitewatch ruft die Adresse nie auf und liefert sie nicht an den Agenten.
Anmeldung und zweiter Faktor sind Sache des Dienstes dahinter.

## Docker-Container

Der Agent liest den Zustand der Container allein aus Docker (`docker ps` und `docker inspect`, rein lesend). Die Site braucht weder
einen Endpunkt noch ein Skript, das funktioniert mit jedem Compose-Projekt.

- **Sites mit `SITE_DIR`:** alle Container (auch gestoppte), deren Label `com.docker.compose.project.working_dir` gleich `SITE_DIR` ist.
- **`host`-Einträge:** alle Container des Servers, also auch Backup, Forgejo oder Mailserver. Container, die zum `SITE_DIR` einer
  Site desselben Agenten gehören, zeigt der Host nur an (mit Link); bewertet werden sie bei der Site, damit nichts doppelt meldet.
- **Je Container:** Name, Compose-Projekt und -Service, Zustand, Health, Restart-Policy, Neustarts, Exit-Code, seit wann; bei
  `unhealthy` zusätzlich die letzte Zeile der letzten Healthcheck-Ausgabe (höchstens 200 Zeichen). Labels, Umgebungsvariablen und
  die übrige `inspect`-Ausgabe liest der Agent nicht. **Ein Healthcheck darf deshalb keine Passwörter ausgeben.**
  Reste von `docker compose run` zählen nicht.
- **Kritisch:** `unhealthy`, `restarting`, `dead`, mit Fehler beendet, mit Exit 0 beendet trotz Restart-Policy `always` oder
  `unless-stopped`, wiederholt gestiegene Neustarts, sowie keine Container mehr, obwohl zuvor welche gemeldet wurden.
  Nicht kritisch: `starting`, einmalige Container mit Exit 0, `paused`, `created`.
- **Kein Alarm beim Deploy:** Ein Befund zählt erst, wenn er über mehrere Meldungen mindestens 3 Minuten besteht (Einstellungen →
  „Docker-Container“). Beim Intervall von 5 Minuten ist das die zweite Meldung.
- **Docker nicht erreichbar:** Es wird nichts bewertet; die Site meldet ein Problem („Nicht ermittelt“, Warnung). Beim
  `host`-Eintrag gilt das nur, wenn `docker` installiert ist.

`docker` muss im `PATH` des Agenten liegen und der Agent auf den Docker-Socket zugreifen dürfen (die mitgelieferten systemd-Units
laufen als Root). Einzutragen ist nichts.

Grenzen: Verschwindet nur ein einzelner Container, während andere weiterlaufen, fällt das nicht auf. Zieht eine Site von Docker
weg, entfernt man `SITE_DIR`, sonst bleibt „Keine Container mehr gefunden“ stehen. Ein alter, mit Fehler beendeter Container hält
den Eintrag kritisch, bis man ihn entfernt (`docker rm`).

## SMART und RAID

Gilt für `host`-Einträge und Sites mit „Host-Infos“. Der Agent fragt die Platten über `smartctl` ab und liest Linux-Software-RAIDs
aus `/proc/mdstat`. Dafür gilt:

- `smartmontools` muss auf dem Server installiert sein (`apt install smartmontools`), und der Agent braucht Leserechte auf die
  Geräte. Die mitgelieferten systemd-Units laufen als Root, das genügt. Läuft er unter einem anderen Benutzer, meldet er
  „SMART nicht lesbar“.
- Liegt `smartctl` im `PATH` des Agenten, ist nichts einzutragen. Nur bei einem anderen Ort oder einem Wrapper-Skript trägt man den
  absoluten Pfad als `"smartctl": "/usr/sbin/smartctl"` ein, und zwar **lokal auf dem Server**, nicht im Dashboard: in der
  `bootstrap.json` (Betrieb mit Dashboard-Konfiguration) bzw. auf oberster Ebene der Datei für `-config` (siehe die Vorlagen unter
  `/usr/share/doc/sitewatch-agent/examples/`). Wie bei `composer` oder `php` bestimmt nur die lokale Datei, welches Programm der Agent
  startet; aus dem Dashboard kommen nur Daten.
- Auf VMs ohne echte Platten gibt es nichts abzufragen, und das fehlende `smartctl` würde als Problem gemeldet. Dort schaltet man die
  Abfrage je Site ab: im Dashboard unter „Agenten“ das Häkchen „keine SMART-Abfrage (VM)“, in einer lokalen Konfigurationsdatei
  `"smart": false` an der Site. Das RAID-Lesen bleibt aktiv und meldet nichts, wenn es keinen md-Verbund gibt.
- Bewertung: SMART „failed“ und ein degradierter oder inaktiver RAID-Verbund sind kritisch, defekte Sektoren und ein als defekt
  markiertes RAID-Mitglied sind eine Warnung. Hardware-RAID-Controller, ZFS und btrfs sind nicht abgedeckt.
- NVMe-Verschleiß: Aus dem SMART-Log von NVMe-Platten übernimmt der Agent „Percentage Used“ (kann über 100 % liegen),
  „Available Spare“ und das Schreibvolumen. Ab 80 % Verschleiß gibt es eine Warnung, ab 100 % ist die Platte kritisch („Tausch
  einplanen“); unter 50 % Reserve warnt Sitewatch ebenfalls. Die Schwellen stehen unter „Einstellungen“. Das Schreibvolumen wird
  nur angezeigt. Verschleiß lässt sich nicht zur Kenntnis nehmen, die Platte bleibt sichtbar. Bei ATA-Platten fehlen die Werte.
- Eine Platte mit stabil gebliebenen defekten Sektoren lässt sich auf der Detailseite „zur Kenntnis nehmen“: Sitewatch merkt sich den
  aktuellen Wert, der Host gilt dann wieder als OK und warnt erst, wenn der Wert steigt. „Zurücknehmen“ hebt das auf; SMART „failed“
  bleibt immer kritisch. Die Platte wird über ihre Seriennummer erkannt (Ersatz: Gerätename), das Merken greift daher erst mit dem
  Agent, der die Seriennummer meldet (bei der Umstellung warnt die Platte einmal neu). Die Kenntnisnahmen sind nicht Teil des
  Konfigurationsexports; nach einem Umzug muss man sie neu setzen.

Einzelne Platten hinter einem Hardware-RAID-Controller werden nur erfasst, wenn `smartctl --scan` sie liefert. Fehlt `smartctl`,
erscheint ein Problem („Teilweise keine Daten“). Defekte Sektoren, fehlende RAID-Platten, NVMe-Verschleiß und Schreibvolumen zeigt die
Detailseite als Kurven (bei verdichteten Punkten gilt das Maximum; sinkt der Schreibzähler, etwa nach einem Plattentausch, bleibt
der Tag leer).

## Schwellwerte

Im Dashboard unter **Einstellungen** ist jeder Wert einzeln änderbar, mit Prüfung auf Widersprüche und Knopf „zurücksetzen“. Die
Werte gelten sofort für Anzeige und Alarme; die Aufbewahrung greift bei der nächsten täglichen Bereinigung. Gespeichert werden nur
Abweichungen vom Standard.

| Wert | Standard |
|---|---|
| Keine Meldung seit (Server-Agent): kritisch | 15 Minuten |
| Keine Meldung seit (Contao-Bundle): kritisch | 180 Minuten |
| Befund an einem Docker-Container: kritisch, wenn er so lange besteht | 3 Minuten |
| Weckruf an die Seite (Contao-Bundle), wenn der Report älter ist als | 90 Minuten |
| Fehler in 24 Stunden: Warnung ab | 10 |
| Antworten mit 5xx in 24 Stunden: Warnung ab (Anzahl **und** Anteil) | 20 und 1 % |
| Support-Ende: Warnung, wenn näher als | 90 Tage |
| TLS-Zertifikat: Warnung, wenn es früher abläuft als | 14 Tage |
| Letztes Backup: Warnung, wenn älter als | 36 Stunden |
| Freier Speicher: Warnung / kritisch unter | 15 % / 5 % |
| NVMe-Verschleiß: Warnung / kritisch ab | 80 % / 100 % |
| NVMe-Reserve: Warnung unter | 50 % |
| Ausstehender Neustart: Warnung nach | 7 Tage |
| Contao-Cron: Warnung / kritisch, wenn älter als | 2 / 4 Stunden |
| Wartungsmodus an: Warnung / kritisch nach | 2 / 8 Stunden |
| Seite nicht erreichbar (kritisch) nach Fehlschlägen in Folge | 3 |
| Antwortzeit: Warnung ab | 2000 ms |
| Erreichbarkeit (30 Tage): markieren unter (nur Anzeige) | 99 % |
| Verlauf: jeder Messpunkt bis | 30 Tage |
| Verlauf: ein Punkt je 6 Stunden bis | 90 Tage |
| Verlauf: ein Punkt je Tag bis (danach gelöscht) | 365 Tage |
| Vollständige Tagesstände bis | 90 Tage |

Fest und nicht einstellbar: Sicherheitshinweise von composer, offene Migrationen und eine Site ohne jede Meldung sind kritisch;
offene Updates, Sicherheitsupdates des Betriebssystems, fehlgeschlagene systemd-Units und Probleme beim Sammeln sind eine Warnung.
Zu SMART und RAID siehe oben.

## Prüfungen von Sitewatch aus

Sitewatch ruft die Adressen aus der Agent-Konfiguration selbst auf, nie eine aus dem Report. Ohne https-Adresse passiert nichts.

### Weckruf und TLS-Prüfung für Contao-Bundles

Hat ein Contao-Bundle-Agent eine Seiten-URL (https), prüft Sitewatch alle sechs Stunden per TLS-Handshake das Ablaufdatum des Zertifikats
(es ergänzt den Report, der es nicht kennt) und ruft die Seite einmal auf, wenn der letzte Report älter ist als der Wert „Weckruf an die
Seite“ unter „Einstellungen“ (Standard 90 Minuten), höchstens alle 15 Minuten. Das weckt den Contao-Cron bei Seiten mit wenig Besuchern.
Der Aufruf ist ein einfaches GET ohne Daten; Weiterleitungen und Ziele in privaten Netzen werden nicht verfolgt.

### Favicons

Die Übersicht zeigt vor dem Namen einer Site ihr Favicon, sofern die Seite eins bereitstellt. Die Oberfläche lädt nie fremde Bilder
(CSP `img-src 'self'`, und der Browser würde die IP des Betrachters an die Kundenseite senden): Sitewatch holt das Symbol selbst, speichert
es in der Datenbank und liefert es unter `/sites/<id>/icon` hinter dem Login aus.

- **Quelle:** die https-Adresse aus der Agent-Konfiguration (nie aus dem Report). Gesucht wird in `<link rel="icon">` und
  `<link rel="shortcut icon">` der Startseite (die ersten 64 KB), danach unter `/favicon.ico`. `apple-touch-icon` zählt nicht.
- **Schranken:** wie beim Ping (nur https, 10 s, keine internen Ziele), mit einer Ausnahme: **Weiterleitungen sind erlaubt**, höchstens 3, nur
  nach https und nur innerhalb derselben Site (gleicher Host und Port, ein `www.` davor zählt nicht). Symbole auf einem anderen Host
  (z. B. einem CDN) werden nicht geholt.
- **Bild:** höchstens 128 KB. Das Format (PNG, ICO, GIF, JPEG) erkennt Sitewatch am Inhalt, nicht am Header der Fremdseite. SVG wird nicht
  übernommen, weil es Skripte enthalten kann. Die Auslieferung setzt `nosniff` und eine CSP mit `sandbox`.
- **Takt:** fällig ist es ohne Symbol sofort und danach alle 6 Stunden, mit Symbol alle 24 Stunden. Ändert sich die Adresse der Site, gilt das
  alte Symbol nicht mehr. Gibt es keins, bleibt die Zeile wie bisher. Es ist nichts einzustellen.
- Die Symbole stehen nicht im Export der Konfiguration; sie werden nach einem Import neu geholt.

### Erreichbarkeit (Ping-Modus)

Für jede Site mit https-Adresse in der Agent-Konfiguration (Server-Agent und Contao-Bundle) ruft Sitewatch die Seite standardmäßig alle
**3 Minuten** auf (wählbar: 1, 3, 5, 15 Minuten; abschaltbar je Site auf der Detailseite unter „Erreichbarkeit“). Gemessen wird die Zeit bis zu den
Antwort-Headern. Der Aufruf ist ein einfaches GET (Kennung `Sitewatch/<Version>`, wie auch Weckruf und Favicon-Abruf; der Agent meldet sich bei Sitewatch als
`Sitewatch-Agent/<Version>`) ohne Daten; Weiterleitungen werden nicht verfolgt, Ziele in
privaten Netzen und http-Adressen werden abgelehnt (wie beim Weckruf).

- **Erreichbar:** 2xx, 3xx, 401 und 403. **Nicht erreichbar:** übrige 4xx/5xx, Zeitüberschreitung, Verbindungsfehler.
- **In Wartung:** 503, wenn der letzte Report den Wartungsmodus meldet, sonst höchstens 15 Minuten lang (der Report kann hinterherhinken).
  Wartung löst keinen Alarm aus und zählt in der Erreichbarkeit nicht als Ausfall.
- **Kritisch** wird eine Site erst nach „Seite nicht erreichbar nach … Fehlschlägen in Folge“ (Standard 3, unter „Einstellungen“); die Alarm-Mail
  kommt über die vorhandene Alarmierung. **Warnung** bei einer Antwortzeit (Median der letzten 5 Prüfungen) über 2000 ms. Die Erreichbarkeit
  der letzten 30 Tage wird unter 99 % markiert (nur Anzeige).
- **Anzeige:** Spalte „Erreichbarkeit“ in der Sites-Übersicht (Prozent, Streifen je Tag über 30 Tage, Antwortzeit) und Karte auf der
  Detailseite (7/30/90 Tage, Ausfälle der letzten 7 Tage).
- **Aufbewahrung:** Einzelmessungen 7 Tage, danach eine Zeile je Tag (bis „Ein Punkt je Tag bis“, Standard 365 Tage). Grob 0,5 MB je Site
  und Jahr (Schätzung). Die Einstellungen je Site stehen im Export der Konfiguration, die Messwerte nicht.
- Fallen mindestens 3 Sites und 80 % der geprüften zugleich aus, zeigt die Übersicht den Hinweis, dass das Problem eher bei Sitewatch (Netz, DNS) liegt; Status und Alarme ändert das nicht.
- Sitewatch misst von einem Standort aus. Eine Störung bei Sitewatch selbst erzeugt Lücken (keine Messung, kein Ausfall), ein Netzproblem
  am Sitewatch-Server kann aber mehrere Sites zugleich als „nicht erreichbar“ zeigen.
