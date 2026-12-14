# Aufträge

Ohne Freigabe auf dem Server fragt der Agent nie nach Aufträgen. Zum Einschalten in der `bootstrap.json` eine Liste
`"actions": [...]` eintragen (Beispiel mit allen Namen: `sitewatch-agent.bootstrap.example.json` unter `/usr/share/doc/sitewatch-agent/examples/`). Sie ist die lokale Obergrenze:
Ein kompromittiertes Dashboard kann nie mehr auslösen. Auf der Agentenseite wählst du dann je Site, welche davon gelten
(Standard: keine). Ausgelöst wird im Dashboard unter **Aufträge** mit Freigabe (nur mit Login); Aufträge sind signiert und 10 Minuten
gültig. Hinter dem Reverse-Proxy muss `/api/v1/agent/jobs` erreichbar sein.

Die Seite **Aufträge** führt in zwei Schritten: erst die Site, dann die Aktion. **Contao-Update für alle Sites** gibt das Update für
alle angehakten Contao-Sites auf einmal frei (Bestätigung durch Eintippen von `update`). Ein Agent führt seine Aufträge nacheinander
aus; deshalb gilt hier jeder weitere Auftrag desselben Agenten um das Zeitlimit der davor wartenden länger (25 Minuten je Update).
Ein fehlgeschlagenes Update hält die übrigen nicht auf.

Alle Aktionsnamen und ihre Freigabestufen stehen in der [README](../README.md#aufträge-optional).

`site-*` und `db-*` gelten für Contao- und PHP-Sites, `contao-*` und `maintenance-*` nur für Contao. Updates und das Journal lassen
sich auch direkt auf der Detailseite auslösen, ebenso der Neustart. Für `host`-Einträge gibt es:

- `apt-update`: `apt-get update`.
- `apt-upgrade`: `apt-get -y --with-new-pkgs upgrade` ohne Rückfragen, geänderte Konfigurationsdateien bleiben erhalten. Läuft als
  root, also lokal nur freischalten, wo es gebraucht wird. Der Befehl läuft über `systemd-run` als eigene Unit, damit ein Update des
  Agenten dpkg nicht unterbricht, und deshalb auch nach einem Abbruch in Sitewatch zu Ende. Startet das Update den Agenten neu, endet
  der Auftrag in Sitewatch als „Agent meldet sich nicht mehr“, obwohl apt durchläuft.
- `reboot`: `shutdown -r +1`. Der Server startet nach einer Minute neu, damit der Auftrag noch als erfolgreich gemeldet wird;
  abbrechen lässt sich das nur auf dem Server mit `shutdown -c`.
- `journal-unit`: `journalctl -n 200 -u <unit>`, die einzige Aktion mit einer Angabe. Sitewatch bietet nur Units an, die der letzte
  Report als fehlgeschlagen nennt, und der Agent führt sie nur aus, wenn `systemctl is-failed` das bestätigt.

Die Site- und DB-Aktionen sowie die Contao-Aktionen ohne Wartungsmodus rufen `<SITE_DIR>/bin/site <befehl>` auf (das Werkzeug des
Website-Stacks); der Wartungsmodus nutzt die Contao-Konsole. Es gibt keine freie Shell. `bin/site` läuft als Benutzer des Agenten
(meist root) und darf deshalb nicht vom Web-Benutzer beschreibbar sein. Braucht das Werkzeug die Variable `WEBSITES_APP_BIN_DIR`,
setzt man sie in der systemd-Unit des Agenten (Zeile in der mitgelieferten Unit auskommentiert).
