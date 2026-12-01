# Entwicklung

## Selbst bauen

Voraussetzung ist eine aktuelle Go-Version (siehe `go.mod`).

```sh
go vet ./... && go test ./...
scripts/build.sh                          # Agent und Dashboard für linux/amd64, linux/arm64, darwin/arm64 nach bin/ (+ SHA256SUMS)
TARGETS="linux/amd64" scripts/build.sh    # nur ein Ziel
VERSION=0.1.0 scripts/build-deb.sh        # .deb-Pakete (nutzt nfpm über `go run`)
scripts/build-apt.sh                      # signiertes apt-Repository (braucht apt-ftparchive und einen GPG-Schlüssel)
```

`sitewatch -version` und `sitewatch-agent -version` zeigen die Version (aus `git describe`; `dev` ohne Build-Skript).

## Lokal gegen eine echte Site testen

```sh
go build -o bin/ ./cmd/...
bin/sitewatch serve -addr 127.0.0.1:8080 -no-login     # nur lokal; für den Betrieb OIDC einrichten
```

Im Dashboard (http://127.0.0.1:8080/agents) einen **Server-Agenten** anlegen und in ihm die Site mit derselben ID eintragen (der Typ
„Contao-Bundle“ nimmt nur Reports des PHP-Bundles an). Das Token erscheint einmalig, nur sein Hash wird gespeichert. Dann in einem
zweiten Terminal:

```sh
bin/agent -site-id meine-site -name "Meine Site" -kind contao -url https://example.org \
  -path /var/www/meine-site -sitewatch http://127.0.0.1:8080 -token "TOKEN-AUS-DEM-DASHBOARD" -once
```

Mit `-dry-run` gibt der Agent den Report nur aus, ohne zu senden. `-spool <dir>` puffert Reports, wenn das Dashboard nicht erreichbar ist.
Ohne `-host=false` erfasst er in diesem Aufruf auch die Serverwerte (Speicherplatz, SMART usw.).

## Releases

[release-please](https://github.com/googleapis/release-please) sammelt die Commits auf `main` (Conventional Commits) in einem
Release-PR. Nach dem Merge hängt der Workflow die Binaries und `.deb`-Pakete an das GitHub-Release und veröffentlicht das apt-Repository
auf GitHub Pages. Dafür braucht das Repository das Secret `APT_GPG_PRIVATE_KEY`: ein privater RSA-Schlüssel ohne Passphrase (ed25519
lehnt Ubuntu 24.04 ab). Den apt-Teil kann man für ein vorhandenes Tag von Hand neu starten (Actions → apt-Repository).
