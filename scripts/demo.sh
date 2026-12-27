#!/bin/bash
# Startet Sitewatch lokal und lässt Beispiel-Agenten gegen eine Demo-Umgebung laufen.
# Alle Namen, Domains und Zahlen sind Beispieldaten. composer ist durch einen Stub ersetzt.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
DEMO=${DEMO_DIR:-/tmp/sitewatch-demo}
PORT=${PORT:-8099}
rm -rf "$DEMO"; mkdir -p "$DEMO/sites" "$DEMO/bin"
go build -o "$DEMO/bin/" ./cmd/...

ago() { date -u -d "-$1 minutes" +%Y-%m-%dT%H:%M:%S.000000+00:00; }

mksite() { # id contao-version
  local d="$DEMO/sites/$1"; mkdir -p "$d/var/logs" "$d/.demo"
  cat > "$d/composer.lock" <<LOCK
{"packages":[{"name":"contao/core-bundle","version":"$2"},{"name":"contao/manager-bundle","version":"$2"},{"name":"symfony/http-kernel","version":"6.4.9"},{"name":"doctrine/dbal","version":"3.8.4"},{"name":"twig/twig","version":"3.10.3"}]}
LOCK
  mkdir -p "$d/vendor/bin"
  cat > "$d/vendor/bin/contao-console" <<'PHP'
<?php // DEMO-STUB: keine echte Contao-Konsole, liefert feste Beispielausgaben
if (in_array('contao:migrate', $argv)) {
    echo '{"type":"migration-pending","names":[],"hash":"demo"}', "\n", '{"type":"schema-pending","commands":[],"hash":"demo"}', "\n";
} else {
    echo " -----\n  age\n -----\n  120\n -----\n";
}
PHP
}

# eigene-seite-a: alles aktuell
mksite eigene-seite-a v5.7.1

# kunde-b: ein paar Updates, wenige Fehler
mksite kunde-b v5.7.1
cat > "$DEMO/sites/kunde-b/.demo/outdated.json" <<J
{"installed":[
 {"name":"doctrine/dbal","version":"3.8.4","latest":"3.9.3","latest-status":"semver-safe-update"},
 {"name":"twig/twig","version":"3.10.3","latest":"3.14.2","latest-status":"semver-safe-update"},
 {"name":"vendor/beispiel-erweiterung","version":"2.1.0","latest":"3.0.0","latest-status":"update-possible"}]}
J
echo "[$(ago 90)] request.ERROR: Database connection timed out {\"exception\":\"x\"} []" > "$DEMO/sites/kunde-b/var/logs/prod-demo.log"

# kunde-c: Sicherheitshinweis, viele Updates, viele Fehler
mksite kunde-c v5.3.9
cat > "$DEMO/sites/kunde-c/.demo/outdated.json" <<J
{"installed":[
 {"name":"symfony/http-kernel","version":"6.4.9","latest":"6.4.14","latest-status":"semver-safe-update"},
 {"name":"contao/core-bundle","version":"5.3.9","latest":"5.3.14","latest-status":"semver-safe-update"},
 {"name":"contao/manager-bundle","version":"5.3.9","latest":"5.3.14","latest-status":"semver-safe-update"},
 {"name":"doctrine/dbal","version":"3.8.4","latest":"3.9.3","latest-status":"semver-safe-update"},
 {"name":"vendor/beispiel-erweiterung","version":"2.1.0","latest":"3.0.0","latest-status":"update-possible"}]}
J
cat > "$DEMO/sites/kunde-c/.demo/audit.json" <<J
{"advisories":{"symfony/http-kernel":[{"advisoryId":"DEMO-1","packageName":"symfony/http-kernel","title":"Beispiel-Sicherheitshinweis (Demo)","cve":"CVE-0000-0000","link":"https://example.org/advisory"}]}}
J
{ for i in 5 12 25 40 70 95 130 180 240 300 400 500; do
    echo "[$(ago $i)] request.CRITICAL: Uncaught exception in Frontend module {\"exception\":\"x\"} []"; done
  echo "[$(ago 200)] app.ERROR: Cron job failed [] []"
} > "$DEMO/sites/kunde-c/var/logs/prod-demo.log"

# kunde-c: Access-Log eines Website-Stacks (<SITE_DIR>/logs) aus den Beispieldaten in testdata/
mkdir -p "$DEMO/sites/kunde-c/logs/nginx"
n=0
while IFS=$'\t' read -r count status request ua; do
  case $count in \#*) continue ;; esac
  for _ in $(seq "$count"); do
    n=$((n + 1))
    printf '{"time":"%s","remote_addr":"192.0.2.1","request":"%s","status":%s,"user_agent":"%s"}\n' "$(ago $((n % 600 + 1)))" "$request" "$status" "$ua"
  done
done < testdata/access-demo.tsv > "$DEMO/sites/kunde-c/logs/nginx/access.log"

# seite-f: reine PHP-Seite mit altem PHP (Stub)
mkdir -p "$DEMO/sites/seite-f"

fail() { echo "Demo abgebrochen: $*" >&2; exit 1; }

# -no-login: nur für die Demo, nie produktiv
"$DEMO/bin/sitewatch" serve -no-login -addr "127.0.0.1:$PORT" -data "$DEMO/data" > "$DEMO/sitewatch.log" 2>&1 &
PID=$!
echo $PID > "$DEMO/sitewatch.pid"
trap 'rc=$?; [ $rc -eq 0 ] || kill $PID 2>/dev/null || true' EXIT # bei Abbruch keinen Server zurücklassen
for _ in $(seq 1 50); do curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
kill -0 $PID 2>/dev/null || fail "Sitewatch läuft nicht (Port $PORT belegt?), siehe $DEMO/sitewatch.log"

# Je Demo-Site ein Server-Agent mit genau dieser Site (Beispieldaten); das Token steht einmalig auf der Antwortseite.
# Bewusst ohne URL: Sitewatch soll die erfundenen Domains nicht auf Erreichbarkeit prüfen.
register() { # id kind
  curl -fsS -d "id=$1" "http://127.0.0.1:$PORT/agents" | grep -o '"token": "[0-9a-f]\{64\}"' | grep -o '[0-9a-f]\{64\}' > "$DEMO/token-$1" \
    || fail "Agent $1 anlegen: kein Token erhalten (Port $PORT belegt? siehe $DEMO/sitewatch.log)"
  local code
  code=$(curl -fsS -o /dev/null -w '%{http_code}' -d count=1 -d "s0_id=$1" -d "s0_kind=$2" --data-urlencode "s0_path=$DEMO/sites/$1" \
    "http://127.0.0.1:$PORT/agents/$1") && [ "$code" = 303 ] || fail "Agent $1: Site speichern (HTTP $code)"
}
for s in eigene-seite-a kunde-b kunde-c kunde-h; do register "$s" contao; done
register seite-f php

run() { # id name kind url [weitere agent-flags]
  local id=$1 name=$2 kind=$3 url=$4 out; shift 4
  out=$("$DEMO/bin/agent" -once -site-id "$id" -name "$name" -kind "$kind" -url "$url" -path "$DEMO/sites/$id" \
    -sitewatch "http://127.0.0.1:$PORT" -token "$(cat "$DEMO/token-$id")" -composer "$ROOT/testdata/bin/composer" "$@" 2>&1) || fail "Agent $id: $out"
  echo "$out"
  # Der Agent endet auch bei abgelehntem Report mit Status 0, deshalb zählt die Erfolgsmeldung.
  [[ $out == *"Report gesendet ($id,"* ]] || fail "Report für $id nicht angenommen"
}
run eigene-seite-a "Eigene Seite A" contao https://seite-a.example
run kunde-b        "Kunde B"        contao https://kunde-b.example
# kunde-c über eine Konfigurationsdatei: nur so lässt sich SITE_DIR (Access-Log) setzen.
cat > "$DEMO/kunde-c.json" <<J
{"sitewatch":"http://127.0.0.1:$PORT","composer":"$ROOT/testdata/bin/composer","sites":[{"id":"kunde-c","name":"Kunde C","kind":"contao",
 "url":"https://kunde-c.example","path":"$DEMO/sites/kunde-c","env":{"SITE_DIR":"$DEMO/sites/kunde-c"},"host":true,"token":"$(cat "$DEMO/token-kunde-c")"}]}
J
chmod 600 "$DEMO/kunde-c.json" # enthält das Token
out=$("$DEMO/bin/agent" -once -config "$DEMO/kunde-c.json" 2>&1) || fail "Agent kunde-c: $out"
echo "$out"
[[ $out == *"Report gesendet (kunde-c,"* ]] || fail "Report für kunde-c nicht angenommen"
run seite-f        "Einfache PHP-Seite F" php https://seite-f.example -php "$ROOT/testdata/bin/php-8.1"
# kunde-h ist registriert, hat aber nie gemeldet

echo "Sitewatch: http://127.0.0.1:$PORT   (beenden: kill \$(cat $DEMO/sitewatch.pid))"
