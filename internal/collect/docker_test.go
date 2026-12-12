package collect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sitewatch/internal/report"
)

// Nachgestellte Ausgabe von "docker inspect --format" (Beispieldaten), eine Zeile je Container.
const inspectSample = `{"name":"/kunde-php-1","state":"running","exit":0,"started":"2026-12-10T10:00:00Z","finished":"0001-01-01T00:00:00Z","restarts":0,"policy":"unless-stopped","project":"kunde","service":"php","oneoff":"False","dir":"/appl/sites/kunde","health":{"Status":"healthy","Log":[{"Output":"ok\n"}]}}
{"name":"/kunde-cron-1","state":"running","exit":0,"started":"2026-12-10T10:00:00Z","finished":"0001-01-01T00:00:00Z","restarts":2,"policy":"unless-stopped","project":"kunde","service":"cron","oneoff":"False","dir":"/appl/sites/kunde","health":{"Status":"unhealthy","Log":[{"Output":"alt"},{"Output":"Prüfe\ndocker-proxy antwortet nicht\u001b\n\n"}]}}
{"name":"/kunde-php-run-1","state":"exited","exit":1,"started":"2026-12-10T10:00:00Z","finished":"2026-12-10T10:01:00Z","restarts":0,"policy":"no","project":"kunde","service":"php","oneoff":"True","dir":"/appl/sites/kunde","health":null}
{"name":"/backup","state":"exited","exit":0,"started":"2026-12-10T10:00:00Z","finished":"2026-12-10T10:01:00Z","restarts":0,"policy":"no","project":"","service":"","oneoff":"","dir":"","health":null}
`

// dockerStub schreibt ein Programm, das "ps" und "inspect" nachstellt und die Argumente mitschreibt.
func dockerStub(t *testing.T, ps, inspect string) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	for name, data := range map[string]string{"ps": ps, "inspect": inspect} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin = filepath.Join(dir, "docker")
	script := "#!/bin/sh\necho \"$1 $*\" >>" + argsFile + "\ncat " + dir + "/\"$1\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func containersOf(t *testing.T, cfg Config) (report.Report, map[string]report.Container) {
	t.Helper()
	cfg.SiteID, cfg.NoHostInfo, cfg.NoSMART, cfg.NoNginx, cfg.NoMariaDB = "kunde", true, true, true, true
	r, err := Collect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]report.Container{}
	if r.Containers != nil {
		for _, c := range *r.Containers {
			m[c.Name] = c
		}
	}
	return r, m
}

func TestCollectContainers(t *testing.T) {
	bin, args := dockerStub(t, "a\nb\nc\nd\n", inspectSample)
	_, m := containersOf(t, Config{Kind: "php", Path: t.TempDir(), PHP: "true", Docker: bin, Env: []string{"SITE_DIR=/appl/sites/kunde/"}})
	if len(m) != 3 { // ohne den Rest von "compose run"
		t.Fatalf("Container: %v", m)
	}
	cron := m["kunde-cron-1"]
	if cron.Output != "docker-proxy antwortet nicht" || cron.Health != "unhealthy" || cron.Restarts != 2 || cron.Service != "cron" || cron.Since == nil || cron.Site != "" {
		t.Errorf("cron: %+v", cron)
	}
	if p := m["kunde-php-1"]; p.Output != "" || p.Problem() != "" {
		t.Errorf("php: %+v", p)
	}
	got, _ := os.ReadFile(args)
	if !strings.Contains(string(got), "--filter label=com.docker.compose.project.working_dir=/appl/sites/kunde\n") {
		t.Errorf("Filter fehlt: %s", got)
	}

	// Host: alle Container, die der Sites markiert.
	_, m = containersOf(t, Config{Kind: "host", Docker: bin, SiteDirs: map[string]string{"/appl/sites/kunde": "kunde"}})
	if m["kunde-cron-1"].Site != "kunde" || m["backup"].Site != "" {
		t.Errorf("Zuordnung: %+v", m)
	}
}

func TestCollectContainersUnavailable(t *testing.T) {
	bin, _ := dockerStub(t, "", "")
	site := func(docker string) Config {
		return Config{Kind: "php", Path: t.TempDir(), PHP: "true", Docker: docker, Env: []string{"SITE_DIR=/x"}}
	}
	if r, _ := containersOf(t, site(bin)); r.Containers == nil || len(*r.Containers) != 0 {
		t.Errorf("keine Container = leere Liste: %v", r.Containers)
	}
	if r, _ := containersOf(t, site("false")); r.Containers != nil || !strings.Contains(strings.Join(r.Site.Problems, " "), "Container nicht ermittelbar") {
		t.Errorf("Docker nicht erreichbar: %v %v", r.Containers, r.Site.Problems)
	}
	// Ungültige Ausgabe landet nicht in der Meldung.
	bad, _ := dockerStub(t, "a\n", "GEHEIM kein JSON\n")
	if r, _ := containersOf(t, site(bad)); r.Containers != nil || strings.Contains(strings.Join(r.Site.Problems, " "), "GEHEIM") {
		t.Errorf("Ausgabe übernommen: %v", r.Site.Problems)
	}
}

// Die Vorlage darf weder alle Labels noch die Umgebung abfragen (Passwörter in backup.password).
func TestInspectFormatSelectsNoSecrets(t *testing.T) {
	// Der einzige erlaubte "{{json .}}" steht innerhalb von .State.Health.
	rest := strings.Replace(inspectFormat, "{{with .State.Health}}{{json .}}", "", 1)
	for _, bad := range []string{".Env", "{{json .}}", "{{json .Config}}", "{{json .Config.Labels}}", "{{json .State}}", ".Args", ".Mounts"} {
		if strings.Contains(rest, bad) {
			t.Errorf("Vorlage enthält %q", bad)
		}
	}
}
