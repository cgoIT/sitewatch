package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"sitewatch/internal/report"
)

const composeDirLabel = "com.docker.compose.project.working_dir"

// inspectFormat nennt jedes gelesene Feld einzeln. So gelangen Labels (bis auf die vier von Compose), Umgebung und der Rest
// von „docker inspect“ gar nicht erst in den Agenten: dort können Passwörter stehen.
const inspectFormat = `{"name":{{json .Name}},"state":{{json .State.Status}},"exit":{{json .State.ExitCode}},` +
	`"started":{{json .State.StartedAt}},"finished":{{json .State.FinishedAt}},"restarts":{{json .RestartCount}},` +
	`"policy":{{json .HostConfig.RestartPolicy.Name}},` +
	`"project":{{json (index .Config.Labels "com.docker.compose.project")}},` +
	`"service":{{json (index .Config.Labels "com.docker.compose.service")}},` +
	`"oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},` +
	`"dir":{{json (index .Config.Labels "` + composeDirLabel + `")}},` +
	`"health":{{with .State.Health}}{{json .}}{{else}}null{{end}}}`

// collectContainers liest den Zustand der Container: beim Host-Eintrag alle, sonst die des Compose-Projekts in SITE_DIR.
// Lesend (nur "ps" und "inspect"). Lässt sich nichts ermitteln, bleibt r.Containers nil.
func collectContainers(ctx context.Context, cfg Config, r *report.Report, siteDir string, problem func(string, ...any)) {
	host := cfg.Kind == "host"
	bin := cfg.Docker
	if bin == "" {
		p, err := exec.LookPath("docker")
		if err != nil {
			if !host { // ein Server ohne Docker ist kein Problem, eine Site mit SITE_DIR ohne Docker schon
				problem("Container nicht ermittelbar: docker nicht gefunden")
			}
			return
		}
		bin = p
	}
	if host {
		siteDir = ""
	}
	list, err := listContainers(ctx, cfg, bin, siteDir)
	if err != nil { // ein Container kann zwischen "ps" und "inspect" verschwinden (Deploy): einmal neu versuchen
		list, err = listContainers(ctx, cfg, bin, siteDir)
	}
	if err != nil {
		problem("Container nicht ermittelbar: %v", err)
		return
	}
	// Befunde nach vorn, damit beim Kürzen nichts Kaputtes wegfällt.
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if (a.Problem() != "") != (b.Problem() != "") {
			return a.Problem() != ""
		}
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		return a.Name < b.Name
	})
	if len(list) > report.MaxContainers {
		problem("%d Container, gemeldet werden nur %d", len(list), report.MaxContainers)
		list = list[:report.MaxContainers]
	}
	r.Containers = &list
}

// listContainers fragt Docker. Fehlermeldungen enthalten nie die Ausgabe von "inspect".
func listContainers(ctx context.Context, cfg Config, bin, siteDir string) ([]report.Container, error) {
	args := []string{"ps", "-aq", "--no-trunc"}
	if siteDir != "" {
		args = append(args, "--filter", "label="+composeDirLabel+"="+filepath.Clean(siteDir))
	}
	out, stderr, code, err := runEnv(ctx, cfg.Env, cfg.Path, bin, args...)
	if err != nil {
		return nil, fmt.Errorf("docker nicht ausführbar: %v", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("docker ps fehlgeschlagen (Exit %d): %s", code, firstLine(stderr))
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return []report.Container{}, nil
	}
	out, _, code, err = runEnv(ctx, cfg.Env, cfg.Path, bin, append([]string{"inspect", "--type", "container", "--format", inspectFormat}, ids...)...)
	if err != nil || code != 0 {
		return nil, fmt.Errorf("docker inspect fehlgeschlagen (Exit %d)", code)
	}
	return parseInspect(out, cfg.SiteDirs)
}

// parseInspect liest eine JSON-Zeile je Container (inspectFormat). siteDirs ordnet Container des Hosts ihrer Site zu.
func parseInspect(out string, siteDirs map[string]string) ([]report.Container, error) {
	list := []report.Container{}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var d struct {
			Name, State, Policy, Project, Service, Oneoff, Dir string
			Exit, Restarts                                     int
			Started, Finished                                  time.Time
			Health                                             *struct {
				Status string
				Log    []struct{ Output string }
			}
		}
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			return nil, errors.New("docker inspect: unerwartete Ausgabe") // ohne Inhalt
		}
		if strings.EqualFold(d.Oneoff, "true") { // Reste von "docker compose run" sind kein Dienst
			continue
		}
		c := report.Container{
			Name: clip(strings.TrimPrefix(d.Name, "/"), 256), Project: clip(d.Project, 256), Service: clip(d.Service, 256),
			State: d.State, RestartPolicy: d.Policy, Restarts: d.Restarts, ExitCode: d.Exit,
		}
		since := d.Finished
		if d.State == "running" || d.State == "paused" {
			since = d.Started
		}
		if since.Year() > 1 { // Docker meldet "nie" als 0001-01-01
			c.Since = &since
		}
		if h := d.Health; h != nil {
			c.Health = h.Status
			if h.Status == "unhealthy" && len(h.Log) > 0 {
				c.Output = lastLine(h.Log[len(h.Log)-1].Output)
			}
		}
		if d.Dir != "" {
			c.Site = siteDirs[filepath.Clean(d.Dir)]
		}
		list = append(list, c)
	}
	return list, nil
}

// lastLine liefert die letzte nicht leere Zeile ohne Steuerzeichen, höchstens 200 Zeichen.
func lastLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, lines[i]))
		if l != "" {
			return clip(l, 200)
		}
	}
	return ""
}

// clip kürzt auf n Zeichen und höchstens n Byte, ohne ein Zeichen zu zerschneiden.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
