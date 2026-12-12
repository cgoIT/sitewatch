package report

import (
	"errors"
	"fmt"
	"time"
)

// MaxContainers begrenzt die Liste im Report (der Agent kürzt, Sitewatch lehnt mehr ab).
const MaxContainers = 200

// Container ist der Zustand eines Docker-Containers. Bewusst ohne Labels, Umgebung oder andere Angaben aus „docker inspect“:
// dort können Passwörter stehen.
type Container struct {
	Name          string     `json:"name"`
	Project       string     `json:"project,omitempty"` // Compose-Projekt
	Service       string     `json:"service,omitempty"` // Compose-Service
	State         string     `json:"state"`             // created, running, paused, restarting, removing, exited, dead
	Health        string     `json:"health,omitempty"`  // starting, healthy, unhealthy; leer = kein Healthcheck
	RestartPolicy string     `json:"restart_policy,omitempty"`
	Restarts      int        `json:"restarts"`
	ExitCode      int        `json:"exit_code"`
	Since         *time.Time `json:"since,omitempty"`  // läuft bzw. steht seit
	Output        string     `json:"output,omitempty"` // nur bei unhealthy: letzte Zeile der letzten Healthcheck-Ausgabe
	Site          string     `json:"site,omitempty"`   // nur Host-Einträge: gehört zu dieser Site und wird dort bewertet
	// BadSince setzt Sitewatch beim Empfang (status.Track): seit wann der Befund ununterbrochen besteht.
	BadSince *time.Time `json:"bad_since,omitempty"`
}

// Problem beschreibt, was an dem Container nicht stimmt; "" = nichts.
func (c Container) Problem() string {
	switch {
	case c.State == "restarting":
		return fmt.Sprintf("startet immer wieder neu (Exit %d)", c.ExitCode)
	case c.State == "dead":
		return "ist defekt (dead)"
	case c.State == "exited" && c.ExitCode != 0:
		return fmt.Sprintf("mit Fehler beendet (Exit %d)", c.ExitCode)
	case c.State == "exited" && (c.RestartPolicy == "always" || c.RestartPolicy == "unless-stopped"):
		return "steht, obwohl er dauerhaft laufen soll"
	case c.State == "running" && c.Health == "unhealthy": // beendete Container behalten ihren letzten Health-Wert
		if c.Output != "" {
			return "unhealthy: " + c.Output
		}
		return "unhealthy"
	}
	return ""
}

func (r *Report) validateContainers() error {
	if r.Containers == nil {
		return nil
	}
	if len(*r.Containers) > MaxContainers {
		return errors.New("zu viele Container im Report")
	}
	for _, c := range *r.Containers {
		if len(c.Name) > 256 || len(c.Project) > 256 || len(c.Service) > 256 || len(c.State) > 32 || len(c.Health) > 32 ||
			len(c.RestartPolicy) > 32 || len(c.Output) > 800 || c.Restarts < 0 || (c.Site != "" && !ValidID(c.Site)) {
			return errors.New("ungültige Container-Angabe")
		}
	}
	return nil
}
