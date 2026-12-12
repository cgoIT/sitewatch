package status

import (
	"strings"
	"testing"
	"time"

	"sitewatch/internal/report"
)

func TestContainers(t *testing.T) {
	cfg := DefaultConfig()
	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ok := report.Container{Name: "php", State: "running", Health: "healthy"}
	step := func(prev *report.Report, minute int, list *[]report.Container) (*report.Report, Result) {
		at := start.Add(time.Duration(minute) * time.Minute)
		var copied *[]report.Container
		if list != nil {
			c := append([]report.Container{}, *list...)
			copied = &c
		}
		r := &report.Report{CollectedAt: at, Containers: copied}
		Track(r, prev)
		return r, Evaluate(r, at, at, cfg)
	}
	l := func(c ...report.Container) *[]report.Container { return &c }

	for name, tc := range map[string]struct {
		c    report.Container
		crit bool
	}{
		"gesund":             {ok, false},
		"starting":           {report.Container{State: "running", Health: "starting"}, false},
		"einmalig Exit 0":    {report.Container{State: "exited", RestartPolicy: "no"}, false},
		"on-failure Exit 0":  {report.Container{State: "exited", RestartPolicy: "on-failure"}, false},
		"beendet unhealthy":  {report.Container{State: "exited", Health: "unhealthy"}, false},
		"Dienst steht":       {report.Container{State: "exited", RestartPolicy: "unless-stopped"}, true},
		"Fehler":             {report.Container{State: "exited", ExitCode: 2}, true},
		"restarting":         {report.Container{State: "restarting"}, true},
		"dead":               {report.Container{State: "dead"}, true},
		"unhealthy":          {report.Container{State: "running", Health: "unhealthy"}, true},
		"anderer Site-Eintr": {report.Container{State: "dead", Site: "kunde"}, false},
	} {
		tc.c.Name = "x"
		first, res := step(nil, 0, l(tc.c))
		if res.Level != OK {
			t.Errorf("%s: erster Report schon %v", name, res)
		}
		if _, res = step(first, 5, l(tc.c)); (res.Level == Crit) != tc.crit {
			t.Errorf("%s: %v %v", name, res.Level, res.Reasons)
		}
	}

	// Ein Befund, der zwischendurch verschwindet, zählt neu (Deploy).
	bad := report.Container{Name: "php", State: "exited", ExitCode: 137}
	r, _ := step(nil, 0, l(bad))
	r, _ = step(r, 5, l(ok))
	if _, res := step(r, 10, l(bad)); res.Level != OK {
		t.Errorf("nach Erholung: %v", res)
	}

	// Absturzschleife, die beim Sammeln immer "running" ist.
	n := func(i int) *[]report.Container { c := ok; c.Restarts = i; return l(c) }
	r, _ = step(nil, 0, n(0))
	r, _ = step(r, 5, n(3))
	if _, res := step(r, 10, n(7)); res.Level != Crit || !strings.Contains(res.Reasons[0], "wiederholt") {
		t.Errorf("Schleife: %v", res)
	}

	// Container verschwunden: erst nach der Frist, auch über eine Lücke ohne Docker-Daten; ohne Vorgeschichte nie.
	r, _ = step(nil, 0, l(ok))
	r, res := step(r, 5, l())
	if res.Level != OK {
		t.Errorf("gerade verschwunden: %v", res)
	}
	r, res = step(r, 10, nil)
	if res.Level != OK {
		t.Errorf("nicht erfasst: %v", res)
	}
	if _, res = step(r, 15, l()); res.Level != Crit {
		t.Errorf("verschwunden: %v", res)
	}
	r, _ = step(nil, 0, l())
	if _, res = step(r, 60, l()); res.Level != OK {
		t.Errorf("nie Container: %v", res)
	}
}
