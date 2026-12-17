package web

import (
	"fmt"

	"sitewatch/internal/report"
	"sitewatch/internal/status"
)

type containerRow struct {
	report.Container
	Class, Label string // Badge; leer = kein Befund
}

// containerRows bereitet die Tabelle der Detailseite auf.
func containerRows(r report.Report, cfg status.Config) []containerRow {
	if r.Containers == nil {
		return nil
	}
	var rows []containerRow
	for _, c := range *r.Containers {
		row := containerRow{Container: c}
		switch p := c.Problem(); {
		case c.BadSince != nil && r.CollectedAt.Sub(*c.BadSince) >= cfg.ContainerAfter:
			row.Class, row.Label = "crit", "■ "+p
			if p == "" {
				row.Label = "■ startet wiederholt neu"
			}
		case c.BadSince != nil || p != "":
			row.Class, row.Label = "warn", "▲ wird geprüft"
			if p != "" {
				row.Label += ": " + p
			}
		}
		rows = append(rows, row)
	}
	return rows
}

type containerCount struct{ Class, Text string }

// containerSummary zählt für die Kopfzeile: jeder Container genau einmal, Befunde zuerst.
func containerSummary(rows []containerRow) []containerCount {
	n := map[string]int{}
	for _, r := range rows {
		switch {
		case r.Class != "":
			n[r.Class]++
		case r.State != "running":
			n[r.State]++
		case r.Health != "":
			n[r.Health]++
		default:
			n["none"]++
		}
	}
	var res []containerCount
	add := func(key, class, label string) {
		if n[key] > 0 {
			res = append(res, containerCount{class, fmt.Sprintf("%d %s", n[key], label)})
		}
	}
	add("crit", "crit", "kritisch")
	add("warn", "warn", "Warnung")
	add("healthy", "ok", "healthy")
	add("none", "off", "ohne Health-Info")
	// report.validateContainers lässt nur diese Werte zu.
	for _, key := range []string{"starting", "created", "running", "paused", "restarting", "removing", "exited", "dead"} {
		add(key, "off", key)
	}
	return res
}
