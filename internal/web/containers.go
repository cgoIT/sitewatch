package web

import (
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
