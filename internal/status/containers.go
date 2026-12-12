package status

import "sitewatch/internal/report"

// Track vergleicht einen eingehenden Report mit dem vorigen und hält fest, seit wann ein Befund an den Containern besteht.
// Kritisch wird er erst nach cfg.ContainerAfter (Evaluate), damit ein Deploy oder Neustart keinen Alarm auslöst.
// Die Felder setzt nur Sitewatch; Angaben des Agenten werden verworfen. prev darf nil sein.
func Track(cur, prev *report.Report) {
	cur.HadContainers, cur.GoneSince = false, nil
	if cur.Containers != nil {
		for i := range *cur.Containers {
			(*cur.Containers)[i].BadSince = nil
		}
	}
	if prev != nil && prev.CollectedAt.After(cur.CollectedAt) { // nachgesendeter älterer Report
		prev = nil
	}
	if prev != nil {
		cur.HadContainers = prev.HadContainers
	}
	if cur.Containers == nil { // nicht erfasst: das Gemerkte bleibt
		if prev != nil {
			cur.GoneSince = prev.GoneSince
		}
		return
	}
	at := cur.CollectedAt
	if len(*cur.Containers) == 0 {
		if cur.HadContainers {
			cur.GoneSince = &at
			if prev.GoneSince != nil {
				cur.GoneSince = prev.GoneSince
			}
		}
		return
	}
	cur.HadContainers = true
	// shortcut: ein Report ohne Container-Daten (Docker nicht erreichbar) setzt die Dauer der einzelnen Befunde zurück;
	// stört das, die vorige Liste mitführen.
	before := map[string]report.Container{}
	if prev != nil && prev.Containers != nil {
		for _, c := range *prev.Containers {
			before[c.Name] = c
		}
	}
	for i := range *cur.Containers {
		c := &(*cur.Containers)[i]
		old, seen := before[c.Name]
		// Gestiegene Neustarts fangen eine Absturzschleife, die beim Sammeln gerade "running" ist.
		if c.Problem() == "" && !(seen && c.Restarts > old.Restarts) {
			continue
		}
		c.BadSince = &at
		if old.BadSince != nil {
			c.BadSince = old.BadSince
		}
	}
}
