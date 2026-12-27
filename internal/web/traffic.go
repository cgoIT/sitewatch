package web

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"sitewatch/internal/report"
	"sitewatch/internal/store"
)

// Unterseite „Zugriffe“: wer ruft was ab. Diagramme als SVG, ohne JavaScript.

const stackH = 160.0

type classRow struct {
	Key, Label string
	report.TrafficCount
	Static int
	Share  float64 // Balkenlänge in Prozent der größten Klasse
}

type stackArea struct{ Key, Label, Path string }

type stack struct {
	Areas      []stackArea
	YTop, YMid int
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !report.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	day := r.URL.Query().Get("day")
	var cur store.Entry
	var ok bool
	var err error
	if day != "" { // wie auf der Detailseite
		if _, perr := time.Parse("2006-01-02", day); perr != nil {
			http.NotFound(w, r)
			return
		}
		cur, ok, err = s.Store.GetDay(id, day)
	} else {
		cur, ok, err = s.Store.Get(id)
	}
	if err != nil || !ok {
		http.NotFound(w, r)
		return
	}
	hist, err := s.Store.History(id, 0)
	if err != nil {
		log.Printf("zugriffe: Verlauf: %v", err)
	}

	filter := r.URL.Query().Get("class")
	if report.ClassLabel(filter) == "" {
		filter = ""
	}
	t := cur.Report.Site.Traffic
	var classes []classRow
	var bots []report.TrafficBot
	var paths []report.TrafficPath
	if t != nil {
		classes, bots, paths = classRows(t.Classes), t.Bots, topPathRows(t.Classes, filter)
	}
	days, now := rangeDays(r), s.Now()
	from := now.AddDate(0, 0, -days)
	layout := "02.01."
	if days <= 2 {
		layout = "02.01. 15:04"
	}
	label := fmt.Sprintf("%d Tage", days)
	if days == 1 {
		label = "24 Stunden"
	}
	s.render(w, "traffic.html", map[string]any{
		"ID": id, "Name": cur.Report.Site.Name, "Day": day, "DayLabel": dayLabel(day), "Traffic": t,
		"Classes": classes, "Bots": bots, "Paths": paths, "Filter": filter, "AllClasses": report.ClientClasses,
		"Stack": buildStack(hist, from, now), "Days": days, "Ranges": rangeChoices, "Label": label,
		"XLabels": []string{from.Local().Format(layout), from.Add(now.Sub(from) / 2).Local().Format(layout), now.Local().Format(layout)},
	})
}

func classRows(classes []report.TrafficClass) []classRow {
	top := 0
	for _, c := range classes {
		top = max(top, c.Requests)
	}
	var out []classRow
	for _, c := range classes {
		out = append(out, classRow{c.Class, report.ClassLabel(c.Class), c.TrafficCount, c.Static, float64(c.Requests) * 100 / float64(max(top, 1))})
	}
	slices.SortStableFunc(out, func(a, b classRow) int { return cmp.Compare(b.Requests, a.Requests) })
	return out
}

// topPathRows liefert die Pfade einer Klasse bzw. (filter "") die je Pfad addierten aller Klassen, höchstens 50.
func topPathRows(classes []report.TrafficClass, filter string) []report.TrafficPath {
	sum := map[string]report.TrafficPath{}
	for _, c := range classes {
		if filter != "" && c.Class != filter {
			continue
		}
		for _, p := range c.Paths {
			x := sum[p.Path]
			x.Path = p.Path
			x.Requests += p.Requests
			x.Status4xx += p.Status4xx
			x.Status5xx += p.Status5xx
			sum[p.Path] = x
		}
	}
	out := make([]report.TrafficPath, 0, len(sum))
	for _, p := range sum {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b report.TrafficPath) int {
		return cmp.Or(cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.Path, b.Path))
	})
	return out[:min(len(out), 50)]
}

// buildStack zeichnet die Anfragen je Klasse als gestapelte Flächen. Jeder Punkt ist das 24-Stunden-Fenster eines
// Reports: je Zeitschlitz gilt der letzte, nichts wird addiert. history ist neueste zuerst.
// Punkte ohne Angaben (ältere Agenten) unterbrechen die Fläche.
func buildStack(history []store.Sample, from, to time.Time) stack {
	slot := to.Sub(from) / chartSlots
	vals := make([]map[string][3]int, chartSlots)
	gap := make([]bool, chartSlots)
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		if h.At.Before(from) || h.At.After(to) {
			continue
		}
		k := min(int(h.At.Sub(from)/slot), chartSlots-1)
		var m map[string][3]int
		if h.TrafficClasses == "" || json.Unmarshal([]byte(h.TrafficClasses), &m) != nil {
			gap[k] = true
			continue
		}
		vals[k] = m
	}
	var runs [][]int // zusammenhängende Schlitze mit Werten
	open, top := false, 0
	for k, m := range vals {
		if gap[k] {
			open = false
		}
		if m == nil {
			continue
		}
		if !open {
			runs, open = append(runs, nil), true
		}
		runs[len(runs)-1] = append(runs[len(runs)-1], k)
		total := 0
		for _, v := range m {
			total += v[0]
		}
		top = max(top, total)
	}
	if len(runs) == 0 {
		return stack{}
	}
	ymax := niceCeil(float64(max(top, 1)))
	out := stack{YTop: int(ymax), YMid: int(ymax / 2)}
	below := make([]float64, chartSlots)
	for _, c := range report.ClientClasses {
		var p strings.Builder
		used := false
		for _, run := range runs {
			var upper, lower []string
			for _, k := range run {
				v := float64(vals[k][c.Key][0])
				used = used || v > 0
				x := (float64(k) + 0.5) / chartSlots * chartW
				xs := []float64{x}
				if len(run) == 1 { // ein einzelner Punkt wäre sonst unsichtbar
					xs = []float64{x - 1.5, x + 1.5}
				}
				for _, x := range xs {
					upper = append(upper, fmt.Sprintf("%.1f,%.1f", x, stackH-(below[k]+v)/ymax*stackH))
					lower = append(lower, fmt.Sprintf("%.1f,%.1f", x, stackH-below[k]/ymax*stackH))
				}
				below[k] += v
			}
			slices.Reverse(lower)
			fmt.Fprintf(&p, "M%sL%sZ", strings.Join(upper, "L"), strings.Join(lower, "L"))
		}
		if used {
			out.Areas = append(out.Areas, stackArea{c.Key, c.Label, p.String()})
		}
	}
	return out
}
