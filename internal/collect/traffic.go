package collect

import (
	"cmp"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"sitewatch/internal/report"
)

const (
	topPaths, topBots = 20, 15
	// minPathRequests: seltenere Pfade verlassen den Server nicht (persönliche Einmal-Links, die cleanPath nicht erkennt).
	minPathRequests = 3
	// maxPaths begrenzt den Speicher je Klasse (Scanner erzeugen beliebig viele Pfade). Wird es erreicht, bleibt die häufigere Hälfte.
	// shortcut: die Zahlen eines verdrängten Pfads sind dann Untergrenzen; bei Bedarf Space-Saving-Zähler.
	maxPaths = 4000
)

type classStats struct {
	report.TrafficCount
	static int
	paths  map[string]*report.TrafficCount
}

type trafficStats struct {
	classes map[string]*classStats
	bots    map[string]*report.TrafficBot
}

func newTrafficStats() *trafficStats {
	return &trafficStats{classes: map[string]*classStats{}, bots: map[string]*report.TrafficBot{}}
}

func count(c *report.TrafficCount, status int) {
	c.Requests++
	switch status / 100 {
	case 4:
		c.Status4xx++
	case 5:
		c.Status5xx++
	}
}

func (s *trafficStats) add(l accessLine) {
	class, name := classify(l.UserAgent)
	c := s.classes[class]
	if c == nil {
		c = &classStats{paths: map[string]*report.TrafficCount{}}
		s.classes[class] = c
	}
	count(&c.TrafficCount, l.Status)
	if name != "" {
		b := s.bots[name]
		if b == nil {
			b = &report.TrafficBot{Name: name, Class: class}
			s.bots[name] = b
		}
		count(&b.TrafficCount, l.Status)
	}
	if l.Request == nil {
		return
	}
	p, static, ok := cleanPath(*l.Request)
	switch {
	case !ok:
	case static:
		c.static++
	default:
		n := c.paths[p]
		if n == nil {
			if len(c.paths) >= maxPaths {
				prune(c.paths)
			}
			n = &report.TrafficCount{}
			c.paths[p] = n
		}
		count(n, l.Status)
	}
}

// sortedKeys liefert die Schlüssel nach Anfragen absteigend, bei Gleichstand alphabetisch.
func sortedKeys[V any](m map[string]V, requests func(V) int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(requests(m[b]), requests(m[a])), cmp.Compare(a, b)) })
	return keys
}

func prune(m map[string]*report.TrafficCount) {
	for _, k := range sortedKeys(m, func(c *report.TrafficCount) int { return c.Requests })[maxPaths/2:] {
		delete(m, k)
	}
}

func (s *trafficStats) result() (classes []report.TrafficClass, bots []report.TrafficBot) {
	for _, def := range report.ClientClasses {
		c := s.classes[def.Key]
		if c == nil {
			continue
		}
		out := report.TrafficClass{Class: def.Key, TrafficCount: c.TrafficCount, Static: c.static}
		for _, p := range sortedKeys(c.paths, func(n *report.TrafficCount) int { return n.Requests }) {
			if len(out.Paths) == topPaths || c.paths[p].Requests < minPathRequests {
				break
			}
			out.Paths = append(out.Paths, report.TrafficPath{Path: p, TrafficCount: *c.paths[p]})
		}
		classes = append(classes, out)
	}
	for _, name := range sortedKeys(s.bots, func(b *report.TrafficBot) int { return b.Requests }) {
		if len(bots) == topBots {
			break
		}
		bots = append(bots, *s.bots[name])
	}
	return classes, bots
}

var staticExt = map[string]bool{".css": true, ".js": true, ".mjs": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp4": true, ".webm": true}

var (
	uuidRe  = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	hashRe  = regexp.MustCompile(`(?i)(^|[^0-9a-z])[0-9a-f]{16,}($|[^0-9a-z])`)
	longID  = regexp.MustCompile(`\d{6,}|^\d{5,}$`)
	longRun = regexp.MustCompile(`[0-9A-Za-z]{32,}`)
)

// cleanPath macht aus der Anfragezeile ("GET /pfad?x HTTP/1.1") den Pfad ohne Query und Fragment; Segmente, die nach
// persönlichen oder geheimen Angaben aussehen, werden Platzhalter. ok=false bei unbrauchbaren Zeilen.
func cleanPath(request string) (p string, static, ok bool) {
	f := strings.Fields(request)
	if len(f) < 2 || !strings.HasPrefix(f[1], "/") {
		return "", false, false
	}
	raw, _, _ := strings.Cut(f[1], "?")
	raw, _, _ = strings.Cut(raw, "#")
	static = staticExt[strings.ToLower(path.Ext(raw))] // vor den Platzhaltern: sonst verliert "foto-20261227.jpg" die Endung
	segs := strings.Split(raw, "/")
	for i, s := range segs {
		if d, err := url.PathUnescape(s); err == nil {
			s = d
		}
		s = strings.ToValidUTF8(s, "?")
		if j := strings.IndexAny(s, "?#;"); j >= 0 { // kodiert angehängte Angaben, ";jsessionid=…"
			s = s[:j]
		}
		s = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, s)
		segs[i] = placeholder(s)
	}
	p = strings.Join(segs, "/")
	if r := []rune(p); len(r) >= report.MaxPathRunes {
		p = string(r[:report.MaxPathRunes-1]) + "…"
	}
	return p, static, true
}

func placeholder(s string) string {
	switch {
	case strings.Contains(s, "@") || strings.Contains(s, "%40"):
		return "{email}"
	case uuidRe.MatchString(s):
		return "{uuid}"
	case hashRe.MatchString(s):
		return "{hash}"
	case longID.MatchString(s):
		return "{id}"
	case randomLooking(s):
		return "{token}"
	}
	return s
}

// randomLooking: lange Zeichenfolge, die ständig zwischen Ziffern, Klein- und Großbuchstaben wechselt, oder ein Block
// aus 32+ Zeichen mit Ziffern. Aliase wie "Jahresbericht-2024-final" wechseln innerhalb der Wörter nicht.
func randomLooking(s string) bool {
	if len(s) < 16 {
		return false
	}
	for _, run := range longRun.FindAllString(s, -1) {
		if strings.ContainsAny(run, "0123456789") {
			return true
		}
	}
	kind := func(r rune) int {
		switch {
		case r >= '0' && r <= '9':
			return 1
		case r >= 'a' && r <= 'z':
			return 2
		case r >= 'A' && r <= 'Z':
			return 3
		}
		return 0
	}
	switches, prev := 0, 0
	for _, r := range s {
		k := kind(r)
		if k != 0 && prev != 0 && k != prev && !(prev == 3 && k == 2) { // "Wort" zählt nicht
			switches++
		}
		prev = k
	}
	return switches >= 5
}
