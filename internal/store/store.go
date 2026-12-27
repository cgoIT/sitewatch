// Package store speichert empfangene Reports in SQLite (modernc.org/sqlite, reines Go, kein CGO).
//
// Je Site und Tag bleibt der letzte vollständige Report erhalten (daily_reports); der jüngste ist zugleich "aktuell".
// Der Verlauf (samples) besteht aus kleinen Zeilen mit den Werten, die sich als Kurve eignen, und wird mit dem Alter verdichtet.
package store

import (
	"encoding/json"
	"time"

	"sitewatch/internal/report"
)

// Entry ist ein gespeicherter Report samt Eingangszeit in Sitewatch.
type Entry struct {
	Report     report.Report `json:"report"`
	ReceivedAt time.Time     `json:"received_at"`
}

// Sample ist ein Verlaufspunkt. Nil-Werte waren beim Sammeln nicht bekannt.
type Sample struct {
	At                time.Time // collected_at des Reports (bei verdichteten Punkten der des letzten Reports im Block)
	Level             int       // status.Level; bei verdichteten Punkten das Schlimmste im Block
	DiskFreePct       *int      // bei verdichteten Punkten das Minimum im Block
	OpenUpdates       int
	Errors            int
	ErrorsKnown       *int // als bekannt ausgeblendete CSP-Meldungen (report.ErrorsKnown); nil = vom Agenten nicht gemeldet
	PendingMigrations *int
	CronAgeSec        *int // Alter des letzten Cron-Laufs zum Zeitpunkt des Reports
	BackupAgeSec      *int
	BadSectors        *int   // Summe über alle Platten (SMART); bei verdichteten Punkten das Maximum im Block
	RaidMissing       *int   // fehlende Platten in allen RAID-Verbünden; bei verdichteten Punkten das Maximum im Block
	Requests, HTTP5xx *int   // Zugriffe und 5xx-Antworten der letzten 24 Stunden (nginx-Access-Log); nil = nicht erfasst; verdichtet: 5xx das Maximum im Block
	TrafficClasses    string // JSON: je Klasse [Anfragen, 4xx, 5xx] der letzten 24 Stunden; "" = nicht erfasst; verdichtet: der letzte Wert
	WearPct           *int   // nur in Plattenreihen (web), nie aus samples
	WrittenBytes      *int64 // dito; in der Kurve „pro Tag“ die Differenz der Tageswerte
	Contao, PHP       string
	MariaDB, Nginx    string
}

// SampleOf bildet den Verlaufspunkt zu einem Report. level ist der Status (status.Level) zum Eingangszeitpunkt.
func SampleOf(e Entry, level int) Sample {
	r := e.Report
	s := Sample{
		At: r.CollectedAt, Level: level, DiskFreePct: r.Host.DiskFreePct, OpenUpdates: r.Site.OpenUpdates() + r.Host.OpenOSUpdates(), // Composer- plus Betriebssystem-Pakete
		PendingMigrations: r.Site.PendingMigrations, ErrorsKnown: r.ErrorsKnown,
		Contao: r.Site.Contao, PHP: r.Site.PHP, MariaDB: r.Host.MariaDB, Nginx: r.Host.Nginx,
	}
	for _, le := range r.Errors {
		s.Errors += le.Count
	}
	if t := r.Site.Traffic; t != nil {
		s.Requests, s.HTTP5xx = &t.Requests, &t.Status5xx
		if len(t.Classes) > 0 {
			m := map[string][3]int{}
			for _, c := range t.Classes {
				m[c.Class] = [3]int{c.Requests, c.Status4xx, c.Status5xx}
			}
			data, _ := json.Marshal(m) // eine Map aus Zahlen lässt sich immer kodieren
			s.TrafficClasses = string(data)
		}
	}
	age := func(t *time.Time) *int {
		if t == nil {
			return nil
		}
		n := int(r.CollectedAt.Sub(*t).Seconds())
		return &n
	}
	s.CronAgeSec, s.BackupAgeSec = age(r.Site.CronLastRun), age(r.Site.LastBackup)
	if len(r.Host.Disks) > 0 {
		n := 0
		for _, d := range r.Host.Disks {
			n += d.Bad()
		}
		s.BadSectors = &n
	}
	if len(r.Host.Raids) > 0 {
		n := 0
		for _, a := range r.Host.Raids {
			n += a.Missing()
		}
		s.RaidMissing = &n
	}
	return s
}

// Retention legt fest, wie lange was aufbewahrt wird (in Tagen).
type Retention struct {
	FullDays    int // Verlauf: jeder Punkt
	SixHourDays int // Verlauf: danach ein Punkt je 6-Stunden-Block
	MaxDays     int // Verlauf: danach ein Punkt je Tag, ab hier gelöscht
	ReportDays  int // vollständige Tagesstände; der jüngste je Site bleibt immer
}

// DefaultRetention liefert die Standard-Aufbewahrung: 30 Tage jeder Punkt, 90 Tage alle sechs Stunden, 365 Tage je Tag; Reports 90 Tage.
func DefaultRetention() Retention {
	return Retention{FullDays: 30, SixHourDays: 90, MaxDays: 365, ReportDays: 90}
}

// Store ist die Schnittstelle zum Speicher.
type Store interface {
	Save(e Entry, level int) error
	Latest() ([]Entry, error)
	Get(siteID string) (Entry, bool, error)               // jüngster Report einer Site
	Days(siteID string) ([]string, error)                 // Tage mit Tagesstand, neueste zuerst (YYYY-MM-DD, UTC)
	GetDay(siteID, day string) (Entry, bool, error)       // Tagesstand eines Tages
	History(siteID string, limit int) ([]Sample, error)   // neueste zuerst
	Baselines(since time.Time) (map[string]Sample, error) // je Site der älteste Punkt ab since
	DeleteSite(siteID string) error                       // entfernt alle Daten einer Site (Reports, Verlauf, Alarmzustand, Aufträge)
}
