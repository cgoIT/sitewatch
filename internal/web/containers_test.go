package web

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"sitewatch/internal/report"
)

// Beim Empfang merkt sich Sitewatch, seit wann ein Befund besteht; Angaben des Agenten dazu zählen nicht.
func TestIngestTracksContainers(t *testing.T) {
	srv, tok, now := setup(t)
	forged := now.Add(-time.Hour)
	send := func(at time.Time) string {
		srv.Now = func() time.Time { return at }
		rep := report.Report{Schema: 1, CollectedAt: at, Site: report.Site{ID: "kunde-c", Name: "Kunde C", Kind: "contao"},
			Containers: &[]report.Container{{Name: "kunde-cron-1", State: "running", Health: "unhealthy", Output: "Ofelia steht", Since: &forged, BadSince: &forged}}}
		if w := post(srv, tok, rep); w.Code != http.StatusNoContent {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/sites/kunde-c", nil))
		return w.Body.String()
	}
	if page := send(now); strings.Contains(page, "Container kunde-cron-1:") || !strings.Contains(page, "wird geprüft") || !strings.Contains(page, forged.Local().Format("02.01. 15:04")) {
		t.Error("erster Report darf nur vorgemerkt sein")
	}
	if page := send(now.Add(5 * time.Minute)); !strings.Contains(page, "Container kunde-cron-1: unhealthy: Ofelia steht") {
		t.Error("zweiter Report muss kritisch sein")
	}
}

func TestContainerSummary(t *testing.T) {
	row := func(class, state, health string) containerRow {
		return containerRow{Container: report.Container{State: state, Health: health}, Class: class}
	}
	got := containerSummary([]containerRow{row("", "running", "healthy"), row("", "running", ""),
		row("", "exited", "healthy"), row("warn", "running", "unhealthy"), row("crit", "dead", "")})
	want := []containerCount{{"crit", "1 kritisch"}, {"warn", "1 Warnung"}, {"ok", "1 healthy"}, {"off", "1 ohne Health-Info"}, {"off", "1 exited"}}
	if !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}
