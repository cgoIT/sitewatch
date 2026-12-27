package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	// Beispieldaten
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36":                "browser|",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                               "search|Googlebot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)": "ai-training|GPTBot",
		"Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)":                                    "ai-user|ChatGPT-User",
		"Mozilla/5.0 (compatible; Claude-SearchBot/1.0; +Claude-SearchBot@anthropic.com)":                        "ai-search|Claude-SearchBot",
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)":              "ai-training|Meta-ExternalAgent",
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)":                                     "seo|AhrefsBot",
		"Better Stack Better Uptime Bot Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/130.0":           "monitoring|Better Stack",
		"curl/8.5.0":               "bot|",
		"Mozilla/5.0 SomeNewBot/1": "bot|",
		"":                         "unknown|",
		"-":                        "unknown|",
	} {
		class, name := classify(ua)
		if got := class + "|" + name; got != want {
			t.Errorf("%q: %s statt %s", ua, got, want)
		}
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{
		"/":                                                  "/",
		"/aktuelles/jahresbericht-2024-final":                "/aktuelles/jahresbericht-2024-final",
		"/download/Jahresbericht-2024-Final.pdf":             "/download/Jahresbericht-2024-Final.pdf",
		"/login?token=beispiel":                              "/login",
		"/reset/0123456789abcdef0123456789abcdef":            "/reset/{hash}",
		"/opt-in/nc-9f86d081884c7d659a2f":                    "/opt-in/{hash}",
		"/u/550e8400-e29b-41d4-a716-446655440000/edit":       "/u/{uuid}/edit",
		"/abmelden/max.muster%40example.org":                 "/abmelden/{email}",
		"/abmelden/max%2540example.org":                      "/abmelden/{email}",
		"/bestellung/12345":                                  "/bestellung/{id}",
		"/rechnung-20261227-1.pdf":                           "/{id}",
		"/s/aZ3kP9xQ2mLs7VbT4nRw":                            "/s/{token}",
		"/a;jsessionid=abc123":                               "/a",
		"/a%3Femail=x":                                       "/a",
		"/b#frag":                                            "/b",
		"/x%00%1by":                                          "/xy",
		"/archiv/2026/12":                                    "/archiv/2026/12",
		"/" + strings.Repeat("sehr-lange-seite/", 20) + "en": "",
	} {
		got, _, ok := cleanPath("GET " + in + " HTTP/1.1")
		if want == "" {
			if len([]rune(got)) != 160 {
				t.Errorf("Länge: %d", len([]rune(got)))
			}
		} else if !ok || got != want {
			t.Errorf("%q: %q statt %q", in, got, want)
		}
	}
	if _, static, _ := cleanPath("GET /files/a.CSS?v=1 HTTP/1.1"); !static {
		t.Error("CSS ist statisch")
	}
	if _, static, _ := cleanPath("GET /bilder/foto-20261227.jpg HTTP/1.1"); !static {
		t.Error("Bild mit Datum im Namen ist statisch")
	}
	for _, bad := range []string{"", "\x16\x03\x01", "GET http://example.org/ HTTP/1.1", "OPTIONS * HTTP/1.1"} {
		if _, _, ok := cleanPath(bad); ok {
			t.Errorf("%q angenommen", bad)
		}
	}
}

// Beispieldaten im Format des Access-Logs.
func TestTrafficClassesAndPaths(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	logs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(logs, "nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	line := func(n int, request string, status int, ua string) {
		for range n {
			fmt.Fprintf(&b, `{"time":%q,"remote_addr":"192.0.2.1","request":%q,"status":%d,"user_agent":%q}`+"\n", now.Add(-time.Hour).Format(time.RFC3339), request, status, ua)
		}
	}
	line(4, "GET /kontakt?name=geheim HTTP/1.1", 200, "Mozilla/5.0")
	line(2, "GET /selten HTTP/1.1", 200, "Mozilla/5.0")
	line(1, "GET /logo.png HTTP/1.1", 404, "Mozilla/5.0")
	line(3, "GET /wp-login.php HTTP/1.1", 404, "GPTBot/1.3")
	// mehr verschiedene Pfade als maxPaths: der häufige Pfad bleibt
	for i := range maxPaths + 500 {
		line(1, fmt.Sprintf("GET /scan-%d HTTP/1.1", i), 404, "curl/8")
	}
	line(5, "GET /oft HTTP/1.1", 500, "curl/8")
	if err := os.WriteFile(filepath.Join(logs, "nginx", "access.log"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(logs, "nginx", "access.log"), now, now); err != nil {
		t.Fatal(err)
	}
	tr, err := ReadTraffic(logs, now, 24*time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%+v", tr.Classes)
	want := "[{Class:browser TrafficCount:{Requests:7 Status4xx:1 Status5xx:0} Static:1 Paths:[{Path:/kontakt TrafficCount:{Requests:4 Status4xx:0 Status5xx:0}}]} " +
		"{Class:ai-training TrafficCount:{Requests:3 Status4xx:3 Status5xx:0} Static:0 Paths:[{Path:/wp-login.php TrafficCount:{Requests:3 Status4xx:3 Status5xx:0}}]} " +
		"{Class:bot TrafficCount:{Requests:4505 Status4xx:4500 Status5xx:5} Static:0 Paths:[{Path:/oft TrafficCount:{Requests:5 Status4xx:0 Status5xx:5}}]}]"
	if got != want {
		t.Errorf("Klassen:\n%s\n%s", got, want)
	}
	if len(tr.Bots) != 1 || tr.Bots[0].Name != "GPTBot" || tr.Bots[0].Requests != 3 {
		t.Errorf("Bots: %+v", tr.Bots)
	}

	old := `{"time":"` + now.Add(-time.Hour).Format(time.RFC3339) + `","status":200,"user_agent":"Mozilla/5.0"}` + "\n"
	if err := os.WriteFile(filepath.Join(logs, "nginx", "access.log"), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filepath.Join(logs, "nginx", "access.log"), now, now)
	if tr, err := ReadTraffic(logs, now, 24*time.Hour, nil); err == nil || tr == nil || tr.Requests != 1 {
		t.Errorf("ohne Feld request: Zahlen und Problem erwartet, %+v %v", tr, err)
	}
}
