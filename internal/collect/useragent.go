package collect

import "strings"

// agentRule ordnet einem Teilstring des User-Agents (ohne Groß-/Kleinschreibung) einen Bot und seine Klasse zu.
type agentRule struct{ match, name, class string }

// agentRules: der erste Treffer gilt. Stand 27.12.2026, belegt aus den Dokus der Betreiber, soweit nicht anders vermerkt.
// Reine robots.txt-Kennungen (Google-Extended, Applebot-Extended) kommen in keinem User-Agent vor und fehlen deshalb.
var agentRules = []agentRule{
	// OpenAI: developers.openai.com/api/docs/bots
	{"GPTBot", "GPTBot", "ai-training"}, {"OAI-SearchBot", "OAI-SearchBot", "ai-search"}, {"ChatGPT-User", "ChatGPT-User", "ai-user"}, {"OAI-AdsBot", "OAI-AdsBot", "bot"},
	// Anthropic: support.claude.com/en/articles/8896518
	{"ClaudeBot", "ClaudeBot", "ai-training"}, {"Claude-SearchBot", "Claude-SearchBot", "ai-search"}, {"Claude-User", "Claude-User", "ai-user"},
	// Perplexity: docs.perplexity.ai/guides/bots
	{"PerplexityBot", "PerplexityBot", "ai-search"}, {"Perplexity-User", "Perplexity-User", "ai-user"},
	// Mistral: docs.mistral.ai/robots
	{"MistralAI-Training", "MistralAI-Training", "ai-training"}, {"MistralAI-Index", "MistralAI-Index", "ai-search"}, {"MistralAI-User", "MistralAI-User", "ai-user"},
	// DuckDuckGo: duckduckgo.com/duckduckgo-help-pages/results/duckassistbot bzw. duckduckbot
	{"DuckAssistBot", "DuckAssistBot", "ai-search"}, {"DuckDuckBot", "DuckDuckBot", "search"},
	// Meta: developers.facebook.com/docs/sharing/webmasters/web-crawlers
	{"Meta-ExternalAgent", "Meta-ExternalAgent", "ai-training"}, {"Meta-WebIndexer", "Meta-WebIndexer", "ai-search"},
	{"Meta-ExternalFetcher", "Meta-ExternalFetcher", "ai-user"}, {"Meta-ExternalAds", "Meta-ExternalAds", "bot"}, {"facebookexternalhit", "FacebookExternalHit", "bot"},
	// Google: developers.google.com/crawling/docs/crawlers-fetchers
	{"Google-InspectionTool", "Google-InspectionTool", "seo"}, {"Google-CloudVertexBot", "Google-CloudVertexBot", "bot"},
	{"Google-GeminiNotebook", "Google-GeminiNotebook", "ai-user"}, {"Google-Agent", "Google-Agent", "ai-user"},
	{"Chrome-Lighthouse", "Chrome-Lighthouse", "monitoring"},
	{"AdsBot-Google", "AdsBot-Google", "bot"}, {"Mediapartners-Google", "Mediapartners-Google", "bot"}, {"Storebot-Google", "Storebot-Google", "bot"},
	{"GoogleOther", "GoogleOther", "bot"}, {"APIs-Google", "APIs-Google", "bot"}, {"FeedFetcher-Google", "FeedFetcher-Google", "bot"},
	{"GoogleImageProxy", "GoogleImageProxy", "bot"}, {"Google-Read-Aloud", "Google-Read-Aloud", "bot"}, {"GoogleMessages", "GoogleMessages", "bot"},
	{"Google-Site-Verification", "Google-Site-Verification", "bot"}, {"Google-Safety", "Google-Safety", "bot"},
	{"Googlebot", "Googlebot", "search"},
	// Apple: support.apple.com/en-us/119829; Amazon: developer.amazon.com/amazonbot; Common Crawl: commoncrawl.org/ccbot
	{"Applebot", "Applebot", "search"},
	{"Amzn-SearchBot", "Amzn-SearchBot", "search"}, {"Amzn-User", "Amzn-User", "ai-user"}, {"Amazonbot", "Amazonbot", "ai-training"},
	{"CCBot", "CCBot", "ai-training"},
	// Weitere Suchmaschinen (Yandex, Baidu)
	{"YandexBot", "YandexBot", "search"}, {"Baiduspider", "Baiduspider", "search"},
	// SEO (Ahrefs, Semrush, Majestic, DataForSEO, Babbar)
	{"AhrefsBot", "AhrefsBot", "seo"}, {"AhrefsSiteAudit", "AhrefsSiteAudit", "seo"}, {"SemrushBot", "SemrushBot", "seo"}, {"SiteAuditBot", "SemrushBot", "seo"},
	{"MJ12bot", "MJ12bot", "seo"}, {"DataForSeoBot", "DataForSeoBot", "seo"}, {"Barkrowler", "Barkrowler", "seo"},
	// Monitoring (Better Stack)
	{"Better Uptime Bot", "Better Stack", "monitoring"},
	// Ohne Beleg beim Betreiber (Doku nicht abrufbar oder ohne Angabe), verbreitete Kennungen:
	{"bingbot", "Bingbot", "search"}, {"Bytespider", "Bytespider", "ai-training"},
	{"UptimeRobot", "UptimeRobot", "monitoring"}, {"Uptime-Kuma", "Uptime Kuma", "monitoring"}, {"Pingdom", "Pingdom", "monitoring"},
}

// botMarks: Kennzeichen von Programmen, die nicht in agentRules stehen.
var botMarks = []string{"bot", "crawl", "spider", "curl/", "wget/", "python", "go-http-client", "java/", "okhttp", "httpclient", "headless", "scrapy"}

// classify ordnet einen User-Agent ein; name ist nur bei Treffern aus agentRules gesetzt. Die Angabe ist frei fälschbar.
func classify(ua string) (class, name string) {
	low := strings.ToLower(ua)
	for _, r := range agentRules {
		if strings.Contains(low, strings.ToLower(r.match)) {
			return r.class, r.name
		}
	}
	for _, m := range botMarks {
		if strings.Contains(low, m) {
			return "bot", ""
		}
	}
	if strings.HasPrefix(low, "mozilla/") {
		return "browser", ""
	}
	return "unknown", ""
}
