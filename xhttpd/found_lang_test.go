package main

import (
	"net/http/httptest"
	"testing"
)

func TestPickFoundLang(t *testing.T) {
	pub := &foundPub{
		HTML: "en-html",
		Lang: "en",
		LangHTML: map[string]string{
			"fr": "fr-html",
			"de": "de-html",
			"es": "es-html",
			"it": "it-html",
		},
	}
	cases := []struct {
		name     string
		url      string
		accept   string
		wantLang string
		wantHTML string
	}{
		{"no signal", "/", "", "en", "en-html"},
		{"exact match", "/", "fr", "fr", "fr-html"},
		{"region falls back to primary", "/", "fr-CA", "fr", "fr-html"},
		{"quality order", "/", "de;q=0.8,es;q=0.9", "es", "es-html"},
		{"default wins when preferred", "/", "en-GB,fr;q=0.8", "en", "en-html"},
		{"wildcard serves default", "/", "*", "en", "en-html"},
		{"q=0 excluded", "/", "fr;q=0,de;q=0.5", "de", "de-html"},
		{"unsupported falls through", "/", "ja,it;q=0.3", "it", "it-html"},
		{"garbage header serves default", "/", ";;;,q=", "en", "en-html"},
		{"bare-key override wins", "/?de", "fr", "de", "de-html"},
		{"bare-key override default", "/?en", "fr", "en", "en-html"},
		{"unknown override negotiates", "/?ja", "it", "it", "it-html"},
		{"header order breaks q ties", "/", "it,fr", "it", "it-html"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", c.url, nil)
			if c.accept != "" {
				r.Header.Set("Accept-Language", c.accept)
			}
			lang, html := pickFoundLang(pub, r)
			if lang != c.wantLang || html != c.wantHTML {
				t.Errorf("got (%q, %q), want (%q, %q)", lang, html, c.wantLang, c.wantHTML)
			}
		})
	}
}

func TestPickFoundLangNoVariants(t *testing.T) {
	pub := &foundPub{HTML: "solo"}
	r := httptest.NewRequest("GET", "/?fr", nil)
	r.Header.Set("Accept-Language", "fr")
	lang, html := pickFoundLang(pub, r)
	if lang != "" || html != "solo" {
		t.Errorf("got (%q, %q), want (\"\", \"solo\")", lang, html)
	}
}
