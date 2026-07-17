package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
	"github.com/titanous/json5"
)

func TestVerifyPKCE(t *testing.T) {
	sum := sha256.Sum256([]byte("the-verifier"))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !verifyPKCE("S256", "the-verifier", challenge) {
		t.Fatal("correct S256 verifier must pass")
	}
	if verifyPKCE("S256", "wrong-verifier", challenge) {
		t.Fatal("wrong S256 verifier must fail")
	}
	if verifyPKCE("S256", "", challenge) {
		t.Fatal("empty verifier must fail")
	}
	if !verifyPKCE("plain", "abc", "abc") {
		t.Fatal("matching plain verifier must pass")
	}
	if verifyPKCE("plain", "abc", "abd") {
		t.Fatal("mismatched plain verifier must fail")
	}
	if verifyPKCE("bogus", "abc", "abc") {
		t.Fatal("unknown method must fail")
	}
}

func TestValidateClientRedirectSameHost(t *testing.T) {
	if err := validateClientRedirect(context.Background(),
		"https://app.example.com/", "https://app.example.com/callback"); err != nil {
		t.Fatalf("same-host redirect must pass: %v", err)
	}
	if err := validateClientRedirect(context.Background(),
		"::not a url::", "https://app.example.com/cb"); err == nil {
		t.Fatal("invalid client_id must fail")
	}
	if err := validateClientRedirect(context.Background(),
		"http://insecure.example.com/", "http://insecure.example.com/cb"); err == nil {
		t.Fatal("non-https, non-local client_id must fail")
	}
}

func TestLinkHeaderRedirectRegex(t *testing.T) {
	m := linkHeaderRedirect.FindStringSubmatch(`<https://app.example.com/cb>; rel="redirect_uri"`)
	if m == nil || m[1] != "https://app.example.com/cb" {
		t.Fatalf("expected to parse redirect_uri Link header, got %v", m)
	}
	if linkHeaderRedirect.MatchString(`<https://app.example.com/>; rel="me"`) {
		t.Fatal("must not match unrelated rel")
	}
}

func TestMetadataDocument(t *testing.T) {
	rr := httptest.NewRecorder()
	server{}.serveIndieAuthMetadata(rr, nil)
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected CORS *, got %q", got)
	}
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("metadata not valid JSON: %v", err)
	}
	if m["authorization_endpoint"] == "" || m["issuer"] == "" || m["token_endpoint"] == "" {
		t.Fatalf("metadata missing endpoints: %v", m)
	}
	if m["authorization_response_iss_parameter_supported"] != true {
		t.Fatal("iss parameter support must be advertised")
	}
}

func TestTokenHash(t *testing.T) {
	h := tokenHash("a-secret-token")
	if h == "" || h != tokenHash("a-secret-token") {
		t.Fatal("tokenHash must be deterministic and non-empty")
	}
	if h == tokenHash("a-different-token") {
		t.Fatal("distinct tokens must hash distinctly")
	}
	if strings.ContainsAny(h, "+/=") {
		t.Fatalf("tokenHash must be URL-safe base64, got %q", h)
	}
}

func TestXmitMetadataDocument(t *testing.T) {
	rr := httptest.NewRecorder()
	server{}.serveXmitIndieAuthMetadata(rr, nil)
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected CORS *, got %q", got)
	}
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("metadata not valid JSON: %v", err)
	}
	if m["authorization_endpoint"] == "" || m["issuer"] == "" || m["token_endpoint"] == "" {
		t.Fatalf("metadata missing endpoints: %v", m)
	}
	if m["authorization_response_iss_parameter_supported"] != true {
		t.Fatal("iss parameter support must be advertised")
	}
	scopes, ok := m["scopes_supported"].([]any)
	if !ok || len(scopes) != 2 || scopes[0] != "profile" || scopes[1] != "email" {
		t.Fatalf("profile and email scopes must be advertised, got %v", m["scopes_supported"])
	}
}

func TestIndieAuthConfigParsing(t *testing.T) {
	var fromToml struct {
		IndieAuth *indieAuthConfig `toml:"indieauth" json:"indieauth" json5:"indieauth"`
	}
	err := toml.Unmarshal([]byte("[indieauth]\nname = \"Alice\"\nphoto = \"https://x/y.jpg\"\nemail = \"a@b.c\"\n"), &fromToml)
	if err != nil {
		t.Fatalf("toml: %v", err)
	}
	if fromToml.IndieAuth == nil || fromToml.IndieAuth.Name != "Alice" ||
		fromToml.IndieAuth.Photo != "https://x/y.jpg" || fromToml.IndieAuth.Email != "a@b.c" {
		t.Fatalf("toml [indieauth] not parsed: %+v", fromToml.IndieAuth)
	}

	var fromJSON5 struct {
		IndieAuth *indieAuthConfig `toml:"indieauth" json:"indieauth" json5:"indieauth"`
	}
	err = json5.Unmarshal([]byte(`{indieauth: {name: "Alice", email: "a@b.c"}}`), &fromJSON5)
	if err != nil {
		t.Fatalf("json5: %v", err)
	}
	if fromJSON5.IndieAuth == nil || fromJSON5.IndieAuth.Name != "Alice" || fromJSON5.IndieAuth.Email != "a@b.c" {
		t.Fatalf("json5 indieauth section not parsed: %+v", fromJSON5.IndieAuth)
	}

	var disabled struct {
		IndieAuth *indieAuthConfig `toml:"indieauth" json:"indieauth" json5:"indieauth"`
	}
	if err := toml.Unmarshal([]byte("[indieauth]\ndisable = true\n"), &disabled); err != nil {
		t.Fatalf("toml: %v", err)
	}
	if disabled.IndieAuth == nil || !disabled.IndieAuth.Disable {
		t.Fatalf("disable not parsed: %+v", disabled.IndieAuth)
	}

	var absent struct {
		IndieAuth *indieAuthConfig `toml:"indieauth" json:"indieauth" json5:"indieauth"`
	}
	if err := toml.Unmarshal([]byte(`fallback = "index.html"`), &absent); err != nil {
		t.Fatalf("toml: %v", err)
	}
	if absent.IndieAuth != nil {
		t.Fatal("no [indieauth] section must mean defaults")
	}
}

func TestParseXmitMeURL(t *testing.T) {
	for _, me := range []string{
		"https://example.com",
		"https://example.com/",
		"  https://EXAMPLE.com/  ",
		"http://localhost/",
		"http://127.0.0.1",
	} {
		host, canonical, ok := parseXmitMeURL(me)
		if !ok {
			t.Fatalf("%q must parse", me)
		}
		if host != strings.ToLower(host) {
			t.Fatalf("%q host must be lowercase, got %q", me, host)
		}
		if canonical != "https://"+host+"/" {
			t.Fatalf("%q canonical must be https://host/, got %q", me, canonical)
		}
	}
	for _, me := range []string{
		"",
		"::not a url::",
		"http://example.com/",       // non-local http
		"https://example.com/about", // an xmit identity is a whole domain
		"ftp://example.com/",
	} {
		if _, _, ok := parseXmitMeURL(me); ok {
			t.Fatalf("%q must not parse", me)
		}
	}
}
