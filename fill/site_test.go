package fill

import (
	"slices"
	"strings"
	"testing"
)

// The vectors are those of Android's AutofillSiteTest and of the core's own fill tests, so that the apps can't drift apart.
func TestOriginTakesOneExactHttpsHost(t *testing.T) {
	for _, value := range []string{"", "http://shop.example", "shop.example", "https://shop.example:8443", "https://user@shop.example",
		"https://shop.example/#notes", "https://shop.example?", "https://shop.example/login", "https://shop.example%2flogin",
		"https://shop.example/%2f", "https://shop.example..", "https://shop.example\\@attacker.example", "https://127.0.0.1",
		"https://invalid", "https://com", "https://co.uk", "https://192.168.1.10", "https://localhost", "https://bad_host.example",
		"https://-shop.example", "https://" + strings.Repeat("a", 64) + ".example", "https://[::1]", "file:///etc/passwd"} {
		if origin := Origin(value); origin != "" {
			t.Errorf("Origin(%q) = %q", value, origin)
		}
	}
	for value, want := range map[string]string{
		"https://SHOP.example.:443/": "https://shop.example",
		"https://shop.example":       "https://shop.example",
		"https://bücher.example":     "https://xn--bcher-kva.example",
	} {
		if origin := Origin(value); origin != want {
			t.Errorf("Origin(%q) = %q, want %q", value, origin, want)
		}
	}
}

func TestStoredOriginTakesABareNameOrAnHttpsPage(t *testing.T) {
	for value, want := range map[string]string{
		"shop.example": "https://shop.example", "https://shop.example/login?next=/": "https://shop.example",
		"HTTPS://Shop.Example:443/": "https://shop.example", "shop.example/login": "https://shop.example",
		" Shop.EXAMPLE. ": "https://shop.example", "bücher.example/login#private": "https://xn--bcher-kva.example",
		"http://shop.example/login": "", "https://shop.example:8443/": "", "https://user@shop.example/": "",
		"ftp://shop.example/": "", "": "", "not a host": "", "10.0.0.1": "",
	} {
		if origin := StoredOrigin(value); origin != want {
			t.Errorf("StoredOrigin(%q) = %q, want %q", value, origin, want)
		}
	}
	urls := []string{"http://plain.example/", "https://shop.example/a", "shop.example", "https://login.shop.example/", "not a host"}
	if origins := Origins(urls, 8); !slices.Equal(origins, []string{"https://shop.example", "https://login.shop.example"}) {
		t.Errorf("Origins = %q", origins)
	}
	if origins := Origins(urls, 1); len(origins) != 1 {
		t.Errorf("Origins past the limit = %q", origins)
	}
}

func TestALoginIsForItsExactHostOnly(t *testing.T) {
	origin := "https://shop.example"
	for _, urls := range [][]string{{"https://shop.example/login"}, {"other.example", "shop.example"}} {
		if !Holds(urls, origin) {
			t.Errorf("Holds(%q) is false", urls)
		}
	}
	for _, urls := range [][]string{{"https://www.shop.example/"}, {"https://example/"}, {"https://shop.example.evil.example/"}, nil, {""}} {
		if Holds(urls, origin) {
			t.Errorf("Holds(%q) is true", urls)
		}
	}
	if Holds([]string{""}, "") {
		t.Error("no site holds a login")
	}
}

// However ur.io is written, it is the site of approval keys, and a site that only looks like it isn't.
func TestApprovalKeysAreNoPasskeysOfBurners(t *testing.T) {
	for rpId, want := range map[string]bool{"ur.io": true, "sidecar.ur.io": true, "UR.io": true, "ur.io.": true, "a.b.ur.io": true,
		"": false, "our.io": false, "ur.io.example": false, "ur-io.example": false, "io": false} {
		if Approves(rpId) != want {
			t.Errorf("Approves(%q) = %v", rpId, !want)
		}
		if want && CheckRpId(rpId) {
			t.Errorf("CheckRpId(%q) takes the site of approval keys", rpId)
		}
	}
	if !CheckRpId("our.io") {
		t.Error("another site has no passkeys")
	}
}

func TestARelyingPartyIsItsRegistrableDomains(t *testing.T) {
	for rpId, want := range map[string]bool{"shop.example": true, "login.shop.example": true, "": false, "Shop.example": false,
		"shop.example.": false, "com": false, "co.uk": false, "10.0.0.1": false} {
		if CheckRpId(rpId) != want {
			t.Errorf("CheckRpId(%q) = %v", rpId, !want)
		}
	}
	if !HoldsRpId([]string{"http://www.shop.example/x"}, "login.shop.example") || HoldsRpId([]string{"shop.co.uk"}, "other.co.uk") ||
		HoldsRpId([]string{"shop.example"}, "example") {
		t.Error("a login's relying party is not by registrable domain")
	}
	if !OriginOfRpId("https://login.shop.example", "shop.example") || !OriginOfRpId("https://shop.example", "shop.example") ||
		OriginOfRpId("https://shop.example", "login.shop.example") || OriginOfRpId("https://evilshop.example", "shop.example") {
		t.Error("an origin may use another site's relying party")
	}
}

func TestSiteWord(t *testing.T) {
	for host, want := range map[string]string{"www.my-shop.co.uk": "myshop", "shop.example": "shop", "xn--bcher-kva.example": "xnbcherkva", "": ""} {
		if word := SiteWord(host); word != want {
			t.Errorf("SiteWord(%q) = %q, want %q", host, word, want)
		}
	}
}

// The system lists a page's address with its parents after it, and an app's associated domains.
func TestServiceOrigins(t *testing.T) {
	for name, test := range map[string]struct {
		services []Service
		want     []string
	}{
		"a page, without its parents": {[]Service{{ServiceUrl, "https://login.shop.example/in?next=1"}, {ServiceDomain, "shop.example"}}, []string{"https://login.shop.example"}},
		"a page over http":            {[]Service{{ServiceUrl, "http://shop.example/"}, {ServiceDomain, "shop.example"}}, []string{}},
		"a page's bare name":          {[]Service{{ServiceUrl, "shop.example"}}, []string{}},
		"an app's domains":            {[]Service{{ServiceDomain, "login.shop.example"}, {ServiceDomain, "shop.example"}, {ServiceDomain, "pay.example"}}, []string{"https://login.shop.example", "https://pay.example"}},
		"an app that names no site":   {[]Service{{ServiceApp, "example.shop.android"}}, []string{}},
		"nothing":                     {nil, []string{}},
	} {
		if origins := ServiceOrigins(test.services); !slices.Equal(origins, test.want) {
			t.Errorf("%s: %q, want %q", name, origins, test.want)
		}
	}
}
