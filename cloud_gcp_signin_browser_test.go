//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// ur.io's sign-in at Google against FakeGcp: the token comes in the fragment of the page that Google goes back to, with no
// code and no client's secret, and nothing in the redirect but this sign-in's own answer is taken.

package sidecar_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestCloudGcpBrowserSignIn(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	returnUrl := sidecar.DefaultCloudSettings().BrowserReturnUrl
	begin := func() *sidecar.CloudGcpSignInForTest {
		signIn, err := world.gcp.BrowserSignIn(sidecar.DefaultOauthSettings(), returnUrl)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signIn.Close)
		return signIn
	}
	approve := func(signIn *sidecar.CloudGcpSignInForTest) string {
		redirect, err := world.fake.Approve(signIn.AuthorizationUrl())
		if err != nil {
			t.Fatal(err)
		}
		return redirect
	}
	signIn := begin()
	authorization, err := url.Parse(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	query := authorization.Query()
	if query.Get("response_type") != "token" || query.Get("redirect_uri") != returnUrl || query.Get("scope") != sidecar.CloudGcpBrowserScopesForTest ||
		query.Get("client_id") != testCloudGcpBrowserClientId || query.Has("access_type") || query.Has("code_challenge") || query.Has("include_granted_scopes") {
		t.Errorf("authorization %v", query)
	}
	setup, err := signIn.Complete(t.Context(), approve(signIn))
	if err != nil {
		t.Fatal(err)
	}
	token, err := setup.Use(world.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := world.gcp.CreateStack(t.Context(), token, world.createArgs("indexer", "n2d-standard-2"), world.device.caDer, world.device.sha256); err != nil {
		t.Fatal(err)
	}
	// nobody asked Google's token endpoint for anything
	for _, call := range world.fake.Calls() {
		if call.Service == sidecar.CloudGcpServiceOauthToken {
			t.Error("a code was exchanged")
		}
	}

	edit := func(change func(values url.Values)) func(redirect string) string {
		return func(redirect string) string {
			address, fragment, _ := strings.Cut(redirect, "#")
			values, err := url.ParseQuery(fragment)
			if err != nil {
				t.Fatal(err)
			}
			change(values)
			return address + "#" + values.Encode()
		}
	}
	// the redirect somewhere else. One that isn't changed at all would be taken, and prove nothing
	moved := func(from string, to string) func(redirect string) string {
		return func(redirect string) string {
			if strings.Count(redirect, from) != 1 {
				t.Fatalf("the redirect has no %s", from)
			}
			return strings.Replace(redirect, from, to, 1)
		}
	}
	taken := map[string]func(redirect string) string{
		"no scope, as nothing else than asked": edit(func(values url.Values) { values.Del("scope") }),
		"with Google's iss":                    edit(func(values url.Values) { values.Set("iss", world.settings.OauthIssuer) }),
		"more than a client knows":             edit(func(values url.Values) { values.Set("authuser", "0") }),
	}
	for name, change := range taken {
		signIn := begin()
		if _, err := signIn.Complete(t.Context(), change(approve(signIn))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	home, err := url.Parse(returnUrl)
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + home.Host + "/"
	_, parentHost, _ := strings.Cut(home.Host, ".")
	refused := map[string]func(redirect string) string{
		"another state":       edit(func(values url.Values) { values.Set("state", "another") }),
		"no state":            edit(func(values url.Values) { values.Del("state") }),
		"another iss":         edit(func(values url.Values) { values.Set("iss", "https://issuer.example") }),
		"no token":            edit(func(values url.Values) { values.Del("access_token") }),
		"another type":        edit(func(values url.Values) { values.Set("token_type", "mac") }),
		"no lifetime":         edit(func(values url.Values) { values.Del("expires_in") }),
		"a lifetime of none":  edit(func(values url.Values) { values.Set("expires_in", "0") }),
		"another scope":       edit(func(values url.Values) { values.Set("scope", "openid") }),
		"values in the query": func(redirect string) string { return strings.Replace(redirect, "#", "?", 1) },
		"values in both": func(redirect string) string {
			address, fragment, _ := strings.Cut(redirect, "#")
			return address + "?" + fragment + "#" + fragment
		},
		"another page":       moved("/cloud-return#", "/other#"),
		"a page below it":    moved("/cloud-return#", "/cloud-return/other#"),
		"another origin":     moved(origin, "https://sidecar.ur.example/"),
		"ur.io's own origin": moved(origin, "https://"+parentHost+"/"),
		"without TLS":        moved(origin, "http://"+home.Host+"/"),
	}
	for name, change := range refused {
		signIn := begin()
		redirect := approve(signIn)
		if _, err := signIn.Complete(t.Context(), change(redirect)); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "ya29") {
			t.Errorf("%s: the error tells a token", name)
		}
		if _, err := signIn.Complete(t.Context(), redirect); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
			t.Errorf("%s, then the true redirect: %v", name, err)
		}
	}
	signIn = begin()
	redirect, err := world.fake.Deny(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signIn.Complete(t.Context(), redirect); sidecar.CloudGcpErrorForTest(err) != "sign_in" || !strings.Contains(err.Error(), "access_denied") {
		t.Errorf("declined: %v", err)
	}
	// a release that names only the apps' client has no sign-in in a browser
	world.settings.OauthBrowserClientId = ""
	if _, err := world.gcp.BrowserSignIn(sidecar.DefaultOauthSettings(), returnUrl); sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Errorf("no client: %v", err)
	}
}
