//go:build !ios_extension && !sidecar_http && !sidecar_page

// Google sign-in for setup against FakeGcp (STORAGE-814 T66; DESIGN-COMPUTE.md §11.3's setup sign-in, §25.5; DESIGN-UI
// CL2): the request asks cloud-platform alone and no refresh token, the redirect's checks, and the token held in
// memory alone, reaching nothing the stack keeps.

package sidecar_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The app's callback the tests sign in with, so no loopback listens.
const testCloudGcpCallback = "ur-test://cloud/gcp"

func TestCloudGcpSignInTokenNeverStored(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	signIn, err := world.gcp.SignIn(sidecar.DefaultOauthSettings(), testCloudGcpCallback)
	if err != nil {
		t.Fatal(err)
	}
	defer signIn.Close()
	authorization, err := url.Parse(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	query := authorization.Query()
	// one scope, S256, online access so Google issues no refresh token, nothing granted elsewhere riding along
	if query.Get("scope") != "https://www.googleapis.com/auth/cloud-platform" || query.Get("code_challenge_method") != "S256" ||
		query.Get("access_type") != "online" || query.Has("include_granted_scopes") || query.Get("client_id") != testCloudGcpClientId {
		t.Errorf("authorization %v", query)
	}
	redirect, err := world.fake.Approve(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	setup, err := signIn.Complete(t.Context(), redirect)
	if err != nil {
		t.Fatal(err)
	}
	token, err := setup.Use(world.clock.Now())
	if err != nil || token == "" {
		t.Fatalf("token: %v", err)
	}
	// the setup token makes the stack, and reaches none of what the stack keeps: not the VM, not its metadata
	args := world.createArgs("indexer", "n2d-standard-2")
	if err := world.gcp.CreateStack(t.Context(), token, args, world.device.caDer, world.device.sha256); err != nil {
		t.Fatal(err)
	}
	body, _ := world.fake.Instance(world.stack.Instance)
	if strings.Contains(testCloudGcpJson(t, body), token) {
		t.Error("the setup token reached the VM")
	}
	for key, value := range world.fake.InstanceMetadata(world.stack.Instance) {
		if strings.Contains(value, token) {
			t.Errorf("the setup token reached metadata %s", key)
		}
	}
	for name, value := range world.stack.NamesForTest() {
		if strings.Contains(value, token) {
			t.Errorf("the setup token reached the stack's %s", name)
		}
	}
	// setup's end erases it from memory
	held := setup.Held()
	setup.Erase()
	for _, letter := range held {
		if letter != 0 {
			t.Fatal("the erased token's bytes remain")
		}
	}
	if _, err := setup.Use(world.clock.Now()); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
		t.Errorf("an erased token: %v", err)
	}
}

func TestCloudGcpSignInRefusals(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	begin := func() *sidecar.CloudGcpSignInForTest {
		signIn, err := world.gcp.SignIn(sidecar.DefaultOauthSettings(), testCloudGcpCallback)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signIn.Close)
		return signIn
	}
	edit := func(redirect string, change func(query url.Values)) string {
		parsed, err := url.Parse(redirect)
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		change(query)
		parsed.RawQuery = query.Encode()
		return parsed.String()
	}
	refusals := map[string]func(redirect string) string{
		"state": func(redirect string) string {
			return edit(redirect, func(query url.Values) { query.Set("state", "another") })
		},
		"no iss": func(redirect string) string {
			return edit(redirect, func(query url.Values) { query.Del("iss") })
		},
		"another iss": func(redirect string) string {
			return edit(redirect, func(query url.Values) { query.Set("iss", "https://issuer.example") })
		},
		"another path": func(redirect string) string {
			return strings.Replace(redirect, "/gcp?", "/aws?", 1)
		},
		"no code": func(redirect string) string {
			return edit(redirect, func(query url.Values) { query.Del("code") })
		},
		"another code": func(redirect string) string {
			return edit(redirect, func(query url.Values) { query.Set("code", "4/fake-guessed") })
		},
	}
	for name, change := range refusals {
		signIn := begin()
		redirect, err := world.fake.Approve(signIn.AuthorizationUrl())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signIn.Complete(t.Context(), change(redirect)); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
			t.Errorf("%s: %v", name, err)
		}
		// the first redirect spends the sign-in, whatever it held
		if _, err := signIn.Complete(t.Context(), redirect); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
			t.Errorf("%s, then the true redirect: %v", name, err)
		}
	}
	// the person declines
	signIn := begin()
	redirect, err := world.fake.Deny(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signIn.Complete(t.Context(), redirect); sidecar.CloudGcpErrorForTest(err) != "sign_in" ||
		!strings.Contains(err.Error(), "access_denied") {
		t.Errorf("declined: %v", err)
	}
	// granular consent left out cloud-platform
	world.fake.SetGrantedScope("openid")
	signIn = begin()
	redirect, err = world.fake.Approve(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signIn.Complete(t.Context(), redirect); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
		t.Errorf("without the scope: %v", err)
	}
	world.fake.SetGrantedScope("https://www.googleapis.com/auth/cloud-platform")
	// a sign-in past its lifetime
	signIn = begin()
	redirect, err = world.fake.Approve(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(sidecar.DefaultOauthSettings().FlowLifetime)
	if _, err := signIn.Complete(t.Context(), redirect); sidecar.CloudGcpErrorForTest(err) != "sign_in" {
		t.Errorf("lapsed: %v", err)
	}
	// no client in the build, no sign-in
	world.settings.OauthClientId = ""
	if _, err := world.gcp.SignIn(sidecar.DefaultOauthSettings(), testCloudGcpCallback); sidecar.CloudGcpErrorForTest(err) != "settings" {
		t.Errorf("no client: %v", err)
	}
}

func TestCloudGcpSignInLoopback(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	signIn, err := world.gcp.SignIn(sidecar.DefaultOauthSettings(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer signIn.Close()
	redirect, err := url.Parse(signIn.RedirectUri())
	if err != nil || redirect.Scheme != "http" || !strings.HasPrefix(redirect.Host, "127.0.0.1:") || redirect.Path != "/cb/gcp" {
		t.Fatalf("loopback %q: %v", signIn.RedirectUri(), err)
	}
	if got := testCloudGcpQuery(t, signIn.AuthorizationUrl()).Get("redirect_uri"); got != signIn.RedirectUri() {
		t.Errorf("redirect_uri %q", got)
	}
}

// The query of raw.
func testCloudGcpQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query()
}

func TestCloudGcpProjectsAndBilling(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	owner := world.fake.OwnerToken()
	projects, err := world.gcp.Projects(t.Context(), owner)
	if err != nil || len(projects) != 1 || projects[0] != testCloudGcpProject+"#"+testCloudGcpProjectNumber {
		t.Fatalf("projects %q: %v", projects, err)
	}
	enabled, err := world.gcp.BillingEnabled(t.Context(), owner, testCloudGcpProject)
	if err != nil || !enabled {
		t.Fatalf("billing %v: %v", enabled, err)
	}
	world.fake.SetBilling(false)
	enabled, err = world.gcp.BillingEnabled(t.Context(), owner, testCloudGcpProject)
	if err != nil || enabled {
		t.Fatalf("billing off %v: %v", enabled, err)
	}
}
