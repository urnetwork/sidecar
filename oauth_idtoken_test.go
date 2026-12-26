//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

// The ID token's checks (DESIGN-COMPUTE §25.5's ID token row; OIDC Core 1.0 section 3.1.3.7; CONN-M13-05) on
// computetest.FakeOauthIssuer, whose consents put claims of the test's own in the ID token its code's exchange answers.

package sidecar_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// iss exactly the issuer, a spelling the definition lists, or Microsoft's template filled with the token's tid; aud
// the client alone; azp the client where present; exp ahead; iat within 10 minutes either way; nonce the flow's; sub
// present: each broken in turn is refused, and nothing is saved.
func TestConnectIdTokenChecks(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	now := connect.world.Clock().Now()
	desktopClient, _ := connect.google.Client(computetest.FakeOauthPlatformDesktop)
	skew := sidecar.DefaultOauthSettings().IdTokenIssuedSkew
	if skew != 10*time.Minute {
		t.Fatalf("iat's skew is %s", skew)
	}
	refusals := []struct {
		what   string
		claims map[string]any
	}{
		{what: "another issuer", claims: map[string]any{"iss": "https://elsewhere.example"}},
		{what: "another audience", claims: map[string]any{"aud": "another-client"}},
		{what: "an audience beside the client", claims: map[string]any{"aud": []string{desktopClient.Id, "another-client"}}},
		{what: "no audience", claims: map[string]any{"aud": nil}},
		{what: "another azp", claims: map[string]any{"azp": "another-client"}},
		{what: "exp passed", claims: map[string]any{"exp": now.Add(-time.Second).Unix()}},
		{what: "no exp", claims: map[string]any{"exp": nil}},
		{what: "iat too old", claims: map[string]any{"iat": now.Add(-skew - time.Minute).Unix()}},
		{what: "iat too far ahead", claims: map[string]any{"iat": now.Add(skew + time.Minute).Unix()}},
		{what: "another nonce", claims: map[string]any{"nonce": "another-nonce"}},
		{what: "no nonce", claims: map[string]any{"nonce": nil}},
		{what: "no sub", claims: map[string]any{"sub": nil}},
		{what: "a sub that is no string", claims: map[string]any{"sub": 7}},
	}
	for _, refusal := range refusals {
		_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
			connect.google, &computetest.FakeOauthConsent{User: testConnectUser, IdTokenClaims: refusal.claims})
		if !errors.Is(err, sidecar.ErrConnectIdToken) {
			t.Fatalf("%s: %v", refusal.what, err)
		}
		if strings.Contains(err.Error(), "another-client") || strings.Contains(err.Error(), "another-nonce") {
			t.Fatalf("%s: the refusal repeats a claim's value: %v", refusal.what, err)
		}
	}
	entries, err := desktop.Store.List(testConnectContext(t))
	if err != nil || len(entries) != 0 {
		t.Fatalf("a refused ID token saved %d connections: %v", len(entries), err)
	}

	// Google's bare host, which its definition lists, and an iat within the skew are taken
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
		connect.google, &computetest.FakeOauthConsent{User: testConnectUser, IdTokenClaims: map[string]any{
			"iss": computetest.FakeGoogleAccountsHost, "iat": now.Add(-skew + time.Minute).Unix(),
		}})
	if err != nil {
		t.Fatalf("Google's bare iss: %v", err)
	}
	if result.Entry.Connection.Issuer.Iss != computetest.FakeGoogleAccountsHost {
		t.Fatalf("the record's issuer: %s", result.Entry.Connection.Issuer.Iss)
	}

	// Microsoft's: the template filled with the token's tid, which the account keeps as its tenant
	result, err = connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatalf("Microsoft's tenant template: %v", err)
	}
	workTenant, personalTenant := connect.microsoft.MicrosoftTenants()
	if result.Entry.Connection.Account.Tenant != workTenant ||
		result.Entry.Connection.Issuer.Iss != strings.Replace(computetest.FakeMicrosoftIssuerTemplate, "{tenantid}", workTenant, 1) {
		t.Fatalf("Microsoft's account %+v at %s", result.Entry.Connection.Account, result.Entry.Connection.Issuer.Iss)
	}
	for _, claims := range []map[string]any{
		{"tid": personalTenant},
		{"tid": nil},
		{"tid": "../another/v2.0"},
	} {
		_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"},
			Label: "second"}, connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser, IdTokenClaims: claims})
		if !errors.Is(err, sidecar.ErrConnectIdToken) {
			t.Fatalf("a tid of %v: %v", claims["tid"], err)
		}
	}
}
