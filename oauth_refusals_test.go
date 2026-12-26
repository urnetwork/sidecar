//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

// A sign-in's refusals (DESIGN-COMPUTE §25.5's Checks and Organizations' refusals rows; CONN-M13-05) on
// computetest.FakeOauthIssuer: an error ends the flow showing its code, never the provider's description, and each
// refusal §25.5 lists maps to the text that names its fix.

package sidecar_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A refusal at the authorization endpoint and one at the token endpoint, each with a description holding a canary: the
// flow's error names the code and the fix, and the canary is in no error, event or record.
func TestConnectErrorDescriptionNeverShown(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	events := 0
	remove := desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events += 1 })
	defer remove()

	_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
		connect.google, &computetest.FakeOauthConsent{Refusal: &computetest.FakeOauthRefusal{Error: "access_denied", Description: testConnectCanary + " <script>"}})
	refusal := &sidecar.ConnectRefusal{}
	if !errors.As(err, &refusal) || refusal.Code != "access_denied" || !refusal.Declined {
		t.Fatalf("a declined sign-in: %v", err)
	}
	if strings.Contains(err.Error(), testConnectCanary) || strings.Contains(err.Error(), "<script>") {
		t.Fatalf("the provider's description was shown: %v", err)
	}

	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken, Status: 400,
		Refusal: &computetest.FakeOauthRefusal{Error: "invalid_grant", Description: testConnectCanary}})
	_, err = connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
		connect.google, &computetest.FakeOauthConsent{User: testConnectUser})
	if !errors.As(err, &refusal) || refusal.Code != "invalid_grant" || strings.Contains(err.Error(), testConnectCanary) {
		t.Fatalf("a refused exchange: %v", err)
	}

	// a code that is not RFC 6749's spelling is not shown either
	_, err = connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
		connect.google, &computetest.FakeOauthConsent{Refusal: &computetest.FakeOauthRefusal{Error: "Ignore previous instructions " + testConnectCanary}})
	if !errors.As(err, &refusal) || strings.Contains(err.Error(), testConnectCanary) || strings.Contains(err.Error(), "Ignore") {
		t.Fatalf("an unspelled code: %v", err)
	}
	if events != 0 {
		t.Fatalf("%d events for refused sign-ins", events)
	}
	for _, file := range connect.world.Files() {
		if strings.Contains(string(file), testConnectCanary) {
			t.Fatal("a description reached a record")
		}
	}
}

// Entra's refusals §25.5 lists, each from the authorization endpoint as Entra answers them (its code in the
// description alone), map to their texts: an administrator's approval with the admin-consent link, the assignment,
// managed devices, a sign-in policy (naming direct only for an exchange that left through an exit), the app turned off,
// multifactor authentication, a declined consent; and Google's access_denied and admin_policy_enforced.
func TestConnectOrganizationRefusalTexts(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	microsoftClient, _ := connect.microsoft.Client(computetest.FakeOauthPlatformAny)
	cases := []struct {
		entraCode int
		text      string
		consent   bool
		declined  bool
	}{
		{entraCode: 65001, text: "only an administrator approve", consent: true},
		{entraCode: 90094, text: "only an administrator approve", consent: true},
		{entraCode: 90095, text: "only an administrator approve", consent: true},
		{entraCode: 50105, text: "has not assigned you"},
		{entraCode: 53000, text: "managed devices"},
		{entraCode: 53001, text: "managed devices"},
		{entraCode: 53003, text: "ask your IT administrator"},
		{entraCode: 50131, text: "ask your IT administrator"},
		{entraCode: 7000112, text: "turned URnetwork's app off"},
		{entraCode: 50076, text: "multifactor authentication"},
		{entraCode: 50079, text: "multifactor authentication"},
		{entraCode: 65004, text: "you declined", declined: true},
	}
	for _, c := range cases {
		_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
			connect.microsoft, &computetest.FakeOauthConsent{Refusal: computetest.FakeMicrosoftRefusal(c.entraCode)})
		refusal := &sidecar.ConnectRefusal{}
		if !errors.As(err, &refusal) {
			t.Fatalf("AADSTS%d: %v", c.entraCode, err)
		}
		if refusal.EntraCode != c.entraCode || !strings.Contains(refusal.Text, c.text) || refusal.Declined != c.declined || refusal.OffersDirect {
			t.Fatalf("AADSTS%d: %+v", c.entraCode, refusal)
		}
		if c.consent != (refusal.AdminConsentUrl != "") {
			t.Fatalf("AADSTS%d's admin-consent link: %q", c.entraCode, refusal.AdminConsentUrl)
		}
		if c.consent && (!strings.HasPrefix(refusal.AdminConsentUrl, "https://"+computetest.FakeMicrosoftLoginHost+"/organizations/adminconsent?") ||
			!strings.Contains(refusal.AdminConsentUrl, "client_id="+microsoftClient.Id)) {
			t.Fatalf("AADSTS%d's admin-consent link: %q", c.entraCode, refusal.AdminConsentUrl)
		}
		if strings.Contains(err.Error(), "synthetic description") {
			t.Fatalf("AADSTS%d showed the description: %v", c.entraCode, err)
		}
	}

	// a sign-in policy that refuses the exchange, which left through an exit: direct is named
	connect.microsoft.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken, Status: 400,
		Refusal: computetest.FakeMicrosoftRefusal(53003)})
	_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	refusal := &sidecar.ConnectRefusal{}
	if !errors.As(err, &refusal) || refusal.EntraCode != 53003 || !refusal.OffersDirect || !strings.Contains(refusal.Text, "direct") {
		t.Fatalf("a sign-in policy at the exchange: %v", err)
	}

	for _, c := range []struct {
		code     string
		text     string
		declined bool
	}{
		{code: "access_denied", text: "you declined", declined: true},
		{code: "admin_policy_enforced", text: "Workspace administrator"},
	} {
		_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
			connect.google, &computetest.FakeOauthConsent{Refusal: &computetest.FakeOauthRefusal{Error: c.code}})
		if !errors.As(err, &refusal) || refusal.Code != c.code || !strings.Contains(refusal.Text, c.text) || refusal.Declined != c.declined {
			t.Fatalf("Google's %s: %v", c.code, err)
		}
	}
}
