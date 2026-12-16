//go:build !ios_extension && !sidecar_http

// The connections component's support-log canary driver (DESIGN-COMPUTE §28.7, §18's Support row; QD-1644;
// support/registry/connections.yml; SUP-M13-04): every string of the corpus rides a provider's error description
// through a failed plain refresh, and the connections' labels carry "canary", through each of the four codes,
// refresh_failed, refreshed, refresh_rejected (invalid_grant) and refresh_suspended (a refused client), into the ring
// the corpus test then scans (support_log_canary_test.go). Registered through the support log's test bridge
// (program_standing_export_test.go's RegisterSupportLogCanaryDriverForTest) since its fixture is computetest's
// FakeOauthIssuer. Synthetic values only.

package sidecar_test

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

func init() {
	sidecar.RegisterSupportLogCanaryDriverForTest("connections", testConnectionsSupportLogCanary)
}

// Writes the connections component's refresh codes into log, the corpus's strings in each refusal's description.
func testConnectionsSupportLogCanary(t *testing.T, log *sidecar.SupportLog) {
	t.Helper()
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{SupportLog: log})
	ctx := testConnectContext(t)
	canaries := sidecar.SupportLogCanaryStringsForTest()
	// labels are [a-z0-9-], so each carries the corpus's lowercase form, which the scan looks for too
	newConnection := func(label string) *sidecar.ConnectionTokenArgs {
		t.Helper()
		return &sidecar.ConnectionTokenArgs{RepoId: connect.connectGoogle(desktop, label).Entry.RepoId}
	}
	requireCode := func(what string, err error, want sidecar.ServiceErrorCode) {
		t.Helper()
		if code := sidecar.ServiceErrorCodeOf(err); code != want {
			t.Fatalf("%s answered %s, want %s", what, code, want)
		}
	}

	personal := newConnection("canary-personal")
	for _, canary := range canaries {
		connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken,
			GrantType: "refresh_token", Status: http.StatusServiceUnavailable,
			Refusal: &computetest.FakeOauthRefusal{Error: "server_error", Description: canary}})
		_, err := desktop.Client.Token(ctx, personal)
		requireCode("a failed refresh", err, sidecar.ServiceCodeUnreachable)
	}
	fresh, err := desktop.Client.Token(ctx, personal)
	if err != nil || fresh == nil || !fresh.Fresh {
		t.Fatalf("the refresh after the failures did not return fresh access: %s", sidecar.ServiceErrorCodeOf(err))
	}
	fresh.Clear()

	work := newConnection("canary-work")
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken,
		GrantType: "refresh_token", Refusal: &computetest.FakeOauthRefusal{Error: "invalid_grant", Description: canaries[0]}})
	_, err = desktop.Client.Token(ctx, work)
	requireCode("an ended grant's refresh", err, sidecar.ServiceCodeConnectionRejected)

	team := newConnection("canary-team")
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken,
		GrantType: "refresh_token", Refusal: &computetest.FakeOauthRefusal{Error: "invalid_client", Description: canaries[1]}})
	_, err = desktop.Client.Token(ctx, team)
	requireCode("a refused client's refresh", err, sidecar.ServiceCodeServiceSuspended)
}
