//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An abandoned project picker and the lifetime of its setup token, on the fake GCP adapter (QD-1857).

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// Listing projects cannot extend a sign-in. A second list at the deadline never reaches the cloud.
func TestCloudGcpPickerExpiresAfterListing(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	start := device.beginSignIn(t, sidecar.Id{})
	redirect, err := world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	if choices, err := device.adapter.SignInProjects(t.Context(), start, redirect); err != nil || len(choices) == 0 {
		t.Fatalf("the open sign-in: %d choices, %v", len(choices), err)
	}
	calls := len(world.fake.Calls())
	world.clock.Advance(sidecar.DefaultOauthSettings().FlowLifetime)
	choices, err := device.adapter.SignInProjects(t.Context(), start, "")
	if sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn || len(choices) != 0 || len(world.fake.Calls()) != calls {
		t.Fatalf("an abandoned picker reached the cloud again: %d choices, %v", len(choices), err)
	}
}

// A completed sign-in awaiting the person's next step erases its token at expiry without another adapter call.
func TestCloudGcpSetupErasedAtExpiry(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	settings := sidecar.DefaultOauthSettings()
	signIn, err := world.gcp.SignIn(settings, testCloudGcpCallback)
	if err != nil {
		t.Fatal(err)
	}
	defer signIn.Close()
	redirect, err := world.fake.Approve(signIn.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	setup, err := signIn.Complete(t.Context(), redirect)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Erase()
	held := setup.Held()
	if len(held) == 0 {
		t.Fatal("no token to exercise")
	}
	world.clock.Advance(settings.AccessTokenMaxAge)
	for _, b := range held {
		if b != 0 {
			t.Fatal("the lapsed setup token remained in memory")
		}
	}
}
