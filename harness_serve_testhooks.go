//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A test's agents' container behind the enclave profile, where no measured boot starts one.
package sidecar

import (
	"context"
	"testing"
)

// Gives settings' Harness the enclave profile and container, which the test started, as the enclave's daemon does at
// boot. The role ends with the test. Its sponsor has no harness settings until SponsorEnclaveContainerForTest names one.
func ServeEnclaveContainerForTest(t testing.TB, settings *HarnessSettings, container *EnclaveContainer) {
	t.Helper()
	if !testing.Testing() {
		panic("ServeEnclaveContainerForTest runs only in a test binary")
	}
	if settings == nil || settings.container != nil || container == nil {
		t.Fatal("the enclave profile takes one Harness and one container")
	}
	role := &enclaveHarnessRole{}
	ctx, cancel := context.WithCancel(context.Background())
	stop, err := role.start(&enclaveHarnessService{
		ctx: ctx, container: container, mark: func() {},
		check: func(ctx context.Context) error { return ctx.Err() },
		read: func(context.Context) (*MemberHarnessConfigRead, error) {
			return &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}, nil
		},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	settings.container, settings.unmeasuredContainer = role, true
	t.Cleanup(func() {
		cancel()
		stop()
	})
}

// Makes the person core is a device of the sponsor of the enclave a test serves on it (ServeEnclaveContainerForTest):
// its agents then run by their harness settings, read from their vault, as an enclave's daemon reads its sponsor's.
func SponsorEnclaveContainerForTest(t testing.TB, core *Sidecar) {
	t.Helper()
	if !testing.Testing() {
		panic("SponsorEnclaveContainerForTest runs only in a test binary")
	}
	role, _ := core.settings.Harness.container.(*enclaveHarnessRole)
	store, err := core.MemberHarnessConfig()
	if role == nil || err != nil {
		t.Fatalf("no enclave is served here to sponsor: %v", err)
	}
	role.stateLock.Lock()
	defer role.stateLock.Unlock()
	if role.active == nil {
		t.Fatal("the enclave no longer runs")
	}
	role.active.read = store.Read
}
