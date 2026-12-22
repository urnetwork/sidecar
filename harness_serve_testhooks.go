//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A test's agents' container behind the enclave profile, where no measured boot starts one.
package sidecar

import (
	"context"
	"testing"
)

// Gives settings' Harness the enclave profile and container, which the test started, as the enclave's daemon does at
// boot. The role ends with the test. Its sponsor has no harness settings.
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
