//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// Every Sidecar builds the setup. While the network's policy isn't read, no outside host is opened or even probed.
func TestGitHostSetupOnASidecar(t *testing.T) {
	if !slices.ContainsFunc(sidecarComputeRegistrations, func(registration *sidecarComputeRegistration) bool { return registration.name == gitHostComponentName }) {
		t.Fatal("no Sidecar builds the setup")
	}
	sidecar := newTestSidecar(t)
	setup, err := newSidecarGitHostSetup(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	if err := setup.Allowed(t.Context()); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("with no policy read: %v", err)
	}
	own := &GitHostAddress{User: "git", Host: "git.own.example", Path: "srv/app"}
	if _, err := setup.HostKey(t.Context(), own); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("a host's key with no policy read: %v", err)
	}
	if _, err := setup.HostKey(t.Context(), &GitHostAddress{User: "git", Host: DefaultGitHosts()[0].Name, Path: "acme/app"}); !errors.Is(err, ErrGitHostAddressInvalid) {
		t.Errorf("the key of a host of the release: %v", err)
	}
	setup.close()
}

// Members may use outside hosts by the automatic way out unless the network's policy says otherwise.
func TestGitHostRouteOfThePolicy(t *testing.T) {
	world, install := testModelEgressStandingDevice(t)
	install()
	route, err := world.sidecar.gitHostRoute()
	if err != nil || route.Egress != AclComputeEgressAuto || route.Exit != "" {
		t.Errorf("%+v, %v", route, err)
	}
}
