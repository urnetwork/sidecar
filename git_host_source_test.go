//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// Every Sidecar builds the setup. While the network's policy isn't read, no outside host is opened or even probed; the
// two kinds of answer are looked up from the start, and no more once it ends.
func TestGitHostSetupOnASidecar(t *testing.T) {
	if !slices.ContainsFunc(sidecarComputeRegistrations, func(registration *sidecarComputeRegistration) bool { return registration.name == gitHostComponentName }) {
		t.Fatal("no Sidecar builds the setup")
	}
	sidecar := newTestSidecar(t)
	setup, err := newSidecarGitHostSetup(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	lookups := func() int {
		sidecar.records.stateLock.Lock()
		defer sidecar.records.stateLock.Unlock()
		count := 0
		for _, kind := range []SidecarActionKind{SidecarActionGitRepositoryUse, SidecarActionGitPush} {
			if sidecar.records.effectLookups[kind] != nil {
				count += 1
			}
		}
		return count
	}
	if lookups() != 2 {
		t.Errorf("%d of the kinds can be looked up", lookups())
	}
	if err := setup.Allowed(t.Context()); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("with no policy read: %v", err)
	}
	own := &GitHostAddress{User: "git", Host: "git.own.example", Path: "srv/app"}
	if _, err := setup.HostKey(t.Context(), own, false); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("a host's key with no policy read: %v", err)
	}
	if _, err := setup.HostKey(t.Context(), &GitHostAddress{User: "git", Host: DefaultGitHosts()[0].Name, Path: "acme/app"}, false); !errors.Is(err, ErrGitHostAddressInvalid) {
		t.Errorf("the key of a host of the release: %v", err)
	}
	setup.close()
	if lookups() != 0 {
		t.Errorf("%d of the kinds can be looked up after the end", lookups())
	}
	// a Sidecar whose setup didn't construct has a git tool for ur:// alone
	if device := sidecar.gitHostDevice(); device != nil {
		t.Errorf("%+v", device)
	}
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
