//go:build !ios_extension && !sidecar_http && !js

// The release and network switches feed the same client as the local Harness.
// server/feedback/support_e2e_db_test.go exercises the service and app together.
package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// The release must explicitly opt in, in a valid, unambiguous manifest.
func TestSupportSwitchFromTheManifest(t *testing.T) {
	if DefaultSupportSettings().ServiceEnabled {
		t.Fatal("a source build enabled support before the owner gates opened")
	}
	for _, c := range []struct {
		raw     string
		enabled bool
	}{
		{raw: `{"version":1,"engines":[],"models":[]}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":false}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":true}`, enabled: true},
		{raw: `{"version":1,"engines":[],"models":[],"SUPPORT":true}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":true,"support":true}`},
		{raw: `{"version":1,"engines":[],"models":[],"support":"true"}`},
		{raw: `{"version":2,"engines":[],"models":[],"support":true}`},
	} {
		if supportEnabledInManifest([]byte(c.raw)) != c.enabled {
			t.Fatalf("wrong release switch for %s", c.raw)
		}
	}
}

// The first staging build gets a human-only test endpoint, never a production destination.
func TestStagingPolicyCarriesTheSupportLine(t *testing.T) {
	staging, _, _ := newTestAttestBuilder(t, true, testAttestNow)
	production, _, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	changes.Support = nil
	args := &ComputePolicyBuildArgs{Changes: changes}
	built, err := staging.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	line, err := ParseSupportPolicyLine(built.Policy.Support)
	if err != nil || line.Host != stagingSupportHost || line.Subprocessors == nil || len(line.Subprocessors) != 0 {
		t.Fatal("missing human-only staging line")
	}
	if len(changes.Support) != 0 {
		t.Fatal("staging changed the operator's input")
	}
	live, err := production.Build(args)
	if err != nil || len(live.Policy.Support) != 0 {
		t.Fatal("staging changed a production build")
	}
	if _, err := production.CheckProductionRelease(built.Document); !errors.Is(err, ErrComputePolicyBuildRefused) {
		t.Fatal("a production release accepted the staging support host")
	}
	replacement := testAttestBuildFirst(t, staging)
	if bytes.Equal(replacement.Policy.Support, built.Policy.Support) {
		t.Fatal("an explicit staging line was ignored")
	}
	removed, err := staging.Build(&ComputePolicyBuildArgs{Previous: built.Policy, Changes: &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Support: true}}})
	if err != nil || len(removed.Policy.Support) != 0 {
		t.Fatal("staging restored a deliberately removed destination")
	}
}

// Use the real custody matcher in the outbox's standalone host.
type testSupportCustodyHost struct {
	*testSupportHost
	core *Sidecar
}

// Each draft sees the currently registered credentials.
func (self *testSupportCustodyHost) SecretMatcher() (*SecretMatcher, error) {
	return self.core.SecretMatcher()
}

// The agent cannot queue the credential, even when the source becomes unreadable.
func TestSupportSecretSourceRefusesComputeCredentials(t *testing.T) {
	world := newTestSupportWorld(t)
	core := newTestComputeCustodySidecar(t)
	world.client.host = &testSupportCustodyHost{testSupportHost: world.host, core: core}
	canary := testComputeCustodyCanaries()[ComputeCustodyKindCalendarLinkSecret]
	source := &testComputeCustodySource{credentials: [][]byte{canary}}
	unregister, err := core.RegisterComputeCustody(ComputeCustodyKindCalendarLinkSecret, source)
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	args := world.harnessArgs("calendar "+string(canary), testSupportCleanRun("credential"))
	if _, err := world.send(args); SupportRefusalOf(err) != SupportRefusalSecretInMessage || !source.returnedCleared() {
		t.Fatal("agent could queue a registered credential or the scan retained its copy")
	}
	source.err = errors.New("unavailable")
	if _, err := world.send(world.harnessArgs("a draft", testSupportCleanRun("unreadable"))); !errors.Is(err, ErrComputeCustodyUnavailable) {
		t.Fatal("a failed scan released the draft")
	}
	world.pass()
	if len(world.service.snapshot()) != 0 {
		t.Fatal("a refused draft left the device")
	}
}
