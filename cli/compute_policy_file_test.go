//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A compute policy that sidecarctl built, unsigned, read by ur before anybody signs it: UR_COMPUTE_POLICY_FILE names it.
// The device takes it as its release's copy under test keys, at the test clock's day, and ur shows every text and tier
// that the file holds.
func TestUrReadsAComputePolicyFile(t *testing.T) {
	path := os.Getenv("UR_COMPUTE_POLICY_FILE")
	if path == "" {
		t.Skip("UR_COMPUTE_POLICY_FILE names no compute policy")
	}
	document, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := &sidecar.ComputePolicy{}
	if err := json.Unmarshal(document, policy); err != nil {
		t.Fatal(err)
	}
	fake, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "policy file"})
	if err != nil {
		t.Fatal(err)
	}
	start := sidecartest.DefaultClockStart()
	policy.NotAfterMs = start.Add(fake.Settings().PolicyLifetime).UnixMilli()
	for _, disclosure := range policy.Disclosures {
		disclosure.SinceMs = start.UnixMilli()
	}
	for _, tier := range policy.Tiers {
		tier.SinceMs = start.UnixMilli()
	}
	signed, err := fake.Sign(policy, computetest.FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestUrFollowWorldWithSettings(t, 1, func() *sidecar.SidecarSettings {
		settings := testUrSupportScopeSettings(sidecar.DefaultSidecarSettings())
		settings.Attest = sidecar.DefaultAttestSettings()
		settings.Attest.SetTestReleaseForTest(fake.Keys().Release.Public(), false, signed.Document, signed.Signature)
		return settings
	})
	running := world.host(world.networks[0], nil)
	store, err := running.ComputePolicyStore()
	if err != nil {
		t.Fatal(err)
	}
	if held := store.Newest(); held == nil || held.Version != policy.Version {
		t.Fatalf("the device holds %v, not version %d", held, policy.Version)
	}
	if ignored := store.IgnoredOptionalLines(); len(ignored) != 0 {
		t.Errorf("the device leaves out the lines %q", ignored)
	}
	daemon := world.daemon(running)
	run := func(args ...string) string {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		ctx, cancel := context.WithTimeout(world.ctx, time.Minute)
		defer cancel()
		if code := cli.main(ctx, append([]string{"ur"}, args...)); code != 0 {
			t.Errorf("ur %s exited %d: %s", strings.Join(args, " "), code, stderr)
		}
		t.Logf("ur %s\n%s", strings.Join(args, " "), stdout)
		return stdout.String()
	}
	listed := run("disclosures")
	for _, disclosure := range policy.Disclosures {
		if !strings.Contains(listed, disclosure.Id) {
			t.Errorf("ur disclosures lacks %s", disclosure.Id)
		}
	}
	if len(policy.Tiers) != 0 {
		page := run("models", "tiers")
		for _, tier := range policy.Tiers {
			if !strings.Contains(page, tier.Name) {
				t.Errorf("ur models tiers lacks %s (%s)", tier.Name, tier.Id)
			}
		}
	}
}
