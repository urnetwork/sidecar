//go:build sidecar_testhooks && !js

package computetest_test

import (
	"encoding/hex"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The rest of a member's import backend, which a preview never asks.
type unaskedImportHost struct {
	sidecar.ProgramImportHost
}

// A device whose policy is current, reading a pack's archives.
type featuredHost struct {
	unaskedImportHost
	*packReader
	gate *sidecar.ComputePolicyGate
}

func (self *featuredHost) FeaturedPolicyGate() *sidecar.ComputePolicyGate {
	return self.gate
}

func newFeaturedHost(t *testing.T) *featuredHost {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	policy, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := policy.Sign(policy.NewPolicy(1), computetest.FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	device, err := policy.NewDevice(&computetest.FakePolicyDeviceArgs{Release: signed})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := policy.NewBatch(&computetest.FakeTicketBatchArgs{PolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	clock.AdvanceTo(batch.Tickets[0].NotBefore())
	if _, err := device.Gate.OfferTicket(batch.Tickets[0].File); err != nil {
		t.Fatal(err)
	}
	return &featuredHost{packReader: &packReader{}, gate: device.Gate}
}

// The package takes the list as its release's own and reviews each skill at its pin, folder by folder; a pin whose
// folder has another licence than its signed one, or whose tree changed, is refused; an entry the package would never
// ship is refused before it is read; and restoring puts the shipped list back.
func TestFakeFeaturedReleaseIsReadByTheDevice(t *testing.T) {
	registry := newRegistry(t)
	host := newFeaturedHost(t)
	settings := sidecar.DefaultProgramSettings()
	settings.ImportHost = host
	shipped, err := sidecar.ProgramFeaturedSources()
	if err != nil {
		t.Fatal(err)
	}

	release := newFeatured(t, registry, nil)
	restore, err := release.Install()
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	skills, err := host.gate.FeaturedSkills()
	if err != nil || len(skills) != 3 {
		t.Fatalf("the device shows %d skills: %v", len(skills), err)
	}
	for _, review := range release.Reviews {
		host.files = newPack(t, review.Pin.Name, "/markers").Files
		preview, err := settings.PreviewFeaturedSkill(t.Context(), review.Pin.Name)
		if err != nil {
			t.Fatalf("%s: %v", review.Pin.Name, err)
		}
		if fields := preview.Reference.Fields; hex.EncodeToString(fields.TreeSha256) != review.Pin.TreeSha256 || len(fields.Licences) != len(review.Pin.Folders) {
			t.Fatalf("%s previews as %v", review.Pin.Name, fields)
		}
	}
	host.files = newPack(t, computetest.FakePackDocs, "/markers").At(1)
	if _, err := settings.PreviewFeaturedSkill(t.Context(), computetest.FakePackDocs); err == nil {
		t.Fatal("a tree that isn't the pin's was previewed")
	}
	restore()

	mislicensed := newFeatured(t, registry, func(skills map[string]*computetest.FakeFeaturedSkill) {
		skills[computetest.FakePackDocs].Licences = map[string]string{"skills/doc-tables": "MIT"}
	})
	restoreMislicensed, err := mislicensed.Install()
	if err != nil {
		t.Fatal(err)
	}
	defer restoreMislicensed()
	host.files = newPack(t, computetest.FakePackDocs, "/markers").Files
	if _, err := settings.PreviewFeaturedSkill(t.Context(), computetest.FakePackDocs); err == nil {
		t.Fatal("a folder under another licence than its signed one was previewed")
	}
	restoreMislicensed()

	unread := newFeatured(t, registry, func(skills map[string]*computetest.FakeFeaturedSkill) {
		skills[computetest.FakePackStack].Change = func(review *computetest.FakeFeaturedReview) { review.ReviewedScripts = false }
	})
	if _, err := unread.Install(); err == nil {
		t.Fatal("an entry whose scripts no person read was installed")
	}
	if after, err := sidecar.ProgramFeaturedSources(); err != nil || len(after) != len(shipped) {
		t.Fatalf("the shipped list is not back: %d entries, %v", len(after), err)
	}
}
