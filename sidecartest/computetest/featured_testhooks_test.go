//go:build sidecar_testhooks && !js

package computetest_test

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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

// A device with no enclave provider, whose gateway answers with the model it is asked for.
type featuredChoiceHost struct {
	*featuredHost
}

func (self *featuredChoiceHost) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	return nil, &sidecar.EnclaveNoProviderError{Gates: []string{"fixture"}}
}

func (self *featuredChoiceHost) GatewayModel(ctx context.Context, harness string, task string, model string) (string, error) {
	return cmp.Or(model, "fixture-model"), nil
}

// A person chooses a featured skill's model, size, network, idle stop and budget, as a link import's (§43.17's flags). What
// its signed review fixes is refused in words that say so, and nothing the person says moves it.
func TestFeaturedSkillTakesThePersonsShape(t *testing.T) {
	restore, err := newFeatured(t, newRegistry(t), nil).Install()
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	host := &featuredChoiceHost{featuredHost: newFeaturedHost(t)}
	host.files = newPack(t, computetest.FakePackDocs, "/markers").Files
	settings := sidecar.DefaultProgramSettings()
	settings.ImportHost = host
	plain, err := settings.DetectPack(t.Context(), &sidecar.ProgramPackRequest{Input: computetest.FakePackDocs})
	if err != nil {
		t.Fatal(err)
	}
	chosen, err := settings.DetectPack(t.Context(), &sidecar.ProgramPackRequest{Input: computetest.FakePackDocs, Options: sidecar.ProgramImportOptions{
		Model: "larger-model", Size: "cpu-4", Egress: "hosts", RuntimeHosts: []string{"docs.example"}, IdleStop: 60, SetupMinutes: 40, BudgetMonth: 10_000_000_000,
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := proto.Clone(plain.Reference.Fields).(*protocol.ImportFields)
	want.Model, want.Size, want.Egress, want.RuntimeHosts = "larger-model", "cpu-4", "hosts", []string{"docs.example"}
	want.IdleStop, want.SetupMinutes, want.BudgetMonth = 60, 40, 10_000_000_000
	if !proto.Equal(chosen.Reference.Fields, want) {
		t.Fatalf("the person's shape reads %v, want %v", chosen.Reference.Fields, want)
	}
	for _, request := range []*sidecar.ProgramPackRequest{
		{Ref: "v2"},
		{Options: sidecar.ProgramImportOptions{Name: "other"}},
		{Options: sidecar.ProgramImportOptions{Harness: "codex"}},
		{Options: sidecar.ProgramImportOptions{Repo: "edit"}},
		{Options: sidecar.ProgramImportOptions{Env: map[string]string{"FIXTURE": "1"}}},
		{Options: sidecar.ProgramImportOptions{Items: map[string]bool{"skills/doc-tables/SKILL.md": false}}},
		{Options: sidecar.ProgramImportOptions{SetupHosts: []string{"registry.example"}}},
	} {
		request.Input = computetest.FakePackDocs
		if _, err := settings.DetectPack(t.Context(), request); !errors.Is(err, sidecar.ErrProgramFeaturedChoice) {
			t.Fatalf("%+v: %v", request, err)
		}
	}
}

// A member with docskills installed from its featured pin, on a device where no enclave has a price.
type featuredUpdateHost struct {
	*featuredHost
	installed *sidecar.ProgramImportReference
	source    []byte
}

var errFeaturedUpdateNoOffer = errors.New("no enclave has a price here")

func (self *featuredUpdateHost) ListImports(ctx context.Context) ([]*sidecar.ProgramImportProgress, error) {
	return []*sidecar.ProgramImportProgress{{Phase: "ready", Reference: self.installed}}, nil
}

func (self *featuredUpdateHost) InstalledSource(ctx context.Context, enclave string, snapshot string, limit int64) ([]byte, error) {
	return self.source, nil
}

func (self *featuredUpdateHost) ImportCommits(ctx context.Context, source string, previous string, next string) ([]sidecar.ProgramImportCommit, error) {
	return nil, errFeaturedUpdateNoOffer
}

func (self *featuredUpdateHost) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	return nil, errFeaturedUpdateNoOffer
}

// A later release that signs its new pin's own licence goes on to the update's price. One that signs another licence than
// the pin's files carry is refused in the person's words, before anything is priced or replaced.
func TestFeaturedUpdateRefusesAnotherLicence(t *testing.T) {
	registry := newRegistry(t)
	host := &featuredUpdateHost{featuredHost: newFeaturedHost(t)}
	settings := sidecar.DefaultProgramSettings()
	settings.ImportHost = host
	pack := newPack(t, computetest.FakePackDocs, "/markers")
	next := strings.Repeat("d5", 20)
	pinned := func(at int, commit string, licences map[string]string) {
		t.Helper()
		restore, err := newFeatured(t, registry, func(skills map[string]*computetest.FakeFeaturedSkill) {
			skill := skills[computetest.FakePackDocs]
			skill.At, skill.Commit, skill.Licences = at, commit, licences
		}).Install()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restore)
		host.files = pack.At(at)
	}

	pinned(0, packCommit, nil)
	first, err := settings.PreviewFeaturedSkill(t.Context(), computetest.FakePackDocs)
	if err != nil {
		t.Fatal(err)
	}
	host.installed = first.Reference
	host.installed.Enclave, host.installed.Snapshot = sidecar.NewId().String(), strings.Repeat("a", 64)
	if host.source, err = pack.Files.TarGz(""); err != nil {
		t.Fatal(err)
	}

	pinned(1, next, nil)
	if _, err := settings.ReviewPackUpdate(t.Context(), computetest.FakePackDocs, nil); !errors.Is(err, errFeaturedUpdateNoOffer) {
		t.Fatalf("the reviewed licence did not reach the price: %v", err)
	}
	pinned(1, next, map[string]string{"skills/doc-tables": "MIT"})
	_, err = settings.ReviewPackUpdate(t.Context(), computetest.FakePackDocs, nil)
	if !errors.Is(err, sidecar.ErrProgramImportUpdateLicence) ||
		err.Error() != "This update doesn't match its reviewed licence, so it wasn't installed." {
		t.Fatalf("another licence than the reviewed one: %v", err)
	}
	if host.installed.Fields.Commit != packCommit {
		t.Fatalf("the refused update moved the import to %s", host.installed.Fields.Commit)
	}
}
