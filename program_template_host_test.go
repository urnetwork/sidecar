//go:build !ios_extension && !sidecar_http

// The fixture provides no shell, broker or live credential. Real signed
// config and restored config both determine the admitted sponsor and runner.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the provisioner's optional template capability is exercised.
// Calling a launch or a provider API on this source is a test failure.
type testTemplateProvision struct {
	EnclaveProvisionSource
	offer ProgramTemplateOffer
	reads int
}

func (self *testTemplateProvision) TemplateOffer(ctx context.Context, owner ProgramTemplateOwner, repository, task string) (*ProgramTemplateOffer, error) {
	self.reads++
	return &self.offer, ctx.Err()
}

func (self *testTemplateProvision) TemplateInstalled(ctx context.Context, owner ProgramTemplateOwner, revision Id, repository string, program, schedule Id, release string) (*ProgramTemplateResult, error) {
	if owner != self.offer.Owner || revision != self.offer.Revision || repository != self.offer.Repository {
		return nil, ErrProgramStandingNotCovered
	}
	return &ProgramTemplateResult{Program: program, Schedule: schedule, Branch: "ur/guardrails/install"}, ctx.Err()
}

// A price for drafts, as the device's own enclaves name one.
func (self *testTemplateProvision) TemplateQuote(ctx context.Context, owner ProgramTemplateOwner, revision Id, task string, model string) (ProgramTemplateDraftQuote, error) {
	return ProgramTemplateDraftQuote{Model: model, Label: "none", DisclosureId: "inference:example", DisclosureVersion: 1, ExtraNanoUsd: 7}, ctx.Err()
}

func (self *testTemplateProvision) OpenTemplateInstall(context.Context, ProgramTemplateCheckout) (ProgramTemplateInstaller, error) {
	panic("installation started during an unapproved read")
}

func (self *testTemplateProvision) OpenTemplateRun(context.Context, ProgramTemplateCheckout) (ProgramTemplateChecker, error) {
	panic("an unchecked caller started a scheduled occurrence")
}

// Use the same registered component lookup as a real resumed session.
func testTemplateEnrolled(t *testing.T, auth RecordAuthView, local Id, check func(context.Context, *Sidecar, *programTemplateHost, *EnclaveClient, *testTemplateProvision)) {
	t.Helper()
	device := &Sidecar{settings: &SidecarSettings{Program: DefaultProgramSettings()}}
	network := NewId()
	device.networkId = &network
	standing, err := newSidecarProgramStanding(device)
	if err != nil {
		t.Fatal(err)
	}
	// Cancel before closing the schedule and removing its registration.
	defer standing.unregister()
	defer standing.schedules.close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	record := &SidecarRecord{writer: &recordWriter{sidecarId: local, authFunc: func() RecordAuthView { return auth }}}
	standing.record = func() (*SidecarRecord, error) { return record, nil }
	host, ok := standing.program.TemplateHost.(*programTemplateHost)
	if !ok || host.device != device || host.standing != standing {
		t.Fatal("missing enrolled template reader")
	}
	client := &EnclaveClient{}
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveClientComponentName}, component: client},
	}})
	if _, err := host.session(ctx); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatal("missing launch host accepted", err)
	}
	source := &testTemplateProvision{}
	store := &EnclaveSettingsStore{}
	p := &EnclaveProvisioner{device: device, store: store, EnclaveProvisionSource: source}
	client.launch = &EnclaveLauncher{device: device, store: store, host: p}
	check(ctx, device, host, client, source)
}

// The same network id under a new enrollment is a different device
// session. Neither private receipts nor scheduler callbacks survive it.
func TestProgramTemplateEnrolledHost(t *testing.T) {
	net := newTestEnclaveNet(t)
	sponsor := net.sponsorDevice
	vault := NewId()
	net.mustPost(sponsor, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	runner := net.incarnation("template checks")
	net.mustPost(sponsor, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(runner, net.member, NewId()))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		auth := newConfigRecordAuth(phase.state, time.UnixMilli(phase.state.TimeMs()))
		for _, local := range []Id{sponsor.sidecarId, runner.sidecarId} {
			label := phase.name + "-" + local.String()
			testTemplateEnrolled(t, auth, local, func(ctx context.Context, device *Sidecar, host *programTemplateHost, client *EnclaveClient, source *testTemplateProvision) {
				owner := ProgramTemplateOwner{NetworkId: *device.networkId, DeviceId: local, MemberId: net.member, VaultId: vault}
				pin := ProgramSha256(sha256.Sum256([]byte("fixture artifact")))
				source.offer = ProgramTemplateOffer{Owner: owner, Revision: NewId(), Repository: "a/demo", Task: "checks", RunnerId: runner.sidecarId, Runner: "guest",
					Model: "fixture", Zone: "UTC", Base: "verified", Files: map[string]string{"a.go": ""}, ToolPins: map[string]ProgramSha256{"lint@1": pin}}
				open := func() (*ProgramTemplateRepository, error) { return host.TemplateRepository(ctx, "a/demo", "checks") }
				repo, err := open()
				if err != nil || repo == nil || repo.Installed == nil || (repo.OpenChecks != nil) != (local == runner.sidecarId) {
					t.Fatal(label, "wrong enrollment", err)
				}
				if repo.OpenChecks != nil {
					if _, err := repo.OpenChecks(ctx, ProgramTemplateRunScope{}); err == nil {
						t.Fatal(label, "unattributed job")
					}
				}
				// no draft runs, so none has a price, whether or not there is a computer to run the checks on
				source.offer.RunnerId, source.offer.Runner = Id{}, ""
				offers := []*ProgramTemplateRepository{repo}
				if bare, err := open(); local == runner.sidecarId {
					// an agents' computer reads the offers it is the runner of, and no other
					if !errors.Is(err, ErrProgramStandingNotCovered) {
						t.Fatal(label, "an offer with no computer, read by one of the agents'", err)
					}
				} else if err != nil {
					t.Fatal(label, err)
				} else {
					offers = append(offers, bare)
				}
				source.offer.RunnerId, source.offer.Runner = runner.sidecarId, "guest"
				for _, repo := range offers {
					if _, err := repo.DraftQuote("a-model"); !errors.Is(err, ErrProgramTemplateDraftsNotYet) {
						t.Fatal(label, "a model that drafts", err)
					}
					if _, err := repo.TeachOffer("a-library"); !errors.Is(err, ErrProgramTemplateDraftsNotYet) {
						t.Fatal(label, "a library to teach", err)
					}
				}
				repo.Files["a.go"] = "untrusted"
				if source.offer.Files["a.go"] != "" {
					t.Fatal(label, "mutable offer")
				}
				check := func(repo *ProgramTemplateRepository) error {
					_, err := repo.Installed(ctx, NewId(), NewId(), "release")
					return err
				}
				if err := check(repo); err != nil {
					t.Fatal(label, err)
				}
				source.offer.ToolPins["lint@1"] = ProgramSha256{}
				if old, ok := repo.ReleaseTool("lint", "1"); !ok || old != pin || check(repo) == nil {
					t.Fatal(label, "release substitution")
				}
				source.offer.ToolPins["lint@1"] = pin
				source.offer.RunnerId = sponsor.sidecarId
				if _, err := open(); err == nil {
					t.Fatal(label, "ordinary user was a runner")
				}
				source.offer.RunnerId = runner.sidecarId
				source.offer.Owner.VaultId = NewId()
				if _, err := open(); err == nil {
					t.Fatal(label, "wrong repository owner")
				}
				source.offer.Owner = owner
				source.offer.Files["A.go"] = ""
				if _, err := open(); err == nil {
					t.Fatal(label, "ambiguous paths")
				}
				delete(source.offer.Files, "A.go")
				before := source.reads
				next := *device.networkId
				device.networkId = &next
				if check(repo) == nil || source.reads != before {
					t.Fatal(label, "old handle used after re-enrollment")
				}
				fresh, err := open()
				if err != nil {
					t.Fatal(label, err)
				}
				client.launch = nil
				if check(fresh) == nil {
					t.Fatal(label, "removed registration")
				}
			})
		}
		expired := newConfigRecordAuth(phase.state, time.UnixMilli(phase.state.SidecarRow(runner.sidecarId).GetNotAfter()))
		testTemplateEnrolled(t, expired, runner.sidecarId, func(ctx context.Context, _ *Sidecar, host *programTemplateHost, _ *EnclaveClient, _ *testTemplateProvision) {
			if _, err := host.session(ctx); err == nil {
				t.Fatal(phase.name, "expired guest accepted")
			}
		})
	}
}
