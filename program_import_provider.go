//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A personal installation uses the same enrolled provider, price catalog,
// approval host and admitted device as an ordinary agents' enclave.
package sidecar

import (
	"context"
	"maps"
	"reflect"
	"slices"
)

// Only an installed provisioner with all three capabilities may admit an
// import. Its authenticated guest channel is bound to one dedicated room.
// The public client, generic launchers and caller supplied transports lack it.
type programImportProvisionSource interface {
	EnclaveProvisionSource
	programImportLiveProvider
	programImportRuntimeProvider
	importImage() *programImportImage
	importReserve(ctx context.Context, claim programImportClaim) (programImportLease, error)
	importArchive(ctx context.Context, target EnclaveLifecycleTarget, entry Id, snapshot ProgramSha256, limit int64) ([]byte, error)
}

// The enrolled release binds its read-only inventory to the verified
// room image. Switches describe reviewed exact revisions only.
type programImportImage struct {
	root     ProgramSha256
	skills   []string
	switches map[programImportRevision][]ProgramImportSwitch
}

// Scope reviewed switches to the source and its digest.
type programImportRevision struct {
	source string
	digest ProgramSha256
}

// The provider durably reserves an exclusive subject under the approved
// effect key before provisioning. An update reuses the subject but never
// the old enclave. No program identifier serves as a billing credential.
type programImportClaim struct {
	networkId     Id
	memberId      Id
	deviceId      Id
	enclaveId     Id
	agentId       Id
	effectKey     ProgramSha256
	budget        uint64
	image         ProgramSha256
	previousEntry Id
	// The import's own name and the vault its snapshot is kept in.
	name    string
	vaultId Id
}

// The provisional lease exposes neither a general remote terminal nor
// access to other rooms. Rollback acts only on its unpublished reservation.
// The provider must retain uncertain outcomes for reconciliation.
type programImportLease interface {
	setupGuest(ctx context.Context, target EnclaveLifecycleTarget) (ProgramImportEnclave, error)
	rollback(ctx context.Context) error
}

// Retain the exact enrolled launcher. Replacing its registration invalidates
// all outstanding previews, personal controls and setup operations.
type programImportProvider struct {
	programImportLiveProvider
	programImportRuntimeProvider
	source   programImportProvisionSource
	launcher *EnclaveLauncher
	host     *EnclaveProvisioner
	image    *programImportImage
}

// Resolve import support from this device's enrolled launcher.
func (self *Sidecar) programImportServices() (*programImportProvider, error) {
	launch, err := self.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	return enrolledProgramImports(self, launch)
}

// Neither the public catalog nor a host with just an offer is an install service.
func enrolledProgramImports(member *Sidecar, launch *EnclaveLauncher) (*programImportProvider, error) {
	if member == nil || launch == nil || launch.device != member || launch.store == nil || launch.lifecycle == nil || launch.check == nil || launch.seal == nil {
		return nil, ErrEnclaveNoProvider
	}
	host, ok := launch.host.(*EnclaveProvisioner)
	if !ok || host == nil || host.device != member || host.store != launch.store || host.lifecycle != launch.lifecycle || host.gate == nil {
		return nil, ErrEnclaveNoProvider
	}
	source, ok := host.EnclaveProvisionSource.(programImportProvisionSource)
	if !ok || reflect.ValueOf(source).Kind() != reflect.Pointer || reflect.ValueOf(source).IsNil() {
		return nil, ErrEnclaveNoProvider
	}
	image := source.importImage()
	if image == nil || image.root == (ProgramSha256{}) || image.skills == nil {
		return nil, ErrEnclaveNoProvider
	}
	frozen := &programImportImage{root: image.root, skills: slices.Clone(image.skills), switches: map[programImportRevision][]ProgramImportSwitch{}}
	for revision, entries := range image.switches {
		frozen.switches[revision] = slices.Clone(entries)
	}
	return &programImportProvider{programImportLiveProvider: source, programImportRuntimeProvider: source, source: source, host: host, launcher: launch, image: frozen}, nil
}

// Invalidate the review if the enrolled launcher, provisioner or image inventory changes.
func (self *programImportProvider) current(member *Sidecar) error {
	if self == nil || member == nil || self.launcher == nil || self.host == nil || self.image == nil || self.source == nil {
		return ErrProgramImportUnavailable
	}
	active, err := member.EnclaveLauncher()
	if err != nil || active != self.launcher || active.host != self.host || active.device != member || self.host.EnclaveProvisionSource != self.source {
		return ErrProgramImportChanged
	}
	image := self.source.importImage()
	if image == nil || image.root != self.image.root || image.skills == nil || !slices.Equal(image.skills, self.image.skills) || !maps.EqualFunc(image.switches, self.image.switches, slices.Equal[[]ProgramImportSwitch]) {
		return ErrProgramImportChanged
	}
	return nil
}

// The models that an import or a template may start on where nobody names one, the first that fits taken (DESIGN-COMPUTE 43.10):
// the person's pick for task, else their default, else the picker's rows for it, the recommended ones first. A release
// without a table recommends none, and its rows then stand in the picker's own order. What is taken shows with its price
// before the person's yes, so none is used unasked. Each is one worker alone: a pair or a whole harness can't take the work.
func programGatewayChoices(settings *InferModelsSettings, picker *InferPicker, task string) []string {
	alone := func(id string) []string {
		row := picker.Entry(id)
		if row == nil || row.Disabled != "" || row.WholeTask || row.Role != "" || row.Mentor != nil || row.Worker == nil {
			return nil
		}
		return []string{row.Worker.Name}
	}
	if choice := settings.Picks[task]; choice != "" {
		if pair, ok := ParsePickerCombination(choice); !ok || pair.Role != "" || pair.Mentor != "" || picker == nil {
			return nil
		}
		return alone(choice)
	}
	if settings.Default != "" {
		return []string{settings.Default}
	}
	if picker == nil {
		return nil
	}
	names := []string{}
	for _, id := range picker.Recommendations {
		names = append(names, alone(id)...)
	}
	for _, row := range picker.Rows {
		names = append(names, alone(row.Id)...)
	}
	return names
}

// The first version permits only an exact, signed, priced gateway model
// capable of using tools. A personal plan or a picker pair cannot fill it. Without model it is the first of task's
// programGatewayChoices that does.
func programImportGatewayModel(settings *InferModelsSettings, listing *InferModelsListing, task string, model string) (string, error) {
	if settings == nil || settings.Unreadable || settings.Allow != nil && len(settings.Allow) == 0 || listing == nil {
		return "", ErrProgramImportUnavailable
	}
	names := []string{model}
	if model == "" {
		names = programGatewayChoices(settings, listing.Picker, task)
	}
	for _, name := range names {
		// Apply the device's model globs without importing the desktop gateway's grant store.
		if name == "" || settings.Allow != nil && !slices.ContainsFunc(settings.Allow, func(glob string) bool {
			return harnessModelsGlobMatch(glob, name)
		}) {
			continue
		}
		for _, entry := range listing.Entries {
			if entry != nil && entry.Signed && entry.Tools && entry.Unavailable == "" && entry.RefusedBy == "" && slices.Contains(entry.Names, name) &&
				(entry.Kind == InferCatalogKindTee || entry.Kind == InferCatalogKindDirect) && (settings.Tiers == nil || slices.Contains(settings.Tiers, entry.Tier)) {
				return name, nil
			}
		}
	}
	if model == "" {
		// nothing was reviewed that could have changed
		return "", ErrProgramImportUnavailable
	}
	return "", ErrProgramImportChanged
}

// The device reads metadata only. No inference request or sign-in is
// prepared by this lookup, even when a pack names a personal model.
func (self *programImportOwner) GatewayModel(ctx context.Context, harness, task, model string) (string, error) {
	if err := self.reviewing(ctx); err != nil {
		return "", err
	}
	if harness != "codex" && harness != "claude" || task != "build" {
		return "", ErrProgramImportTree
	}
	settings, err := self.member.InferModelsSettings(ctx)
	if err != nil {
		return "", err
	}
	router, err := self.member.InferRouter()
	if err != nil {
		return "", err
	}
	catalog, err := router.Catalog(ctx)
	if err != nil || catalog == nil || settings == nil {
		return "", ErrProgramImportUnavailable
	}
	// Build the picker from the existing catalog only. A review must not
	// publish a model, pull weights, or open a managed machine.
	listing := InferModelsListingOf(catalog, &InferModelsFilter{Task: task}, self.member.inferCurrentPolicy(), nil)
	if model == "" {
		table, err := self.member.pickerTable()
		if err != nil {
			return "", err
		}
		listing.Picker, err = BuildInferPicker(listing, table, PickerTask(task), false, settings.Picks[task])
		if err != nil {
			return "", err
		}
	}
	name, err := programImportGatewayModel(settings, listing, task, model)
	if err != nil {
		return "", err
	}
	if _, err = importModelPrice(ctx, self, name); err != nil {
		return "", err
	}
	return name, self.reviewing(ctx)
}

// Check the name, repository, monthly ceiling and, where this device can create one, permission for a remote enclave.
func (self *programImportOwner) AllowProgram(ctx context.Context, name, repo string, budget uint64) error {
	if err := self.reviewing(ctx); err != nil {
		return err
	}
	if !isDnsLowerLdhLabel(name) || len(name) > DefaultProgramImportSettings().NameMaxByteCount || budget == 0 ||
		repo != "none" && repo != "ask" && !importRepository(repo) {
		return ErrProgramImportTree
	}
	ceilings, err := self.member.programRunCeilings(ctx)
	if err != nil {
		return err
	}
	if ceilings == nil || ceilings.MonthNanoUsd != 0 && budget > ceilings.MonthNanoUsd {
		return ErrProgramImportChanged
	}
	if self.provider != nil {
		if err = self.provider.host.gate.RemoteWork(ctx, ComputeRemoteEnclaveCreate); err != nil {
			return err
		}
	}
	return self.reviewing(ctx)
}

// Copy the enrolled image's skill list so a caller cannot change the review.
func (self *programImportOwner) ImageSkills(ctx context.Context) []string {
	if self.current(ctx) != nil {
		return nil
	}
	return slices.Clone(self.provider.image.skills)
}

// Return a copy of the reviewed switches for this exact source and digest.
func (self *programImportOwner) ImportSwitches(ctx context.Context, source string, digest ProgramSha256) []ProgramImportSwitch {
	if self.current(ctx) != nil {
		return nil
	}
	return slices.Clone(self.provider.image.switches[programImportRevision{source: source, digest: digest}])
}

// Expose the member's policy only while the owner can read the installation.
func (self *programImportOwner) FeaturedPolicyGate() *ComputePolicyGate {
	if self.readable(context.Background()) != nil {
		return nil
	}
	gate, err := self.member.ComputePolicyGate()
	if err != nil {
		return nil
	}
	return gate
}
