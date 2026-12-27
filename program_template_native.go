//go:build !ios_extension && !sidecar_http

// The product's own ProgramTemplateProvider (DESIGN-COMPUTE §41.6 to §41.8, §41.29), on each device of a member and in
// the member's agents' enclave:
//
//	offer     a repository at one commit, the runner, the model and the release's pinned tools, for a preview
//	install   in the approved enclave alone: the checks with no model, and one branch, ur/<template>/install
//	run       in that enclave for a claimed occurrence: a private checkout, its checks and its evidence
//	receipt   the runner's own signed record that an install ended, never a file, a branch or a clock
//
// A member's other device previews and reads receipts. It never runs a check: opened there, an install only waits for
// the enclave's. What an approval fixed, its commit, model and runner, is what the enclave works with, so a push to
// main or a changed recommendation after the approval changes nothing the person didn't see.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
)

// What a signed approval already fixed of an offer. Only the approval's own reader and the runner's scheduler set it.
type programTemplateApproved struct {
	// "" for a run after the install, which works at main's tip as it starts.
	Base     string
	Model    string
	RunnerId Id
	Runner   string
}

// The context's key for it, which no caller outside this package can write.
type programTemplateApprovedKey struct{}

// The context a provider reads the approval's choices from.
func (self *programTemplateApproved) bind(ctx context.Context) context.Context {
	return context.WithValue(ctx, programTemplateApprovedKey{}, self)
}

// The approval's choices, an empty set for a preview.
func templateApproved(ctx context.Context) programTemplateApproved {
	if approved, _ := ctx.Value(programTemplateApprovedKey{}).(*programTemplateApproved); approved != nil {
		return *approved
	}
	return programTemplateApproved{}
}

// See the file header. Safe for concurrent use; each checkout it opens has one caller.
type programTemplateNative struct {
	device       *Sidecar
	settings     *ProgramSettings
	repositories *programTemplateRepositories
	tools        *programTemplateTools
	// The member's newest admitted agents' enclave and its name, zero for none.
	runner func(ctx context.Context, owner ProgramTemplateOwner) (Id, string, error)
	// The model the person's picks give a task, "" where they have to choose one.
	model func(ctx context.Context, task string) (string, error)
	// The agents' container of this device, an error where it serves none.
	container func() (HarnessContainer, error)
	// Whether the enclave may read the repository on evs and write to it now.
	writes func(repoId, runner Id) bool
	// A repository on a git host, through the person's one connection that reads it (program_template_native_hosted.go).
	hosted func(ctx context.Context, repository string) (programTemplateGitHost, error)
	// Where an install's branch and pull request go out.
	publisher func(args templatePullHostArgs) templatePublishHost
	// The install's ends in the member's signed history.
	installs programTemplateInstalls
	// What was read of a library that is to be taught.
	libraries programTemplateLibraryReads
}

var _ ProgramTemplateProvider = (*programTemplateNative)(nil)

// The provider of one Sidecar. It opens nothing before its first use.
func newProgramTemplateNative(sidecar *Sidecar, standing *ProgramStanding) *programTemplateNative {
	native := &programTemplateNative{device: sidecar, settings: &standing.program, installs: standing}
	native.repositories = newProgramTemplateRepositories(sidecar.EvsClient, native.settings)
	native.tools = newProgramTemplateTools(sidecar, native.settings)
	native.runner = native.newestRunner
	native.model = native.pickedModel
	native.container = native.agentsContainer
	native.writes = native.runnerWrites
	native.hosted = native.connectedHost
	native.publisher = newTemplatePublishHost
	native.repositories.kept = func() (SidecarStore, error) {
		return sidecar.LocalStore().Directory("template-branches", "template-branches")
	}
	return native
}

// Removes what the provider keeps on this device's disk for its reads.
func (self *programTemplateNative) Close() error {
	if self == nil {
		return nil
	}
	return self.repositories.Close()
}

// Whether this device can read the member's repositories at all.
func (self *programTemplateNative) available() bool {
	return self != nil && self.device.EvsClient() != nil
}

// The member's agents' enclave admitted last, by the network's config. The enclave itself answers itself.
func (self *programTemplateNative) newestRunner(ctx context.Context, owner ProgramTemplateOwner) (Id, string, error) {
	devices, err := self.device.programDevicesForRunner(owner.DeviceId)
	if err != nil {
		return Id{}, "", err
	}
	admitted := map[Id]uint64{}
	for _, row := range devices.Devices.Rows {
		admitted[recordIdOf(row.GetSidecarId())] = row.GetAdmittedAt()
	}
	var runner Id
	for _, reader := range ProgramCommunityReaders(devices.Devices) {
		if reader.Kind != ProgramCommunityReaderEnclave {
			continue
		}
		if reader.SidecarId == owner.DeviceId {
			runner = reader.SidecarId
			break
		}
		if runner == (Id{}) || admitted[runner] < admitted[reader.SidecarId] {
			runner = reader.SidecarId
		}
	}
	if runner == (Id{}) {
		return Id{}, "", nil
	}
	// the name is only a label: one this device can't read leaves the id, which names the same enclave
	name := runner.String()
	if given := self.device.templateRunnerLabel(ctx, runner); given != "" && programPlainText(given, false) {
		name = given
	}
	return runner, name, nil
}

// The enclave's own standing right on the repository by the network's config, which no approval of a template gives it.
func (self *programTemplateNative) runnerWrites(repoId, runner Id) bool {
	state, _, ok := listenersSidecarState(self.device)
	return ok && listenersRepoWriter(state, repoId, runner, self.device.settings.ClockOrReal().Now())
}

// The model a new run of the task takes by the person's saved picks, as the harness resolves it. A paid model is never
// chosen for them.
func (self *programTemplateNative) pickedModel(ctx context.Context, task string) (string, error) {
	settings, err := self.device.InferModelsSettings(ctx)
	if err != nil {
		return "", err
	}
	if settings.Unreadable {
		return "", nil
	}
	listing, err := self.device.inferModels(ctx, &InferModelsFilter{Task: task, All: true}, nil)
	if err != nil {
		return "", err
	}
	spec, err := inferTaskSpec(&HarnessAgentSpec{Task: task}, settings, listing)
	if errors.Is(err, ErrInferPickRequired) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return spec.Model, nil
}

// The container of the member's agents, which only an enclave's Harness has.
func (self *programTemplateNative) agentsContainer() (HarnessContainer, error) {
	harness, err := self.device.Harness()
	if err != nil {
		return nil, templatePassing(err, "The agents' container is not running.")
	}
	if harness.container == nil {
		return nil, templateRefusal(nil, "A template's checks run only in the member's agents' enclave.")
	}
	return harness.container, nil
}

// The files whose bytes a preview, an install or the guard compares: the checks' own configuration, every file any
// template of the release writes and what a check names as its config. The rest is offered by name alone. A file a
// template writes may not be a link: its preview would show the link's target as the file's text.
func templateOfferNames(tree *programTemplateTree) ([]string, error) {
	// the measured line goes at the end of AGENTS.md (§41.13)
	written, read := map[string]bool{"agents.md": true}, map[string]bool{}
	for _, program := range readTemplateRelease(templateReleaseFiles()) {
		for _, file := range program.Template.Install {
			written[strings.ToLower(file.Path)] = true
		}
		for _, check := range program.Template.Checks {
			for _, name := range check.Config {
				read[strings.ToLower(name)] = true
			}
		}
	}
	guard := &templateGuard{}
	names := []string{}
	for _, name := range tree.names() {
		key := strings.ToLower(name)
		if path.Base(key) == "codeowners" && tree.entries[name].CanonMode == EvsGitModeSymlink {
			// a gate says so when it is asked to name an owner there
			continue
		}
		if written[key] && tree.entries[name].CanonMode == EvsGitModeSymlink {
			return nil, templateRefusal(nil, "%s is a link in the repository, which a template doesn't write.", name)
		}
		if written[key] || read[key] || guard.controlled(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

// The offer's files at one commit, read once for that commit.
func (self *programTemplateNative) offered(ctx context.Context, place programTemplatePlace, tree *programTemplateTree) (map[string]string, error) {
	files := map[string]string{}
	for name := range tree.entries {
		files[name] = ""
	}
	names, err := templateOfferNames(tree)
	if err != nil {
		return nil, err
	}
	texts, err := self.repositories.texts(ctx, place, tree, names)
	if err != nil {
		return nil, err
	}
	maps.Copy(files, texts)
	return files, nil
}

// The repository, runner, model and pins for one task. Two reads of an unchanged repository answer the same offer.
func (self *programTemplateNative) TemplateOffer(ctx context.Context, owner ProgramTemplateOwner, repository, task string) (*ProgramTemplateOffer, error) {
	approved := templateApproved(ctx)
	place, err := self.place(ctx, repository)
	if err != nil {
		return nil, err
	}
	if place.host != nil {
		// said before the person approves anything, since the first run would only stop there
		if err := place.host.writable(ctx); err != nil {
			return nil, err
		}
	}
	tree, err := self.repositories.tree(ctx, place, approved.Base)
	if err != nil {
		return nil, err
	}
	files, err := self.offered(ctx, place, tree)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedEmpty, nil, "The repository has no files yet.")
	}
	offer := &ProgramTemplateOffer{Owner: owner, Repository: repository, Task: task, Base: tree.base, Files: files, Zone: cmp.Or(ProgramLocalZone(), "UTC"),
		RunnerId: approved.RunnerId, Runner: approved.Runner, Model: approved.Model, ToolPins: templateToolPins(releaseTemplateTools(self.settings.TemplateToolPlatform)),
		Hosted: place.host != nil, Connection: place.connection(), Actions: place.host != nil && place.host.actions()}
	if offer.RunnerId == (Id{}) {
		if offer.RunnerId, offer.Runner, err = self.runner(ctx, owner); err != nil {
			return nil, err
		}
	}
	// as above; one on a git host is the connection's to write, which the enclave has from the person (CO-43)
	if place.host == nil && offer.RunnerId != (Id{}) && !self.writes(place.repoId, offer.RunnerId) {
		return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedEnclave, []string{offer.Runner}, "%s can't write to this repository. Give it access as a writer first.", offer.Runner)
	}
	if offer.Model == "" {
		if offer.Model, err = self.model(ctx, task); err != nil {
			return nil, err
		}
	}
	if offer.Revision, err = offer.revision(); err != nil {
		return nil, err
	}
	return offer, nil
}

// An id over everything else the offer holds, so any change of it is another revision. A repository's bytes need not be
// text, so each file enters by its digest.
func (self *ProgramTemplateOffer) revision() (Id, error) {
	view := *self
	view.Revision, view.Files = Id{}, map[string]string{}
	for name, text := range self.Files {
		if text != "" {
			text = ProgramSha256(sha256.Sum256([]byte(text))).String()
		}
		view.Files[name] = text
	}
	raw, err := programCanonicalJson(&view)
	if err != nil {
		return Id{}, err
	}
	digest := sha256.Sum256(raw)
	return Id(digest[:len(Id{})]), nil
}

// The finished install of a release, from the runner's own signed records.
func (self *programTemplateNative) TemplateInstalled(ctx context.Context, owner ProgramTemplateOwner, revision Id, repository string, program, schedule Id, release string) (*ProgramTemplateResult, error) {
	end, err := self.installs.templateInstallEnd(ctx, program, schedule, release)
	if err != nil {
		return nil, err
	}
	if end == nil || !end.delivered() || end.repository != repository {
		return nil, fmt.Errorf("%w: %w", ErrProgramStandingNotCovered, ErrProgramTemplateNotInstalled)
	}
	return self.result(ctx, end)
}

// The person's view of one finished install. The record proves that it ended. What it found is in that record for a
// repository on a git host, whose commit must not name this member's records to its readers, and else in the commit.
func (self *programTemplateNative) result(ctx context.Context, end *programTemplateInstallEnd) (*ProgramTemplateResult, error) {
	result := &ProgramTemplateResult{Program: end.program, Schedule: end.schedule, Branch: end.branch}
	if record := end.record; record != nil {
		result.Parked, result.Draft, result.Findings, result.Pull, result.Words = record.Parked, !record.Parked, record.Findings, record.Pull, end.words
		return result, nil
	}
	place, err := self.place(ctx, end.repository)
	if err != nil {
		return nil, err
	}
	view, err := self.repositories.branch(ctx, place, end.branch)
	if err != nil {
		return nil, err
	}
	if view != nil && view.Commit != nil {
		if receipt := readTemplateReceipt(view.Commit.Message); receipt != nil && receipt.entry == end.entry && receipt.release == end.release {
			result.Parked, result.Findings = receipt.parked, receipt.findings
		}
	}
	if !result.Parked {
		result.Words = end.words
	}
	return result, nil
}

// Opens the install that an approval's schedule entry names: the work itself for its runner's own claim, and for every
// other caller only a view that waits for that claim's end.
func (self *programTemplateNative) OpenTemplateInstall(ctx context.Context, checkout ProgramTemplateCheckout) (ProgramTemplateInstaller, error) {
	if checkout.InstallEntryId == (Id{}) || checkout.Scope.RunId != (Id{}) {
		return nil, ErrProgramStandingNotCovered
	}
	claim, _ := ctx.Value(programTemplateInstallKey{}).(*programTemplateInstallClaim)
	if checkout.Owner.DeviceId != checkout.Scope.RunnerId || claim == nil || claim.entry != checkout.InstallEntryId {
		// it reads the record alone, so it opens no repository
		return &programTemplateNativeView{programTemplateNativeGuest: programTemplateNativeGuest{native: self, checkout: checkout}}, nil
	}
	guest, err := self.guest(ctx, checkout)
	if err != nil {
		return nil, err
	}
	if err := guest.enter(); err != nil {
		return nil, err
	}
	return &programTemplateNativeInstall{programTemplateNativeGuest: *guest, claim: claim}, nil
}

// Opens the checkout of one claimed run. The caller proved the claim; this proves that the checkout is here.
func (self *programTemplateNative) OpenTemplateRun(ctx context.Context, checkout ProgramTemplateCheckout) (ProgramTemplateChecker, error) {
	access, _ := ctx.Value(programTemplateRunKey{}).(*programTemplateRunAccess)
	if access == nil || access.start == nil || access.preview == nil || access.start.Approval == nil || checkout.Scope.RunId == (Id{}) ||
		checkout.Scope.RunId != access.start.RunId || checkout.Owner.DeviceId != checkout.Scope.RunnerId {
		return nil, ErrProgramStandingNotCovered
	}
	guest, err := self.guest(ctx, checkout)
	if err != nil {
		return nil, err
	}
	if err := guest.enter(); err != nil {
		return nil, err
	}
	return newProgramTemplateNativeRun(guest, access), nil
}

// The parts a checkout's guest shares, before anything of the container is used.
func (self *programTemplateNative) guest(ctx context.Context, checkout ProgramTemplateCheckout) (*programTemplateNativeGuest, error) {
	place, err := self.place(ctx, checkout.Scope.Repository)
	if err != nil {
		return nil, err
	}
	return &programTemplateNativeGuest{native: self, checkout: checkout, place: place}, nil
}

// One checkout of the provider's. One caller at a time.
type programTemplateNativeGuest struct {
	native   *programTemplateNative
	checkout ProgramTemplateCheckout
	place    programTemplatePlace
	sandbox  *programTemplateSandbox
	tree     *programTemplateTree
	texts    map[string]string
	pinned   map[string]*ProgramTemplateTool
	used     []*ProgramTemplateTool
	laid     bool
	// Whether an agent has worked for this checkout, and whether a suite has run its code since the tools were laid.
	attempted bool
	ran       bool
	closed    bool
}

// Takes the agents' container for this checkout's own directory there.
func (self *programTemplateNativeGuest) enter() error {
	container, err := self.native.container()
	if err != nil {
		return err
	}
	self.sandbox = newProgramTemplateSandbox(container, self.native.device.clock, self.native.settings, "")
	return nil
}

// The checkout still stands, on this device's current enrollment.
func (self *programTemplateNativeGuest) Current(ctx context.Context, checkout ProgramTemplateCheckout) error {
	if self.closed || checkout != self.checkout || !self.native.available() {
		return ErrProgramTemplateUnavailable
	}
	return ctx.Err()
}

// Removes the checkout from the container.
func (self *programTemplateNativeGuest) Close() error {
	if self.closed {
		return nil
	}
	self.closed = true
	if self.sandbox == nil {
		return nil
	}
	return self.sandbox.Close()
}

// The pinned artifact's bytes. Every tool read here is what the checks later find on their path, and no other.
func (self *programTemplateNativeGuest) Tool(ctx context.Context, name, version string) (io.ReadCloser, ProgramSha256, error) {
	if self.sandbox == nil {
		return nil, ProgramSha256{}, ErrProgramTemplateUnavailable
	}
	if self.pinned == nil {
		self.pinned = releaseTemplateTools(self.native.settings.TemplateToolPlatform)
	}
	key := templateToolKey(name, version)
	tool := self.pinned[key]
	if tool == nil {
		return nil, ProgramSha256{}, ErrProgramTemplateUnavailable
	}
	digest, _ := tool.digest()
	artifact, err := self.native.tools.artifact(ctx, tool)
	if err != nil {
		return nil, ProgramSha256{}, err
	}
	if !slices.Contains(self.used, tool) {
		self.used = append(self.used, tool)
		// one of the enclave's own is laid beside what stands
		self.laid = self.laid && tool.image != nil
	}
	return artifact, digest, nil
}

// The whole repository at the checkout's commit, its bytes read once.
func (self *programTemplateNativeGuest) files(ctx context.Context) (map[string]string, error) {
	if self.texts != nil {
		return maps.Clone(self.texts), nil
	}
	tree, err := self.native.repositories.tree(ctx, self.place, self.checkout.Scope.Base)
	if err != nil {
		return nil, err
	}
	texts, err := self.native.repositories.texts(ctx, self.place, tree, tree.names())
	if err != nil {
		return nil, err
	}
	self.tree, self.texts = tree, texts
	return maps.Clone(texts), nil
}

// Runs one check on its own copy of the tree, under the pinned commands alone.
func (self *programTemplateNativeGuest) check(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if err := self.lay(ctx, check, pin); err != nil {
		return nil, 0, err
	}
	self.ran = self.ran || self.attempted && check.Whole
	return self.sandbox.check(ctx, tree, self.tree, check, env)
}

// Puts the pinned commands where the next check finds them, that check's own among them, held to its pin.
func (self *programTemplateNativeGuest) lay(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256) error {
	tool := self.pinned[templateToolKey(check.Tool, check.Version)]
	if tool == nil || !slices.Contains(self.used, tool) {
		return ErrProgramTemplateUnavailable
	}
	if digest, ok := tool.digest(); !ok || digest != pin {
		return ErrProgramTemplateUnavailable
	}
	if self.ran && !check.Whole {
		// a suite's verdict rests on the work's own tests, and any other check's on nothing they could write to
		if err := self.renew(ctx); err != nil {
			return err
		}
	}
	if tool.image != nil {
		return self.native.tools.layImaged(ctx, self.sandbox, tool)
	}
	if !self.laid {
		archived := slices.DeleteFunc(slices.Clone(self.used), func(used *ProgramTemplateTool) bool { return used.image != nil })
		if err := self.native.tools.lay(ctx, self.sandbox, archived); err != nil {
			return err
		}
		self.laid = true
	}
	self.sandbox.checked = nil
	return nil
}

// Gives the checks that follow a directory of their own that nothing has run beside: their tools are laid again from the
// verified artifacts, and their home and scratch are empty.
func (self *programTemplateNativeGuest) renew(ctx context.Context) error {
	if err := self.sandbox.renew(ctx); err != nil {
		return err
	}
	self.laid, self.ran = false, false
	return nil
}
