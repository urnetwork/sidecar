//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the device's own enclaves offer a template (DESIGN-COMPUTE §41.6, §41.9). The person's agents' enclave runs the
// checks, over the connection that admitted it, and the repository is one of the network's own on EVS: an enclave
// reaches no outside host. Everything here is read anew at every call and nothing of it comes from the repository's
// configuration. An enclave shows no evidence of a chip, so nothing here says that one protects the work.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"math"
	"math/bits"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const templateRoomsComponentName = "program-template-rooms"

const (
	// How many repositories a device keeps a copy of while it is asked about them.
	templateRoomsGitCount = 4
	// How many offers it remembers, to know which repository a revision is of.
	templateRoomsOfferCount = 16

	// The most one attempt at a draft may read and write. Its session's budget holds it to that.
	templateDraftInputTokenCount  = 200_000
	templateDraftOutputTokenCount = 32_000
	// two sessions of at most two attempts (newProgramEvalDraftPlan)
	templateDraftAttemptCount = 4
)

// Registers the rooms, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(templateRoomsComponentName, func(sidecar *Sidecar) (*templateRooms, error) {
		return &templateRooms{device: sidecar, tools: releaseTemplateInventory(), openTool: openTemplateToolFile}, nil
	}, (*templateRooms).close)
}

// A device's part of the templates: the copies of the repositories, and in an enclave the service that runs the checks.
type templateRooms struct {
	device   *Sidecar
	tools    *templateToolInventory
	openTool templateToolOpener

	lock sync.Mutex
	// the last used comes last
	gits   []*templateGit
	offers []templateOfferKey
	room   *templateRoom
	closed bool
}

// What an offer was asked for with.
type templateOfferKey struct {
	revision   Id
	owner      ProgramTemplateOwner
	repository string
	task       string
}

// Keeps the offer as the newest, the oldest going first where there are too many.
func (self *templateRooms) remember(key templateOfferKey) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.offers = slices.DeleteFunc(self.offers, func(held templateOfferKey) bool { return held == key })
	self.offers = append(self.offers, key)
	if templateRoomsOfferCount < len(self.offers) {
		self.offers = slices.Delete(self.offers, 0, 1)
	}
}

// This device's rooms, an error where it has none.
func (self *Sidecar) templateRooms() (*templateRooms, error) {
	return sidecarComputeComponent[templateRooms](self, templateRoomsComponentName)
}

// Closes the room and what runs in it. None opens after that.
func (self *templateRooms) close() {
	self.lock.Lock()
	room := self.room
	self.closed, self.gits, self.room = true, nil, nil
	self.lock.Unlock()
	if room != nil {
		room.close()
	}
}

// The copy of a repository, of the EVS client that is current.
func (self *templateRooms) git(repoId Id) (*templateGit, error) {
	client := self.device.EvsClient()
	if client == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed {
		return nil, ErrProgramTemplateUnavailable
	}
	at := slices.IndexFunc(self.gits, func(git *templateGit) bool { return git.evs == client && git.repoId == repoId })
	git := &templateGit{evs: client, repoId: repoId}
	if 0 <= at {
		git = self.gits[at]
		self.gits = slices.Delete(self.gits, at, at+1)
	}
	self.gits = append(self.gits, git)
	if templateRoomsGitCount < len(self.gits) {
		self.gits = slices.Delete(self.gits, 0, 1)
	}
	return git, nil
}

// Whether this device can run templates at all: it may open enclaves of its own, and the release pins a check tool.
// It contacts no one, and says nothing of whether an enclave is on sale.
func (self *Sidecar) TemplatesProvided() bool {
	if self == nil || self.settings == nil || self.settings.Enclave == nil || self.settings.Enclave.Client == nil {
		return false
	}
	return self.settings.Enclave.Client.Provision != nil && len(releaseTemplateInventory().tools) != 0
}

// The verified state behind one answer, and whose it is.
type templateAuthority struct {
	state *ConfigState
	acl   *AclState
	auth  RecordAuthView
	// the enclave itself asks
	isRoom bool
}

// The exact enrollment an owner names, held against the verified config: this device's own, and either the member's
// device or their agents' enclave.
func (self *templateRoomProvider) templateAuthority(owner ProgramTemplateOwner) (*templateAuthority, error) {
	identity := self.device.Identity()
	enrollment := self.device.recordEnrollment()
	if identity == nil || enrollment == nil || *enrollment != owner.NetworkId || identity.NetworkId != owner.NetworkId ||
		identity.SidecarId != owner.DeviceId || owner.MemberId == (Id{}) || owner.VaultId == (Id{}) {
		return nil, ErrProgramTemplateUnavailable
	}
	state, err := self.device.verifiedConfigState()
	if err != nil || state.NetworkId() != owner.NetworkId {
		return nil, ErrProgramTemplateUnavailable
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, ErrProgramTemplateUnavailable
	}
	authority := &templateAuthority{state: state, acl: acl, auth: newConfigRecordAuth(state, self.device.clock.Now())}
	if admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(owner.DeviceId)); ok {
		member, vault, ok := recordProgramRunnerVault(authority.auth, owner.DeviceId)
		if !ok || !admission.Agents || member != owner.MemberId || vault != owner.VaultId || state.Suspended(owner.DeviceId) || state.Parked(owner.DeviceId) {
			return nil, ErrProgramTemplateUnavailable
		}
		authority.isRoom = true
		return authority, nil
	}
	if !(programVaultScope{memberId: owner.MemberId, vaultId: owner.VaultId}).permitsEntry(authority.auth, owner.DeviceId) {
		return nil, ErrProgramTemplateUnavailable
	}
	return authority, nil
}

// Whether a sidecar may read an ordinary repository, and with write whether it may push to it. A vault, a mailbox and
// the config are none.
func (self *templateRoomProvider) templateRepositoryRights(authority *templateAuthority, repoId Id, sidecarId Id, write bool) bool {
	repo := authority.acl.repos[repoId]
	if repo == nil || repo.deleted || repo.kind != protocol.RepoKind_REPO_KIND_GENERAL {
		return false
	}
	rights := authority.acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, self.device.clock.Now()).Rights
	return rights.Has(AclEvsRead) && (!write || rights.Has(AclEvsWrite))
}

// The person's agents' enclave that is to run a template.
type templateRunner struct {
	target EnclaveLifecycleTarget
	name   string
}

// The enclave as its file and the verified config have it now, nil where it can't take a template: it runs at Cathedral
// for agents, reached the last step of its start, is admitted, its tier is on, the policy pins its host, and it may
// write the repository.
func (self *templateRoomProvider) templateRunnerOf(ctx context.Context, authority *templateAuthority, file *EnclaveSettingsFile, memberId Id, repoId Id) (*templateRunner, error) {
	if role, known := enclaveSettingsRole(file.Role); !known || role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS || file.Provider != EnclaveProviderCathedral {
		return nil, nil
	}
	target, _, err := enclaveKeeperTarget(file, self.store.settings)
	if err != nil {
		// still starting, or none
		return nil, nil
	}
	if member, _, ok := recordProgramRunnerVault(authority.auth, target.SidecarId); !ok || member != memberId ||
		!self.admits(target) || !self.templateRepositoryRights(authority, repoId, target.SidecarId, true) {
		return nil, nil
	}
	if _, err := self.device.enclaveTierAllowed(ctx, file.Provider, ComputeLabel(file.Label)); err != nil {
		return nil, err
	}
	return &templateRunner{target: target, name: file.Name}, nil
}

// The runner for a repository, nil where the person has none that fits yet. The first by name, so that it stays the same
// one while nothing changed.
func (self *templateRoomProvider) templateRunner(ctx context.Context, authority *templateAuthority, owner ProgramTemplateOwner, repoId Id) (*templateRunner, error) {
	if authority.isRoom {
		// an enclave reads its own file alone
		admission, _ := ConfigRowEnclaveAdmission(authority.state.SidecarRow(owner.DeviceId))
		file, err := self.templateOwnFile(ctx, authority.state.SidecarRow(owner.DeviceId), admission, owner)
		if err != nil {
			return nil, err
		}
		runner, err := self.templateRunnerOf(ctx, authority, file, owner.MemberId, repoId)
		if err != nil {
			return nil, err
		}
		if runner == nil || runner.target.SidecarId != owner.DeviceId {
			return nil, ErrProgramTemplateUnavailable
		}
		return runner, nil
	}
	var found *templateRunner
	var refusal error
	err := self.store.walk(ctx, func(file *EnclaveSettingsFile) error {
		runner, err := self.templateRunnerOf(ctx, authority, file, owner.MemberId, repoId)
		if err != nil {
			// one that is switched off leaves another that isn't
			refusal = err
			return ctx.Err()
		}
		if runner != nil && (found == nil || cmp.Or(strings.Compare(runner.name, found.name), slices.Compare(runner.target.EnclaveId[:], found.target.EnclaveId[:])) < 0) {
			found = runner
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if found == nil && refusal != nil {
		return nil, refusal
	}
	return found, nil
}

// The settings file of the enclave that this daemon is. The enclave's id is the one its service was started with, and
// its tag proves it.
func (self *templateRoomProvider) templateOwnFile(ctx context.Context, row *bridge.SidecarRow, admission *ConfigEnclaveAdmission, owner ProgramTemplateOwner) (*EnclaveSettingsFile, error) {
	room, err := self.device.templateRoom()
	if err != nil {
		return nil, err
	}
	if row == nil || admission == nil || admission.EnclaveTagId != EnclaveIdTagAtom(room.enclaveId) {
		return nil, ErrProgramTemplateUnavailable
	}
	read, err := self.device.EnclaveDaemonSponsorReader(room.enclaveId, owner.DeviceId)
	if err != nil {
		return nil, err
	}
	settings, err := read(ctx)
	if err != nil {
		return nil, err
	}
	if settings == nil || settings.Enclave == nil || settings.Enclave.EnclaveId != room.enclaveId {
		return nil, ErrProgramTemplateUnavailable
	}
	return settings.Enclave, nil
}

// The gateway's model for a task: the one the person picked for it, else their default, else the picker's first. With
// model it is that one, which must still be allowed and on sale.
func (self *templateRoomProvider) templateModel(ctx context.Context, task string, model string) (string, error) {
	settings, err := self.device.InferModelsSettings(ctx)
	if err != nil || settings == nil {
		return "", ErrProgramTemplateUnavailable
	}
	router, err := self.device.InferRouter()
	if err != nil {
		return "", err
	}
	catalog, err := router.Catalog(ctx)
	if err != nil || catalog == nil {
		return "", ErrProgramTemplateUnavailable
	}
	listing := InferModelsListingOf(catalog, &InferModelsFilter{Task: task}, self.device.inferCurrentPolicy(), nil)
	table, err := self.device.pickerTable()
	if err != nil {
		return "", err
	}
	if listing.Picker, err = BuildInferPicker(listing, table, PickerTask(task), false, settings.Picks[task]); err != nil {
		return "", err
	}
	if model == "" {
		model = templatePickedModel(settings, listing.Picker, task)
	}
	if model == "" {
		return "", ErrProgramTemplateUnavailable
	}
	return programImportGatewayModel(settings, listing, model)
}

// One worker alone: a pair or a whole harness can't run a template.
func templatePickedModel(settings *InferModelsSettings, picker *InferPicker, task string) string {
	if choice := settings.Picks[task]; choice != "" {
		pair, ok := ParsePickerCombination(choice)
		if !ok || pair.Role != "" || pair.Mentor != "" {
			return ""
		}
		return pair.Worker
	}
	if settings.Default != "" || picker == nil {
		return settings.Default
	}
	for _, choice := range picker.Recommendations {
		if row := picker.Entry(choice); row != nil && row.Worker != nil && row.Mentor == nil && row.Role == "" && !row.WholeTask && row.Disabled == "" {
			return row.Worker.Name
		}
	}
	return ""
}

// The release's own paths, whose text a review shows beside what it writes.
var templateReleasePaths = sync.OnceValue(func() map[string]bool {
	paths := map[string]bool{}
	for _, program := range readTemplateRelease(templateRelease) {
		for _, file := range program.Template.Install {
			paths[file.Path] = true
		}
		for _, check := range program.Template.Checks {
			for _, name := range check.Config {
				paths[name] = true
			}
		}
	}
	return paths
})

// Whether a review reads the file's text: configuration, what a fix may not touch, an agent's rules and skills, and the
// repository's own tasks. The rest shows only that it is there.
func templatePreviewText(name string) bool {
	guard := &templateGuard{}
	leaf := strings.ToLower(name[strings.LastIndexByte(name, '/')+1:])
	if guard.controlled(name) || templateReleasePaths()[name] || leaf == "skill.md" || leaf == "claude.md" || leaf == "agents.md" {
		return true
	}
	// a tool's configuration beside the repository's root
	return !strings.Contains(name, "/") && (strings.HasPrefix(leaf, ".prettierrc") || strings.HasPrefix(leaf, "prettier.config.") ||
		strings.HasSuffix(leaf, ".ini") || strings.HasSuffix(leaf, ".toml") || strings.HasPrefix(leaf, "requirements") || leaf == "setup.cfg")
}

// The template's offer now, for model or with "" for the one the picker names.
func (self *templateRoomProvider) templateOffer(ctx context.Context, owner ProgramTemplateOwner, repository string, task string, model string) (*ProgramTemplateOffer, *templateRunner, error) {
	authority, err := self.templateAuthority(owner)
	if err != nil {
		return nil, nil, err
	}
	repoId, err := templateRepositoryId(repository)
	if err != nil {
		return nil, nil, err
	}
	if task == "" || !self.templateRepositoryRights(authority, repoId, owner.DeviceId, false) {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	runner, err := self.templateRunner(ctx, authority, owner, repoId)
	if err != nil {
		return nil, nil, err
	}
	pins, err := self.pins(ctx, ComputeRemoteEnclaveCreate)
	if err != nil {
		return nil, nil, err
	}
	image, err := pins.RoomImage(self.device.clock.Now().UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	rooms, err := self.device.templateRooms()
	if err != nil {
		return nil, nil, err
	}
	git, err := rooms.git(repoId)
	if err != nil {
		return nil, nil, err
	}
	tree, err := git.head(ctx)
	if err != nil {
		return nil, nil, err
	}
	texts, err := git.texts(ctx, tree.files, templatePreviewText)
	if err != nil {
		return nil, nil, err
	}
	files := map[string]string{}
	for name := range tree.files {
		files[name] = texts[name]
	}
	if model, err = self.templateModel(ctx, task, model); err != nil {
		return nil, nil, err
	}
	offer := &ProgramTemplateOffer{
		Owner: owner, Repository: repository, Task: task, Base: tree.commit.String(), Files: files, Model: model,
		Zone: self.device.clock.Now().Location().String(), ToolPins: rooms.tools.pins(),
	}
	if offer.Zone == "Local" || offer.Zone == "" {
		// a machine that names no zone counts in UTC, and the review asks
		offer.Zone = "UTC"
	}
	if runner != nil {
		offer.RunnerId, offer.Runner = runner.target.SidecarId, runner.name
	} else if offer.CreatePriceNanoUsd, err = self.templateCreatePrice(ctx); err != nil {
		return nil, nil, err
	}
	if offer.Revision, err = templateRevision(offer, runner, pins.DedicatedHost, image); err != nil {
		return nil, nil, err
	}
	// what was read must still be so
	if _, err := self.templateAuthority(owner); err != nil {
		return nil, nil, err
	}
	return offer, runner, ctx.Err()
}

// The least an hour of a new enclave costs. None on sale is no provider.
func (self *templateRoomProvider) templateCreatePrice(ctx context.Context) (uint64, error) {
	shapes, err := self.shapes(ctx)
	if err != nil {
		return 0, err
	}
	least := int64(0)
	for _, shape := range shapes {
		if least == 0 || shape.HourNanoUsd < least {
			least = shape.HourNanoUsd
		}
	}
	if least <= 0 {
		return 0, ErrEnclaveNoProvider
	}
	return uint64(least), nil
}

// What an offer rests on, in one id: the device and the enclave work it out alike, so either finds that the other saw
// something else. Which device asked and its clock's zone aren't in it.
func templateRevision(offer *ProgramTemplateOffer, runner *templateRunner, host string, image *EnclaveRoomImage) (Id, error) {
	basis := struct {
		NetworkId, MemberId, VaultId, RunnerId, EnclaveId Id
		Incarnation                                       uint64
		Repository, Task, Runner, Base, Model             string
		CreatePriceNanoUsd                                uint64
		ToolPins                                          map[string]ProgramSha256
		Host, Image                                       string
		ImageRoot                                         ProgramSha256
		ImageEndMs                                        int64
		Releases                                          map[string]string
	}{
		NetworkId: offer.Owner.NetworkId, MemberId: offer.Owner.MemberId, VaultId: offer.Owner.VaultId, RunnerId: offer.RunnerId,
		Repository: offer.Repository, Task: offer.Task, Runner: offer.Runner, Base: offer.Base, Model: offer.Model,
		CreatePriceNanoUsd: offer.CreatePriceNanoUsd, ToolPins: offer.ToolPins, Host: host, Image: image.Version,
		ImageRoot: image.PayloadRootSha256, ImageEndMs: image.ProfileExpiresMs, Releases: map[string]string{},
	}
	if runner != nil {
		basis.EnclaveId, basis.Incarnation = runner.target.EnclaveId, runner.target.Incarnation
	}
	for _, program := range readTemplateRelease(templateRelease) {
		basis.Releases[program.Template.Id] = program.Template.Sha256
	}
	raw, err := programCanonicalJson(&basis)
	if err != nil {
		return Id{}, err
	}
	digest := sha256.Sum256(append([]byte("sidecar template offer v1\n"), raw...))
	return IdFromBytes(digest[:len(Id{})])
}

// What the template would do in the repository, for the person to approve.
func (self *templateRoomProvider) TemplateOffer(ctx context.Context, owner ProgramTemplateOwner, repository string, task string) (*ProgramTemplateOffer, error) {
	offer, _, err := self.templateOffer(ctx, owner, repository, task, "")
	if err != nil {
		return nil, err
	}
	rooms, err := self.device.templateRooms()
	if err != nil {
		return nil, err
	}
	rooms.remember(templateOfferKey{revision: offer.Revision, owner: owner, repository: repository, task: task})
	return offer, nil
}

// The offer a revision was given for, as it is now. One that this device didn't give is refused.
func (self *templateRoomProvider) templateRevisionCurrent(ctx context.Context, owner ProgramTemplateOwner, revision Id, task string) (*ProgramTemplateOffer, *templateRunner, error) {
	rooms, err := self.device.templateRooms()
	if err != nil {
		return nil, nil, err
	}
	rooms.lock.Lock()
	at := slices.IndexFunc(rooms.offers, func(key templateOfferKey) bool {
		return key.revision == revision && key.owner == owner && key.task == task
	})
	key := templateOfferKey{}
	if 0 <= at {
		key = rooms.offers[at]
	}
	rooms.lock.Unlock()
	if at < 0 {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	return self.templateOfferAt(ctx, owner, revision, key.repository, task, "")
}

// The offer again, held to the revision a caller was given.
func (self *templateRoomProvider) templateOfferAt(ctx context.Context, owner ProgramTemplateOwner, revision Id, repository string, task string, model string) (*ProgramTemplateOffer, *templateRunner, error) {
	offer, runner, err := self.templateOffer(ctx, owner, repository, task, model)
	if err != nil {
		return nil, nil, err
	}
	if revision == (Id{}) || offer.Revision != revision {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	return offer, runner, nil
}

// A checkout as the offer and the release have it now. The task is the template's own, never the caller's.
func (self *templateRoomProvider) templateCheckout(ctx context.Context, target ProgramTemplateCheckout) (*ProgramTemplateOffer, *templateRunner, error) {
	program := releaseTemplate(target.Template)
	if program == nil || program.Template.Sha256 != target.ReleaseSha256 {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	offer, runner, err := self.templateOfferAt(ctx, target.Owner, target.Revision, target.Scope.Repository, program.Template.Task, target.Scope.Model)
	if err != nil {
		return nil, nil, err
	}
	if runner == nil || offer.RunnerId != target.Scope.RunnerId || offer.Base != target.Scope.Base || offer.Model != target.Scope.Model {
		return nil, nil, ErrProgramStandingNotCovered
	}
	return offer, runner, nil
}

// The drafting model's quote: its price in this network, for the most one session of it can take.
func (self *templateRoomProvider) TemplateQuote(ctx context.Context, owner ProgramTemplateOwner, revision Id, task string, model string) (ProgramTemplateDraftQuote, error) {
	none := ProgramTemplateDraftQuote{}
	if _, _, err := self.templateRevisionCurrent(ctx, owner, revision, task); err != nil {
		return none, err
	}
	model, err := self.templateModel(ctx, task, model)
	if err != nil {
		return none, err
	}
	standing, err := self.device.ProgramStanding()
	if err != nil {
		return none, err
	}
	label, err := standing.models.StandingModel(model)
	if err != nil {
		return none, err
	}
	price, err := self.device.ImportModelPrice(ctx, model)
	if err != nil {
		return none, err
	}
	extra, ok := templateDraftNanoUsd(price)
	if !ok {
		return none, ErrProgramTemplateUnavailable
	}
	return ProgramTemplateDraftQuote{Model: model, Label: string(label.Label), DisclosureId: label.DisclosureId, DisclosureVersion: label.DisclosureVersion, ExtraNanoUsd: extra}, nil
}

// The most the drafting sessions of one run can cost, at the model's price without a cached part.
func templateDraftNanoUsd(price ProgramImportModelPrice) (uint64, bool) {
	each, ok := templateTokensNanoUsd(price, templateDraftInputTokenCount, templateDraftOutputTokenCount)
	if !ok || each > math.MaxUint64/templateDraftAttemptCount {
		return 0, false
	}
	return each * templateDraftAttemptCount, true
}

// What tokens cost, rounded up, and false where the amount doesn't fit.
func templateTokensNanoUsd(price ProgramImportModelPrice, input uint64, output uint64) (uint64, bool) {
	if price.InputNanoUsdPerMillion <= 0 || price.OutputNanoUsdPerMillion <= 0 {
		return 0, false
	}
	total := uint64(0)
	for _, part := range [][2]uint64{{input, uint64(price.InputNanoUsdPerMillion)}, {output, uint64(price.OutputNanoUsdPerMillion)}} {
		high, low := bits.Mul64(part[0], part[1])
		if high != 0 || low > math.MaxUint64-total {
			return 0, false
		}
		total += low
	}
	return total/1_000_000 + min(1, total%1_000_000), true
}
