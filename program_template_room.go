//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The templates' part of the person's agents' enclave (DESIGN-COMPUTE §41.8). Its daemon, outside the agents' container,
// installs a template for one of the person's devices: it lays the reviewed files over a fresh copy of the repository,
// runs the release's checks there, pushes the template's own branch and signs the receipt. Before every step it reads
// the offer, the release and the enrollment itself, so a device's word alone starts nothing here.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

var _ ProgramTemplateProvider = (*enclaveRoomHost)(nil)

// What a template's room is made of.
type templateRoomArgs struct {
	device    *Sidecar
	container HarnessContainer
	enclaveId Id
	// fails once the daemon's binding to the person's vault has ended or changed
	current func(context.Context) error
	// whether a sidecar is one of the person's own devices
	permits func(peer Id) bool
}

// The room in an enclave in which a template's checks run, for one device's schedules.
type templateRoom struct {
	templateRoomArgs
	rooms  *templateRooms
	ctx    context.Context
	cancel context.CancelFunc
	// A check takes the machine for itself, so one checkout is open at a time.
	turn chan struct{}

	lock sync.Mutex
	// the installations and runs that are open
	open   map[io.Closer]bool
	closed bool
}

// Starts the service of an enclave's daemon. The caller closes it with its binding.
func openTemplateRoom(ctx context.Context, args templateRoomArgs) (*templateRoom, error) {
	if args.device == nil || args.container == nil || args.enclaveId == (Id{}) || args.current == nil || args.permits == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	rooms, err := args.device.templateRooms()
	if err != nil {
		return nil, err
	}
	room := &templateRoom{templateRoomArgs: args, rooms: rooms, turn: make(chan struct{}, 1), open: map[io.Closer]bool{}}
	room.ctx, room.cancel = context.WithCancel(ctx)
	rooms.lock.Lock()
	defer rooms.lock.Unlock()
	if rooms.closed || rooms.room != nil {
		room.cancel()
		return nil, ErrProgramTemplateUnavailable
	}
	rooms.room = room
	return room, nil
}

// Ends every installation and run and takes the checkouts away.
func (self *templateRoom) close() {
	self.cancel()
	self.rooms.lock.Lock()
	if self.rooms.room == self {
		self.rooms.room = nil
	}
	self.rooms.lock.Unlock()
	self.lock.Lock()
	open := slices.Collect(maps.Keys(self.open))
	self.closed = true
	self.lock.Unlock()
	for _, work := range open {
		work.Close()
	}
}

// Has work closed with the service. The answer's end forgets it, once it is closed.
func (self *templateRoom) hold(work io.Closer) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed {
		return ErrProgramTemplateUnavailable
	}
	self.open[work] = true
	return nil
}

// The work has closed itself, so the room needn't.
func (self *templateRoom) forget(work io.Closer) {
	self.lock.Lock()
	defer self.lock.Unlock()
	delete(self.open, work)
}

// A context that ends with ctx and with the service.
func (self *templateRoom) within(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(self.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// Waits for the one checkout's turn. done gives it back, once.
func (self *templateRoom) enter(ctx context.Context) (done func(), err error) {
	select {
	case self.turn <- struct{}{}:
		return sync.OnceFunc(func() { <-self.turn }), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-self.ctx.Done():
		return nil, ErrProgramTemplateUnavailable
	}
}

// The provider that this device's launcher holds.
func templateProviderOf(device *Sidecar) (*enclaveRoomHost, error) {
	launch, err := device.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	provisioner, ok := launch.host.(*EnclaveProvisioner)
	if !ok || provisioner == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	host, ok := provisioner.EnclaveProvisionSource.(*enclaveRoomHost)
	if !ok || host == nil || host.device != device {
		return nil, ErrProgramTemplateUnavailable
	}
	return host, nil
}

// A checkout as this enclave has it: the same but for who asks.
func (self *templateRoom) own(target ProgramTemplateCheckout) (ProgramTemplateCheckout, error) {
	identity := self.device.Identity()
	if identity == nil || target.Scope.RunnerId != identity.SidecarId {
		return ProgramTemplateCheckout{}, ErrProgramTemplateUnavailable
	}
	target.Owner.DeviceId = identity.SidecarId
	return target, nil
}

// Refuses a checkout that this enclave wouldn't offer now in the same words.
func (self *templateRoom) check(ctx context.Context, target ProgramTemplateCheckout) (*enclaveRoomHost, *templateRunner, error) {
	if self.ctx.Err() != nil {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	if err := self.current(ctx); err != nil {
		return nil, nil, err
	}
	own, err := self.own(target)
	if err != nil {
		return nil, nil, err
	}
	host, err := templateProviderOf(self.device)
	if err != nil {
		return nil, nil, err
	}
	_, runner, err := host.templateCheckout(ctx, own)
	if err != nil {
		return nil, nil, err
	}
	if runner.target.EnclaveId != self.enclaveId {
		return nil, nil, ErrProgramTemplateUnavailable
	}
	return host, runner, nil
}

// A fresh checkout of the base with nothing but its one commit, and what it holds.
type templateRoomTree struct {
	guest *templateGuest
	files map[string]string
	modes map[string]uint32
	links map[string]string
}

// The base's files and links, whole.
func (self *templateRoom) base(ctx context.Context, repository string, base string) (*templateRoomTree, error) {
	repoId, err := templateRepositoryId(repository)
	if err != nil {
		return nil, err
	}
	git, err := self.rooms.git(repoId)
	if err != nil {
		return nil, err
	}
	head, err := git.head(ctx)
	if err != nil {
		return nil, err
	}
	if head.commit.String() != base {
		return nil, ErrProgramTemplateUnavailable
	}
	tree := &templateRoomTree{modes: map[string]uint32{}}
	if tree.files, err = git.texts(ctx, head.files, nil); err != nil {
		return nil, err
	}
	if tree.links, err = git.texts(ctx, head.links, nil); err != nil {
		return nil, err
	}
	for name, file := range head.files {
		tree.modes[name] = file.mode
	}
	return tree, nil
}

// Lays files over the base in a guest of their own. The caller closes the guest.
func (self *templateRoom) checkout(ctx context.Context, tree *templateRoomTree, files map[string]string) (*templateGuest, error) {
	guest, err := openTemplateGuest(ctx, self.container)
	if err != nil {
		return nil, err
	}
	links := map[string]string{}
	for name, to := range tree.links {
		if _, over := files[name]; !over {
			links[name] = to
		}
	}
	if err = guest.put(ctx, files, tree.modes, links); err == nil {
		err = guest.commit(ctx)
	}
	if err != nil {
		guest.Close()
		return nil, err
	}
	return guest, nil
}

// One of the release's checks in a guest, with its own tool and nothing else added.
func (self *templateRoom) runCheck(ctx context.Context, guest *templateGuest, template string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	program := releaseTemplate(template)
	if program == nil || !slices.ContainsFunc(program.Template.Checks, func(held ProgramTemplateCheck) bool { return reflect.DeepEqual(held, check) }) || check.Seconds <= 0 {
		return nil, 0, ErrProgramStandingNotCovered
	}
	stack, err := self.rooms.tools.stack(check.Tool, check.Version)
	if err != nil {
		return nil, 0, err
	}
	tool := stack[len(stack)-1]
	if tool.Sha256 != pin {
		return nil, 0, ErrProgramStandingNotCovered
	}
	settings := self.device.settings.Program
	limited, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.device.clock.AfterFunc(time.Duration(check.Seconds)*time.Second, cancel)
	defer stop()
	folders, drop, err := guest.lay(limited, stack, self.rooms.openTool, settings.TemplateToolMaxByteCount)
	if err != nil {
		return nil, 0, err
	}
	defer drop()
	output, exit, err := guest.check(limited, check.Command, env, folders, tool.Report, settings.TemplateOutputMaxByteCount)
	if err != nil && ctx.Err() == nil && limited.Err() != nil {
		return nil, 0, fmt.Errorf("%w: %s took longer than its limit", errTemplateReport, check.Tool)
	}
	return output, exit, err
}

// One installation for one of the person's devices, or for the enclave itself.
type templateRoomInstall struct {
	room   *templateRoom
	target ProgramTemplateCheckout
	// the files that the person approved
	planned map[string]string

	lock    sync.Mutex
	done    func()
	tree    *templateRoomTree
	changes map[string]string
	closed  bool
}

var _ ProgramTemplateInstaller = (*templateRoomInstall)(nil)

// Opens the installation of a template that the person approved, and of no other.
func (self *templateRoom) install(ctx context.Context, target ProgramTemplateCheckout) (*templateRoomInstall, error) {
	if target.InstallEntryId == (Id{}) || target.Scope.RunId != (Id{}) || target.Scope.ScheduleId == (Id{}) || target.Scope.ProgramId == (Id{}) || target.Scope.ApprovalId == (Id{}) {
		return nil, ErrProgramStandingNotCovered
	}
	if _, _, err := self.check(ctx, target); err != nil {
		return nil, err
	}
	planned, err := self.approved(ctx, target)
	if err != nil {
		return nil, err
	}
	install := &templateRoomInstall{room: self, target: target, planned: planned}
	if err := self.hold(install); err != nil {
		return nil, err
	}
	return install, nil
}

// The files that the person's signed approval lets this installation write, worked out here from their own records: a
// device names the approval, and what it sends has to be the same.
func (self *templateRoom) approved(ctx context.Context, target ProgramTemplateCheckout) (map[string]string, error) {
	standing, err := self.device.ProgramStanding()
	if err != nil {
		return nil, err
	}
	scope := target.Scope
	active, err := standing.templateActivation(ctx, scope.ScheduleId, target.InstallEntryId)
	if err != nil {
		return nil, err
	}
	grant, err := ParseProgramScheduleAction(active.canonical, &standing.actions)
	if err != nil {
		return nil, err
	}
	preview := active.preview
	if grant.Template == nil || active.approvalId != scope.ApprovalId || grant.Schedule.ProgramId != scope.ProgramId ||
		grant.Schedule.ProgramEntryId != scope.EntryId || preview.Template != target.Template || preview.Sha256 != target.ReleaseSha256 ||
		preview.Repository != scope.Repository || preview.Base != scope.Base || preview.RunnerId != scope.RunnerId || preview.Model != scope.Model {
		return nil, ErrProgramStandingNotCovered
	}
	return (&programTemplateInstall{preview: preview}).planned(), nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomInstall) Current(ctx context.Context, target ProgramTemplateCheckout) error {
	self.lock.Lock()
	closed := self.closed
	self.lock.Unlock()
	if closed || target != self.target {
		return ErrProgramStandingNotCovered
	}
	_, _, err := self.room.check(ctx, target)
	return err
}

// The tool's bytes as the image holds them. Whoever reads them compares them with the pin.
func (self *templateRoomInstall) Tool(ctx context.Context, tool string, version string) (io.ReadCloser, ProgramSha256, error) {
	if err := self.Current(ctx, self.target); err != nil {
		return nil, ProgramSha256{}, err
	}
	return self.room.tool(tool, version)
}

// The tool's bytes at one version of the release, with their hash.
func (self *templateRoom) tool(tool string, version string) (templateToolSource, ProgramSha256, error) {
	stack, err := self.rooms.tools.stack(tool, version)
	if err != nil {
		return nil, ProgramSha256{}, err
	}
	last := stack[len(stack)-1]
	source, err := self.rooms.openTool(last)
	if err != nil {
		return nil, ProgramSha256{}, err
	}
	return source, last.Sha256, nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomInstall) Prepare(ctx context.Context, files map[string]string) error {
	ctx, cancel := self.room.within(ctx)
	defer cancel()
	if err := self.Current(ctx, self.target); err != nil {
		return err
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.tree != nil || !maps.Equal(files, self.planned) {
		return ErrProgramStandingNotCovered
	}
	done, err := self.room.enter(ctx)
	if err != nil {
		return err
	}
	tree, err := self.room.base(ctx, self.target.Scope.Repository, self.target.Scope.Base)
	if err == nil && !templateGuestPaths(tree.files, tree.links, files) {
		err = ErrProgramInvalid
	}
	if err == nil {
		tree.guest, err = self.room.checkout(ctx, tree, tree.files)
	}
	if err != nil {
		done()
		return err
	}
	// The reviewed files come after the commit, so that a check of what changed sees them.
	if err := tree.guest.put(ctx, files, tree.modes, nil); err != nil {
		tree.guest.Close()
		done()
		return err
	}
	self.done, self.tree = done, tree
	return nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomInstall) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	ctx, cancel := self.room.within(ctx)
	defer cancel()
	if err := self.Current(ctx, self.target); err != nil {
		return nil, 0, err
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.tree == nil || self.changes != nil {
		return nil, 0, ErrProgramStandingNotCovered
	}
	return self.room.runCheck(ctx, self.tree.guest, self.target.Template, check, pin, env)
}

// Everything that differs from the base. Files that git leaves out of a commit are a check's own, except the reviewed
// ones. A file that went away can't be proposed.
func (self *templateRoomInstall) Changes(ctx context.Context) (map[string]string, error) {
	ctx, cancel := self.room.within(ctx)
	defer cancel()
	if err := self.Current(ctx, self.target); err != nil {
		return nil, err
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.tree == nil {
		return nil, ErrProgramStandingNotCovered
	}
	changes, err := self.tree.changes(ctx, self.planned)
	if err != nil {
		return nil, err
	}
	self.changes = changes
	return maps.Clone(changes), nil
}

// The files that are new or changed: of the new ones those that were planned or that the guest keeps. An error where
// one is gone.
func (self *templateRoomTree) changes(ctx context.Context, planned map[string]string) (map[string]string, error) {
	now, err := self.guest.read(ctx, self.links)
	if err != nil {
		return nil, err
	}
	kept, err := self.guest.kept(ctx)
	if err != nil {
		return nil, err
	}
	for name := range self.files {
		if _, stands := now[name]; !stands {
			return nil, ErrProgramInvalid
		}
	}
	changes := map[string]string{}
	for name, text := range now {
		before, stood := self.files[name]
		_, reviewed := planned[name]
		if (!stood || before != text) && (kept[name] || stood || reviewed) {
			changes[name] = text
		}
	}
	return changes, nil
}

// What the enclave signs for one installation. It has no time and no commit in it, so that writing it again after a lost
// answer gives the same text.
type templateReceipt struct {
	Format     int                   `json:"format"`
	Template   string                `json:"template"`
	Release    string                `json:"release"`
	EntryId    Id                    `json:"entry_id"`
	ApprovalId Id                    `json:"approval_id"`
	Repository string                `json:"repository"`
	Base       string                `json:"base"`
	Result     ProgramTemplateResult `json:"result"`
}

const (
	templateReceiptByteCount = 16 << 10
	// the last line of the installation's commit message
	templateReceiptTrailer = "Install-Receipt: "
)

// The branch that has the template's receipts.
func templateReceiptBranch(template string) string { return "ur/" + template + "/receipts" }

// Where the receipts of one release under one schedule are.
func templateReceiptFolder(scheduleId Id, release string) string {
	return scheduleId.String() + "/" + release
}

// Where the checkout's receipt is.
func templateReceiptPath(target ProgramTemplateCheckout) string {
	return templateReceiptFolder(target.Scope.ScheduleId, target.ReleaseSha256) + "/" + target.InstallEntryId.String() + ".json"
}

// A receipt from its file, refusing one that is too long or has members nobody knows.
func readTemplateRoomReceipt(text string) (*templateReceipt, error) {
	receipt := &templateReceipt{}
	if len(text) > templateReceiptByteCount || strictProgramJson([]byte(text), receipt) != nil || receipt.Format != 1 {
		return nil, ErrProgramStandingHistoryUnproved
	}
	return receipt, nil
}

// Whether a receipt is this installation's.
func (self *templateReceipt) of(target ProgramTemplateCheckout) bool {
	return self.Template == target.Template && self.Release == target.ReleaseSha256 && self.EntryId == target.InstallEntryId &&
		self.ApprovalId == target.Scope.ApprovalId && self.Repository == target.Scope.Repository && self.Base == target.Scope.Base &&
		self.Result.Program == target.Scope.ProgramId && self.Result.Schedule == target.Scope.ScheduleId
}

// The signed receipt, nil where the installation wasn't delivered. Where only its branch arrived, that commit carries
// the same receipt, and the enclave files it now.
func (self *templateRoomInstall) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	if err := self.Current(ctx, self.target); err != nil {
		return nil, err
	}
	host, runner, err := self.room.check(ctx, self.target)
	if err != nil {
		return nil, err
	}
	repo, err := host.templateRepo(self.target.Scope.Repository)
	if err != nil {
		return nil, err
	}
	name := templateReceiptPath(self.target)
	text, signerId, err := templateBranchFile(ctx, repo, templateReceiptBranch(self.target.Template), name, templateReceiptByteCount)
	if err != nil {
		return nil, err
	}
	if text != "" {
		receipt, err := readTemplateRoomReceipt(text)
		if err != nil || signerId != runner.target.SidecarId || !receipt.of(self.target) {
			return nil, ErrProgramStandingHistoryUnproved
		}
		return &receipt.Result, nil
	}
	receipt, text, err := self.branchReceipt(ctx, host, runner)
	if err != nil || receipt == nil {
		return nil, err
	}
	if err := writeTemplateBranchFile(ctx, repo, templateReceiptBranch(self.target.Template), name, text, runner.name); err != nil {
		return nil, err
	}
	return &receipt.Result, nil
}

// The receipt that the pushed branch's one commit carries, nil where there is no such branch or it is another's.
func (self *templateRoomInstall) branchReceipt(ctx context.Context, host *enclaveRoomHost, runner *templateRunner) (*templateReceipt, string, error) {
	repoId, err := templateRepositoryId(self.target.Scope.Repository)
	if err != nil {
		return nil, "", err
	}
	git, err := self.room.rooms.git(repoId)
	if err != nil {
		return nil, "", err
	}
	branch := "ur/" + self.target.Template + "/install"
	commit, err := git.commitAt(ctx, branch)
	if err != nil || commit == nil {
		return nil, "", err
	}
	_, text, found := strings.Cut(strings.TrimRight(string(commit.Message), "\n"), "\n"+templateReceiptTrailer)
	if !found || len(commit.ParentOids) != 1 || commit.ParentOids[0].String() != self.target.Scope.Base {
		return nil, "", nil
	}
	receipt, err := readTemplateRoomReceipt(text)
	if err != nil || !receipt.of(self.target) {
		return nil, "", nil
	}
	// anyone may write such a message, so the push has to be this enclave's
	_, signerId, err := templateBranchFile(ctx, host.device.EvsClient().Repo(repoId), branch, templateBaselinePath(self.target.Template), int64(self.room.device.settings.Program.TemplateOutputMaxByteCount))
	if err != nil {
		return nil, "", err
	}
	if signerId != runner.target.SidecarId {
		return nil, "", ErrProgramStandingHistoryUnproved
	}
	return receipt, text, nil
}

// Where the repository has the state that the template's findings are held against.
func templateBaselinePath(template string) string { return ".ur/" + template + "/baseline.json" }

// Pushes the reviewed files as one commit on the base and signs the receipt. What is pushed is what this enclave read
// back from its own checkout, with the baseline beside it.
func (self *templateRoomInstall) Commit(ctx context.Context, target ProgramTemplateCheckout, delivery *ProgramTemplateDelivery) error {
	ctx, cancel := self.room.within(ctx)
	defer cancel()
	if err := self.Current(ctx, target); err != nil {
		return err
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.changes == nil || delivery == nil {
		return ErrProgramStandingNotCovered
	}
	expected := maps.Clone(self.changes)
	baseline, ok := delivery.Files[templateBaselinePath(target.Template)]
	expected[templateBaselinePath(target.Template)] = baseline
	result := delivery.Result
	if !ok || !maps.Equal(expected, delivery.Files) || result.Program != target.Scope.ProgramId || result.Schedule != target.Scope.ScheduleId ||
		result.Pending != "" || result.DraftChange || result.Draft || delivery.Draft || result.Branch != delivery.Branch || result.Parked != delivery.Parked ||
		delivery.Branch != "ur/"+target.Template+"/install" || !programPlainText(delivery.Title, false) {
		return ErrProgramStandingNotCovered
	}
	receipt := &templateReceipt{Format: 1, Template: target.Template, Release: target.ReleaseSha256, EntryId: target.InstallEntryId, ApprovalId: target.Scope.ApprovalId,
		Repository: target.Scope.Repository, Base: target.Scope.Base, Result: result}
	raw, err := programCanonicalJson(receipt)
	if err != nil {
		return err
	}
	host, runner, err := self.room.check(ctx, target)
	if err != nil {
		return err
	}
	repo, err := host.templateRepo(target.Scope.Repository)
	if err != nil {
		return err
	}
	git, err := self.room.rooms.git(repo.repoId)
	if err != nil {
		return err
	}
	head, err := git.head(ctx)
	if err != nil {
		return err
	}
	if head.commit.String() != target.Scope.Base {
		return ErrProgramTemplateUnavailable
	}
	files := map[string]*string{}
	for name, text := range delivery.Files {
		files[name] = &text
	}
	change := &templateGitChange{branch: delivery.Branch, files: files, message: delivery.Title + "\n\n" + templateReceiptTrailer + string(raw), author: runner.name}
	if _, err := git.push(ctx, head.commit, change); err != nil {
		return err
	}
	return writeTemplateBranchFile(ctx, repo, templateReceiptBranch(target.Template), templateReceiptPath(target), string(raw), runner.name)
}

// Takes the checkout away and gives the turn back.
func (self *templateRoomInstall) Close() error {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed {
		return nil
	}
	self.closed = true
	self.room.forget(self)
	if self.tree == nil {
		return nil
	}
	defer self.done()
	return self.tree.guest.Close()
}

// The repository's client, by the one name that approvals know it by.
func (self *enclaveRoomHost) templateRepo(repository string) (*EvsRepo, error) {
	repoId, err := templateRepositoryId(repository)
	if err != nil {
		return nil, err
	}
	client := self.device.EvsClient()
	if client == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	return client.Repo(repoId), nil
}

// The receipt of an earlier installation of a release under a schedule. Any device of the person's can read it: the
// repository holds it, signed by the enclave that did the work, which must still be the one that would run it.
func (self *enclaveRoomHost) TemplateInstalled(ctx context.Context, owner ProgramTemplateOwner, revision Id, repository string, program Id, schedule Id, release string) (*ProgramTemplateResult, error) {
	id := ""
	for _, held := range readTemplateRelease(templateRelease) {
		if held.Template.Sha256 == release {
			id = held.Template.Id
		}
	}
	if id == "" || program == (Id{}) || schedule == (Id{}) {
		return nil, ErrProgramTemplateUnavailable
	}
	offer, runner, err := self.templateRevisionCurrent(ctx, owner, revision, releaseTemplate(id).Template.Task)
	if err != nil {
		return nil, err
	}
	if runner == nil || offer.Repository != repository {
		return nil, ErrProgramTemplateUnavailable
	}
	repo, err := self.templateRepo(repository)
	if err != nil {
		return nil, err
	}
	rooms, err := self.device.templateRooms()
	if err != nil {
		return nil, err
	}
	git, err := rooms.git(repo.repoId)
	if err != nil {
		return nil, err
	}
	names, err := git.branchFiles(ctx, templateReceiptBranch(id), templateReceiptFolder(schedule, release)+"/")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		text, signerId, err := templateBranchFile(ctx, repo, templateReceiptBranch(id), name, templateReceiptByteCount)
		if err != nil {
			return nil, err
		}
		receipt, err := readTemplateRoomReceipt(text)
		if err != nil || signerId != runner.target.SidecarId || receipt.Template != id || receipt.Release != release || receipt.Repository != repository ||
			receipt.Result.Schedule != schedule || name != templateReceiptFolder(schedule, release)+"/"+receipt.EntryId.String()+".json" {
			// one that another device wrote proves nothing, and hides none that does
			continue
		}
		if receipt.Result.Program == program {
			return &receipt.Result, nil
		}
	}
	return nil, nil
}

// Opens an installation in the person's enclave: here, where this device is that enclave, and else over its connection.
func (self *enclaveRoomHost) OpenTemplateInstall(ctx context.Context, target ProgramTemplateCheckout) (ProgramTemplateInstaller, error) {
	_, runner, err := self.templateCheckout(ctx, target)
	if err != nil {
		return nil, err
	}
	if target.Scope.RunnerId != target.Owner.DeviceId {
		return self.openRemoteTemplateInstall(ctx, target, runner)
	}
	room, err := self.device.templateRoom()
	if err != nil {
		return nil, err
	}
	install, err := room.install(ctx, target)
	if err != nil {
		return nil, err
	}
	return install, nil
}

// The service of the enclave that this device is.
func (self *Sidecar) templateRoom() (*templateRoom, error) {
	rooms, err := self.templateRooms()
	if err != nil {
		return nil, err
	}
	rooms.lock.Lock()
	defer rooms.lock.Unlock()
	if rooms.room == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	return rooms.room, nil
}

// The errors that the person's device tells apart, by the word that crosses the connection.
var templateRoomErrors = []struct {
	word string
	err  error
}{
	{word: "not_covered", err: ErrProgramStandingNotCovered},
	{word: "unproved", err: ErrProgramStandingHistoryUnproved},
	{word: "report", err: errTemplateReport},
	{word: "invalid", err: ErrProgramInvalid},
	{word: "conflict", err: ErrProgramVersionConflict},
	{word: "unavailable", err: ErrProgramTemplateUnavailable},
}

// The word by which the error crosses between the room and the device.
func templateRoomWord(err error) string {
	for _, row := range templateRoomErrors {
		if errors.Is(err, row.err) {
			return row.word
		}
	}
	return "unavailable"
}

// The error that the word stands for.
func templateRoomError(word string) error {
	for _, row := range templateRoomErrors {
		if row.word == word {
			return row.err
		}
	}
	return ErrProgramTemplateUnavailable
}
