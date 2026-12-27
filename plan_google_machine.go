//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The receiving daemon for a managed Google AI plan (§46). Its driver
// owns a pinned executable and process pipes. It has no token operation.
// A machine authorizes the authenticated asking device again on every
// action, independently of any picker, program or caller checks.
package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"
)

// The machine's view of the verified request. No task JSON may be
// decoded into this type. A scheduled choice names its exact signed model.
type GooglePlanGrant struct {
	Owner       Id
	Device      Id
	Origin      SidecarActOrigin
	OriginLine  string
	Agent       bool
	Scheduled   bool
	Program     bool
	PickedModel string
	AcceptEdits bool
	Tainted     bool
	Approved    bool
	Policy      *PlanDefinition
	Disclosure  bool
	Models      *HarnessModelsKeyRead
	Network     *ComputeNetworkModels
}

// A checked release's capabilities. Only a successful conformance run
// for this exact version may set either mode. Missing releases refuse.
type GooglePlanRelease struct {
	Version  string
	Acp      bool
	ReadOnly bool
}

// The only values the host takes from the managed process. Unknown
// settings, caller-supplied command text and credentials are absent.
type GooglePlanAccount struct {
	Account   string
	Plan      string
	Workspace bool
	Models    []GooglePlanModel
}

// An opaque PTY conversation started with agy acp --login. Only the
// approved challenge and one user's code cross the authenticated link.
type GooglePlanLogin interface {
	Address() string
	Send(context.Context, string) (*GooglePlanAccount, error)
	Close()
}

// Bound by the desktop or isolated plan-container host. Start sees the
// exact argument vector, never a command string. The agent container
// receives only the run directory. Setup, teardown and a private home
// are all owned by the separate plan container.
type GooglePlanRuntime interface {
	Probe(context.Context) (GooglePlanRelease, error)
	InstallPlanContainer(context.Context, int64) error
	DeletePlanContainer(context.Context) error
	LocalSignIn(context.Context) (*GooglePlanAccount, error)
	LoginTerminal(context.Context, []string) (GooglePlanLogin, error)
	Usage(context.Context, []string) ([]byte, error)
	Start(context.Context, []string) (io.ReadWriteCloser, error)
	ReadOnlyTask(context.Context, []string, string, string) (string, error)
	Folder(context.Context, Id, string) (string, error)
}

// The signed-login owner, single-machine process driver and the private
// attached run thread. The host checks an authenticated sender in Admit
// and performs redaction before any record or notification is emitted.
type GooglePlanMachineArgs struct {
	// The latest config pin, checked in addition to the thread grant.
	Verified    func() *ConfigState
	MachineId   Id
	Owner       Id
	Host        string
	Incarnation Id
	Enclave     bool
	SandboxOff  bool
	// Store the explicit terminal sandbox setting on this host alone.
	StoreSandbox func(context.Context, bool) error
	// Last local file-discovery result. This never launches a version probe.
	Discovery func(context.Context) (GooglePlanDiscovery, error)
	Settings  *GooglePlanSettings
	// What the machine waits by and dates its offer by: its Sidecar's statementClock, which the member's devices judge
	// the offer's age by.
	Clock   Clock
	Runtime GooglePlanRuntime
	Admit   func(context.Context, Id, Id) (*GooglePlanGrant, error)
	Publish func(context.Context, *GooglePlanOffer) error
	Redact  func(string) string
	Record  func(context.Context, Id, *GooglePlanEvent) error
	Notify  func(Id, *GooglePlanEvent)
	Ask     func(context.Context, Id, *GooglePlanEvent) (SidecarActOrigin, bool, error)
}

// One sign-in relay. It is discarded on every completion or withdrawal.
type googlePlanRelay struct {
	device Id
	flow   GooglePlanLogin
}

// One session retained for a bounded follow-up on the same device.
type googlePlanThread struct {
	session string
	device  Id
	folder  string
	ended   time.Time
}

// A machine accepts at most the configured number of simultaneous runs.
// Mutable snapshots are copied before being shown to the vault writer.
type GooglePlanMachine struct {
	args     GooglePlanMachineArgs
	settings GooglePlanSettings
	clock    Clock
	ctx      context.Context
	cancel   context.CancelFunc

	stateLock      sync.Mutex
	closed         bool
	stopped        bool
	restarted      bool
	opening        bool
	settingSandbox bool
	generation     uint64
	login          *googlePlanRelay
	offer          *GooglePlanOffer
	turns          map[Id]*googlePlanTurn
	threads        map[Id]*googlePlanThread
	queue          []*googlePlanTurn
	running        int
	wakes          []time.Time
	process        *googleAcp
	starting       chan struct{}
	idle           uint64
}

// No release opens an ungated live route. AU81 installs this only behind
// the authorized link. An incomplete authority, writer or redactor fails.
func NewGooglePlanMachine(parent context.Context, args *GooglePlanMachineArgs) (*GooglePlanMachine, error) {
	if !googlePlanReleaseEnabled {
		return nil, ErrPlanSigninDark
	}
	if args == nil || args.Verified == nil {
		return nil, ErrGooglePlanOwner
	}
	return newGooglePlanMachine(parent, args)
}

// The in-package fixture supplies a synthetic runtime and private pipes.
func newGooglePlanMachine(parent context.Context, args *GooglePlanMachineArgs) (*GooglePlanMachine, error) {
	if args == nil || args.Owner == (Id{}) || args.MachineId == (Id{}) || args.Host == "" || args.Runtime == nil ||
		args.Enclave && args.Incarnation == (Id{}) || args.Admit == nil || args.Publish == nil ||
		args.Record == nil || args.Notify == nil || args.Redact == nil || args.Ask == nil {
		return nil, ErrGooglePlanMachine
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultGooglePlanSettings()
	}
	if settings.Concurrent <= 0 || settings.RefreshEvery <= 0 || settings.ProcessIdle <= 0 || settings.SessionIdle <= 0 ||
		settings.FrameMaxByteCount <= 0 || settings.InstallMinByteCount <= 0 {
		return nil, ErrGooglePlanMachine
	}
	ctx, cancel := context.WithCancel(parent)
	self := &GooglePlanMachine{args: *args, settings: *settings, clock: clockOrReal(args.Clock), ctx: ctx, cancel: cancel,
		turns: map[Id]*googlePlanTurn{}, threads: map[Id]*googlePlanThread{}}
	context.AfterFunc(ctx, self.Close)
	go self.heartbeat()
	return self, nil
}

// A fresh request always begins with authenticated device ownership.
func (self *GooglePlanMachine) admit(ctx context.Context, device, run Id, personal bool) (*GooglePlanGrant, error) {
	if self.args.Verified != nil {
		state := self.args.Verified()
		now := self.clock.Now()
		if !GooglePlanOwnDevice(state, device, self.args.Owner, now) || !GooglePlanOwnDevice(state, self.args.MachineId, self.args.Owner, now) ||
			self.args.Enclave != configRowEnclave(state.SidecarRow(self.args.MachineId)) {
			return nil, ErrGooglePlanOwner
		}
	}
	grant, err := self.args.Admit(ctx, device, run)
	if err != nil || grant == nil || device == (Id{}) || grant.Device != device || grant.Owner != self.args.Owner ||
		personal && (grant.Origin != SidecarActConfirmed || grant.Agent || grant.Program || grant.Scheduled) {
		return nil, ErrGooglePlanOwner
	}
	return grant, nil
}

// No conformance probe, sign-in, setup or task before this check.
func (self *GooglePlanMachine) authorize(ctx context.Context, device, run Id, personal bool) (*GooglePlanGrant, error) {
	grant, err := self.admit(ctx, device, run, personal)
	if err != nil {
		return nil, err
	}
	if !googlePlanDefinition(grant.Policy) || !*grant.Policy.On {
		return nil, ErrPlanOff
	}
	if !grant.Disclosure {
		return nil, ErrPlanDisclosureNotPersonal
	}
	self.stateLock.Lock()
	closed, stopped := self.closed, self.stopped
	self.stateLock.Unlock()
	if closed || ctx.Err() != nil {
		return nil, ErrGooglePlanMachine
	}
	if stopped {
		return nil, ErrGooglePlanStopped
	}
	return grant, nil
}

// A machine may install only into the enclave's own plan container on
// this exact tap. Desktop setup is always the person's own action.
func (self *GooglePlanMachine) Begin(ctx context.Context, device Id, setup bool) (*GooglePlanChallenge, error) {
	grant, err := self.authorize(ctx, device, Id{}, true)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	if self.opening || self.settingSandbox || self.login != nil || self.offer != nil || self.closed || self.stopped {
		self.stateLock.Unlock()
		return nil, ErrGooglePlanMachine
	}
	self.opening = true
	generation := self.generation
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		self.opening = false
		self.stateLock.Unlock()
	}()
	if setup {
		if !self.args.Enclave {
			return nil, ErrGooglePlanMachine
		}
		if err := self.args.Runtime.InstallPlanContainer(ctx, self.settings.InstallMinByteCount); err != nil {
			return nil, ErrGooglePlanMachine
		}
	}
	release, err := self.args.Runtime.Probe(ctx)
	if err != nil || !googlePlanAtLeast(release.Version, grant.Policy.LeastVersion) || !release.Acp && !release.ReadOnly {
		return nil, ErrGooglePlanVersion
	}
	challenge := &GooglePlanChallenge{Host: self.args.MachineId.String()}
	if device == self.args.MachineId && !self.args.Enclave {
		account, err := self.args.Runtime.LocalSignIn(ctx)
		if err != nil {
			return nil, ErrGooglePlanMachine
		}
		return challenge, self.connected(ctx, device, generation, account, release)
	}
	flow, err := self.args.Runtime.LoginTerminal(ctx, []string{"acp", "--login"})
	if err != nil || flow == nil {
		return nil, ErrGooglePlanMachine
	}
	challenge.Url, challenge.NeedsCode = flow.Address(), true
	if !googlePlanSignInUrl(challenge.Url) {
		flow.Close()
		return nil, ErrPlanSigninRefused
	}
	self.stateLock.Lock()
	if self.generation != generation || self.closed || self.stopped {
		self.stateLock.Unlock()
		flow.Close()
		return nil, ErrGooglePlanMachine
	}
	self.login = &googlePlanRelay{device: device, flow: flow}
	self.stateLock.Unlock()
	return challenge, nil
}

// Consume the relay before writing a byte. A second code and a code from
// another device can never reach the terminal.
func (self *GooglePlanMachine) SendCode(ctx context.Context, device Id, code string) error {
	grant, err := self.authorize(ctx, device, Id{}, true)
	if err != nil {
		return err
	}
	if !googlePlanCode(code) {
		return ErrPlanSigninRefused
	}
	self.stateLock.Lock()
	relay := self.login
	if relay == nil || relay.device != device || self.opening {
		self.stateLock.Unlock()
		return ErrPlanSigninRefused
	}
	self.login = nil
	self.opening = true
	generation := self.generation
	self.stateLock.Unlock()
	defer func() {
		relay.flow.Close()
		self.stateLock.Lock()
		self.opening = false
		self.stateLock.Unlock()
	}()
	release, err := self.args.Runtime.Probe(ctx)
	if err != nil || !googlePlanAtLeast(release.Version, grant.Policy.LeastVersion) {
		return ErrGooglePlanVersion
	}
	account, err := relay.flow.Send(ctx, code)
	if err != nil {
		return ErrPlanSigninRefused
	}
	return self.connected(ctx, device, generation, account, release)
}

// Only a current, eligible release can publish a personal offer.
func (self *GooglePlanMachine) connected(ctx context.Context, device Id, generation uint64, account *GooglePlanAccount, release GooglePlanRelease) error {
	grant, err := self.authorize(ctx, device, Id{}, true)
	if err != nil {
		return err
	}
	if account == nil || account.Account == "" || len(account.Models) == 0 || !googlePlanAtLeast(release.Version, grant.Policy.LeastVersion) ||
		!release.Acp && !release.ReadOnly {
		return ErrGooglePlanMachine
	}
	offer := &GooglePlanOffer{Session: GooglePlanSession, Harness: "agy", Kind: "managed", Label: "Google AI", MachineId: self.args.MachineId,
		ManagedHost: self.args.Host, Enclave: self.args.Enclave, Incarnation: self.args.Incarnation, UpdatedAtMs: self.clock.Now().UnixMilli(),
		Version: release.Version, Account: account.Account, Plan: account.Plan, Workspace: account.Workspace, Models: slices.Clone(account.Models), ReadOnly: !release.Acp}
	for index, model := range offer.Models {
		if model.By != "session" || model.Id == "" || model.Name == "" || len(model.Efforts) == 0 {
			return ErrGooglePlanProtocol
		}
		offer.Models[index].Efforts = slices.Clone(model.Efforts)
	}
	self.stateLock.Lock()
	if self.closed || self.stopped || self.generation != generation {
		self.stateLock.Unlock()
		return ErrGooglePlanMachine
	}
	offer.SandboxEnabled = !self.args.SandboxOff
	self.offer = offer
	self.restarted = false
	self.stateLock.Unlock()
	self.refreshUsage(ctx)
	if err := self.publish(ctx); err != nil {
		self.reset(false, false)
		return err
	}
	return nil
}

// A completely detached copy for the vault or authenticated caller.
func (self *GooglePlanMachine) snapshot() *GooglePlanOffer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.offer == nil {
		return nil
	}
	view := *self.offer
	view.Models = slices.Clone(self.offer.Models)
	for index := range view.Models {
		view.Models[index].Efforts = slices.Clone(view.Models[index].Efforts)
	}
	view.Limits = slices.Clone(self.offer.Limits)
	view.Running, view.Queued = self.running, len(self.queue)
	return &view
}

// A peer cannot list another person's managed sessions.
func (self *GooglePlanMachine) Offer(ctx context.Context, device Id) (*GooglePlanOffer, error) {
	if _, err := self.admit(ctx, device, Id{}, false); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	stopped, restarted := self.stopped, self.restarted
	self.stateLock.Unlock()
	if stopped {
		return nil, ErrGooglePlanStopped
	}
	if restarted {
		return nil, ErrGooglePlanRestart
	}
	offer := self.snapshot()
	if offer == nil {
		return nil, ErrGooglePlanMachine
	}
	return offer, nil
}

// Refresh the timestamp only while the machine actually answers.
func (self *GooglePlanMachine) publish(ctx context.Context) error {
	now := self.clock.Now().UnixMilli()
	self.stateLock.Lock()
	if self.offer != nil {
		self.offer.UpdatedAtMs = now
	}
	self.stateLock.Unlock()
	if err := self.args.Publish(ctx, self.snapshot()); err != nil {
		return ErrGooglePlanMachine
	}
	return nil
}

// A five minute heartbeat, including usage while a run is active.
func (self *GooglePlanMachine) heartbeat() {
	for {
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(self.settings.RefreshEvery):
			if offer := self.snapshot(); offer != nil {
				if offer.Running != 0 {
					self.refreshUsage(self.ctx)
				}
				self.publish(self.ctx)
			}
		}
	}
}

// The desktop login stays in place. The private enclave container
// is deleted. The caller can retry deletion even after the offer is gone.
func (self *GooglePlanMachine) Disconnect(ctx context.Context, device Id) error {
	if _, err := self.admit(ctx, device, Id{}, true); err != nil {
		return err
	}
	self.reset(false, false)
	err := self.publish(ctx)
	if self.args.Enclave && self.args.Runtime.DeletePlanContainer(ctx) != nil {
		return errors.Join(err, ErrGooglePlanMachine)
	}
	return err
}

// A stopped enclave never starts on a task. Incarnation changes withdraw
// all sessions, the challenge and offer, with no transferable login.
func (self *GooglePlanMachine) StopEnclave(ctx context.Context) error {
	if !self.args.Enclave {
		return ErrGooglePlanMachine
	}
	self.reset(true, true)
	return self.publish(ctx)
}

// Only a fresh daemon is eligible after a restart. This state reports
// the required action until the person signs in again there.
func (self *GooglePlanMachine) MarkRestarted() {
	if self.args.Enclave {
		self.reset(false, true)
	}
}

// Invalidate outstanding writes before releasing the process and PTY.
func (self *GooglePlanMachine) reset(stopped, restarted bool) {
	self.stateLock.Lock()
	self.generation++
	process, relay := self.process, self.login
	self.process, self.login, self.offer = nil, nil, nil
	self.stopped, self.restarted = stopped, restarted
	clear(self.threads)
	turns := []*googlePlanTurn{}
	for _, turn := range self.turns {
		turns = append(turns, turn)
	}
	self.stateLock.Unlock()
	for _, turn := range turns {
		turn.cancel()
	}
	if relay != nil {
		relay.flow.Close()
	}
	if process != nil {
		process.close()
	}
}

// End this daemon without detaching the person's desktop account.
func (self *GooglePlanMachine) Close() {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return
	}
	self.closed = true
	self.stateLock.Unlock()
	self.cancel()
	self.reset(false, false)
}

// Local file and setup information. Version is blank until a previous
// approved Connect has learned it. Discovery never executes a command.
type GooglePlanDiscovery struct {
	Installed bool
	CanSetup  bool
	Version   string
}

// Read a machine even before the first login. Only the checked runtime
// host can supply its local discovery state and trusted display label.
func (self *GooglePlanMachine) MachineView(ctx context.Context, device Id) (*GooglePlanMachineView, error) {
	if _, err := self.admit(ctx, device, Id{}, true); err != nil {
		return nil, err
	}
	view := &GooglePlanMachineView{MachineId: self.args.MachineId.String(), ManagedHost: self.args.Host,
		Local: device == self.args.MachineId && !self.args.Enclave, Enclave: self.args.Enclave, State: "unavailable"}
	if view.Enclave {
		view.Incarnation = self.args.Incarnation.String()
	}
	var discovery GooglePlanDiscovery
	var discovered bool
	if self.args.Discovery != nil {
		var err error
		discovery, err = self.args.Discovery(ctx)
		discovered = err == nil
	}
	grant, err := self.admit(ctx, device, Id{}, true)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	view.SandboxEnabled = !self.args.SandboxOff
	view.Restarted = self.restarted
	switch {
	case self.stopped || self.closed:
		view.State = "stopped"
	case self.offer != nil:
		view.State, view.Version = "signed_in", self.offer.Version
		view.Account, view.Plan = self.offer.Account, self.offer.Plan
	case discovered:
		view.Version = discovery.Version
		switch {
		case !discovery.Installed:
			view.State = "not_found"
		case discovery.Version != "" && grant.Policy != nil && !googlePlanAtLeast(discovery.Version, grant.Policy.LeastVersion):
			view.State = "too_old"
		default:
			view.State = "signed_out"
		}
		view.CanSetup = view.Enclave && discovery.CanSetup && (view.State == "not_found" || view.State == "too_old")
	}
	self.stateLock.Unlock()
	if !view.Valid() {
		return nil, ErrGooglePlanMachine
	}
	return view, nil
}

// Only the machine owner can change its terminal sandbox. A process
// created under an earlier setting cannot take a new task afterwards.
func (self *GooglePlanMachine) SetSandbox(ctx context.Context, device Id, enabled bool) error {
	if _, err := self.authorize(ctx, device, Id{}, true); err != nil {
		return err
	}
	self.stateLock.Lock()
	if self.closed || self.stopped || self.opening || self.login != nil || self.settingSandbox ||
		len(self.turns) != 0 || self.starting != nil || self.args.StoreSandbox == nil {
		self.stateLock.Unlock()
		return ErrGooglePlanMachine
	}
	if enabled == !self.args.SandboxOff {
		self.stateLock.Unlock()
		return nil
	}
	self.settingSandbox = true
	generation := self.generation
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		self.settingSandbox = false
		self.stateLock.Unlock()
	}()
	if err := self.args.StoreSandbox(ctx, enabled); err != nil {
		return ErrGooglePlanMachine
	}
	self.stateLock.Lock()
	if generation != self.generation || self.closed || self.stopped {
		self.stateLock.Unlock()
		return ErrGooglePlanMachine
	}
	self.args.SandboxOff = !enabled
	process := self.process
	self.process = nil
	if self.offer != nil {
		self.offer.SandboxEnabled = enabled
	}
	connected := self.offer != nil
	self.stateLock.Unlock()
	if process != nil {
		process.close()
	}
	if connected {
		return self.publish(ctx)
	}
	return nil
}
