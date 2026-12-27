//go:build !ios_extension && !sidecar_http

// The bridge the service tools' tests of package sidecar_test reach one device's service component through
// (CONN-M13-08): the component over a connect world's device (oauth_flow_export_test.go), its kept uses in the device's
// own notes, its matcher of the credentials the device holds, and one Harness run over a run store in memory, whose
// calls go through the Harness's tool-call path (harnessRunToolCall) with a gate the test steers.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A log that keeps every line, for a scan.
type ServiceLogForTest struct {
	stateLock sync.Mutex
	lines     []string
}

// Every line so far.
func (self *ServiceLogForTest) Lines() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lines)
}

// Keeps one line.
func (self *ServiceLogForTest) add(line string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lines = append(self.lines, line)
}

// See Logger.
func (self *ServiceLogForTest) Info(args ...any) {
	self.add(fmt.Sprint(args...))
}

// See Logger.
func (self *ServiceLogForTest) Infof(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

// See Logger.
func (self *ServiceLogForTest) Warningf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

// See Logger.
func (self *ServiceLogForTest) Errorf(format string, args ...any) {
	self.add(fmt.Sprintf(format, args...))
}

// See Logger: every level logs.
func (self *ServiceLogForTest) V(level int32) Verbose {
	return &serviceVerboseForTest{log: self}
}

// A level that logs.
type serviceVerboseForTest struct {
	log *ServiceLogForTest
}

// See Verbose.
func (self *serviceVerboseForTest) Enabled() bool {
	return true
}

// See Verbose.
func (self *serviceVerboseForTest) Info(args ...any) {
	self.log.Info(args...)
}

// See Verbose.
func (self *serviceVerboseForTest) Infof(format string, args ...any) {
	self.log.Infof(format, args...)
}

// §16.6's gate as a test steers it: an action waits until the test approves it, then its effect runs under the key the
// test set, its outcome as the gate reads one (approvalOutcomeOfRun); or it answers the error the test set at once.
type ServiceGateForTest struct {
	approvals *harnessTestApprovals

	stateLock  sync.Mutex
	answer     error
	effectKey  []byte
	approvalId Id
	approved   bool
	actions    []*StoredCanonicalAction
	effects    []SidecarEffect
	outcomes   []*SidecarOutcome
	presented  chan struct{}
}

// From now on Authorize answers err at once; nil waits for the test's approval.
func (self *ServiceGateForTest) Answer(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = err
}

// Uses run under key from now on.
func (self *ServiceGateForTest) SetEffectKey(key []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.effectKey = bytes.Clone(key)
}

// Every action presented from now on passes at once.
func (self *ServiceGateForTest) ApproveAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.approved = true
}

// Waits for the next presentation.
func (self *ServiceGateForTest) AwaitPresented(ctx context.Context) error {
	select {
	case <-self.presented:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// The person's approval, on a device, of the request that waits; a denial where approve is false.
func (self *ServiceGateForTest) Decide(approve bool) {
	approvalId := func() Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.approved = approve
		return self.approvalId
	}()
	state := ApprovalStatusDenied
	if approve {
		state = ApprovalStatusApproved
	}
	self.approvals.decide(approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, state)
}

// The actions presented, in order.
func (self *ServiceGateForTest) Actions() []*StoredCanonicalAction {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.actions)
}

// The outcomes the effects came to, in order.
func (self *ServiceGateForTest) Outcomes() []*SidecarOutcome {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.outcomes)
}

// Runs the last action's effect again under key, as the gate's retry of a use does.
func (self *ServiceGateForTest) RunAgain(ctx context.Context, key []byte) *SidecarOutcome {
	effect := func() SidecarEffect {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.effects[len(self.effects)-1]
	}()
	effectRef, err := effect.Run(ctx, key)
	return approvalOutcomeOfRun(effectRef, err, false)
}

// See HarnessGate.
func (self *ServiceGateForTest) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if decision != nil {
		return errors.New("the run presented a decision of its own")
	}
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return err
	}
	answer, approved, approvalId, effectKey := func() (error, bool, Id, []byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.actions = append(self.actions, stored)
		self.effects = append(self.effects, action.Effect)
		return self.answer, self.approved, self.approvalId, self.effectKey
	}()
	defer func() {
		select {
		case self.presented <- struct{}{}:
		default:
		}
	}()
	if answer != nil {
		return answer
	}
	if !approved {
		self.approvals.file(approvalId)
		return &ApprovalPendingError{ApprovalId: approvalId}
	}
	effectRef, runErr := action.Effect.Run(ctx, bytes.Clone(effectKey))
	outcome := approvalOutcomeOfRun(effectRef, runErr, false)
	outcome.effectKey = bytes.Clone(effectKey)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.outcomes = append(self.outcomes, outcome)
	}()
	action.Outcome = outcome
	return nil
}

// What a test's service world is built with.
type ServiceWorldArgsForTest struct {
	HumanInput *HumanInput
	// What a call answers where this device cannot ask the person; nil for the plain refusal.
	HumanRefusal func(ctx context.Context) error
	// The service component's clock, or nil for the device's.
	Clock Clock
	// Nil takes the defaults.
	Settings *OauthSettings
	// Nil matches what the device's client and store hold now, and Credentials.
	Secrets     func() (*SecretMatcher, error)
	Credentials [][]byte
	// Nil takes the world's.
	Disclosures ConnectDisclosureSource
	// A person watches the run, and answers what is asked.
	Ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)
	// Where the run's file is kept; nil for memory.
	Backend SidecarStoreBackend
	// Nil logs nothing.
	Log Logger
	// The profile the run is in; empty for local.
	Profile HarnessProfile
}

// One device's service component and one Harness run over it: see the file header.
type ServiceWorldForTest struct {
	t         *testing.T
	args      ServiceWorldArgsForTest
	Device    *ConnectDeviceForTest
	Component *ServiceComponent
	Entries   ServiceEffectEntries
	Gate      *ServiceGateForTest
	runs      *RunStore
	run       *HarnessRun
	approvals *harnessTestApprovals
	emitter   *harnessUiTestEmitter
	agentId   Id
}

// A service world on device.
func NewServiceWorldForTest(t *testing.T, device *ConnectDeviceForTest, args *ServiceWorldArgsForTest) *ServiceWorldForTest {
	t.Helper()
	if args == nil {
		args = &ServiceWorldArgsForTest{}
	}
	backend := args.Backend
	if backend == nil {
		backend = NewSidecarMemoryBackend()
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	_, runs, _ := newTestRunStoreOn(t, backend)
	approvals := newHarnessTestApprovals()
	world := &ServiceWorldForTest{
		t:         t,
		args:      *args,
		Device:    device,
		Gate:      &ServiceGateForTest{approvals: approvals, approvalId: NewId(), effectKey: []byte("a synthetic effect key"), presented: make(chan struct{}, 64)},
		runs:      runs,
		approvals: approvals,
		emitter:   newHarnessUiTestEmitter(),
		agentId:   NewId(),
	}
	world.Entries = newServiceEffectStore(func() (SidecarStore, error) { return device.Notes, nil }, settings, device.world.Clock())
	world.Component = world.NewComponent(world.Entries)
	world.Component.humanRefusal = args.HumanRefusal
	world.NewRun()
	return world
}

// A component over the device and entries, as a restarted process builds one.
func (self *ServiceWorldForTest) NewComponent(entries ServiceEffectEntries) *ServiceComponent {
	device := self.Device
	clock := self.args.Clock
	if clock == nil {
		clock = device.world.Clock()
	}
	disclosures := self.args.Disclosures
	if disclosures == nil {
		disclosures = device.world.disclosures
	}
	secrets := self.args.Secrets
	if secrets == nil {
		secrets = func() (*SecretMatcher, error) {
			credentials := slices.Clone(self.args.Credentials)
			for _, source := range []ComputeCustodySource{device.Client, device.Store} {
				held, err := source.CustodyCredentials(context.Background())
				if err != nil {
					return nil, err
				}
				credentials = append(credentials, held...)
			}
			return NewSecretMatcher(credentials, nil), nil
		}
	}
	component, err := NewServiceComponent(&ServiceComponentArgs{
		HumanInput:  self.args.HumanInput,
		Settings:    self.args.Settings,
		Store:       func() (*ConnectionStore, error) { return device.Store, nil },
		Client:      func() (*ConnectionClient, error) { return device.Client, nil },
		Policy:      device.Connector.policy,
		Disclosures: NewConnectDisclosureCheck(func() (ConnectDisclosureSource, error) { return disclosures, nil }),
		Definitions: func() (ServiceDefinitionSource, error) { return device.world.definitions, nil },
		Secrets:     secrets,
		Entries:     entries,
		Clock:       clock,
		Log:         self.args.Log,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return component
}

// Has the policy's read of this number, counted from now, meet a statement that has just moved the head, whose policy is
// installed by the read after it. Tells how many reads there were.
func (self *ServiceWorldForTest) MovePolicyAtRead(unread int) func() int {
	policy, reads := self.Component.policy, 0
	self.Component.policyInstalling = func() bool { return false }
	self.Component.policy = func() (*ComputePolicyView, error) {
		if reads += 1; reads == unread {
			return nil, ErrComputePolicyUnread
		}
		return policy()
	}
	return func() int { return reads }
}

// A new run of the world's agent, untainted and unmarked, which the world's calls are made in from now on.
func (self *ServiceWorldForTest) NewRun() {
	self.run = newHarnessTestRun(self.t, self.runs, &HarnessRunArgs{AgentId: self.agentId, Gate: self.Gate, Approvals: self.approvals, Emit: self.emitter.emit})
}

// Taints the run.
func (self *ServiceWorldForTest) Taint() {
	if err := self.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		self.t.Fatal(err)
	}
}

// Whether the run reads tainted.
func (self *ServiceWorldForTest) Tainted() bool {
	return self.run.Tainted()
}

// The run's marks by name.
func (self *ServiceWorldForTest) Marks() []string {
	marks, err := self.run.Marks()
	if err != nil {
		self.t.Fatal(err)
	}
	return marks.Names()
}

// The run's id.
func (self *ServiceWorldForTest) RunId() Id {
	return self.run.Id()
}

// The events the run emitted, as JSON.
func (self *ServiceWorldForTest) Events() [][]byte {
	self.emitter.stateLock.Lock()
	defer self.emitter.stateLock.Unlock()
	events := [][]byte{}
	for _, event := range self.emitter.events {
		data, err := event.MarshalJSON()
		if err != nil {
			self.t.Fatal(err)
		}
		events = append(events, data)
	}
	return events
}

// One of the two tools as the Harness registers it, over the world's component.
func (self *ServiceWorldForTest) tool(name string) (*HarnessToolSpec, HarnessTool) {
	registered, ok := harnessToolSpecs[name]
	if !ok {
		self.t.Fatalf("%s is not registered", name)
	}
	settings := self.args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	schema, err := serviceCallSchema(settings)
	if err != nil {
		self.t.Fatal(err)
	}
	tool := &serviceHarnessTool{name: name, description: serviceCallDescription, schema: schema, tier: HarnessToolTierWrite,
		component: func() (*ServiceComponent, error) { return self.Component, nil }}
	if name == ServiceToolConnectionsList {
		tool.description, tool.schema, tool.tier = serviceConnectionsListDescription, serviceConnectionsListSchema, HarnessToolTierRead
	}
	spec := *registered
	spec.New = func(harness *Harness) (HarnessTool, error) { return tool, nil }
	return &spec, tool
}

// The tool the Harness registers under name: its description and schema.
func (self *ServiceWorldForTest) Tool(name string) HarnessTool {
	_, tool := self.tool(name)
	return tool
}

// One call of name with args in the world's run, through the Harness's tool-call path.
func (self *ServiceWorldForTest) Call(ctx context.Context, name string, args string) (*HarnessToolResult, error) {
	spec, tool := self.tool(name)
	profile := self.args.Profile
	if profile == "" {
		profile = HarnessProfileLocal
	}
	call := NewHarnessCall(&HarnessCallArgs{
		Run:        self.run,
		AgentName:  "builder",
		Profile:    profile,
		ToolCallId: NewId().String(),
		ToolName:   name,
		Emit:       func(event *HarnessEvent) error { return self.emitter.emit(self.agentId, event) },
		Ask:        self.args.Ask,
		Attached:   func() bool { return self.args.Ask != nil },
	})
	ran, err := harnessRunToolCall(ctx, call, spec, tool, []byte(args), nil)
	if err != nil {
		return nil, err
	}
	return ran.result, nil
}

// The run's env as the Harness builds it, which a test edits into another caller's.
func (self *ServiceWorldForTest) Env() *ServiceToolEnv {
	return serviceHarnessEnv(NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: "builder", Profile: HarnessProfileLocal,
		ToolCallId: NewId().String(), ToolName: ServiceToolCall}))
}

// Sets whether service_call may use repoId's connection, as the person's switch does.
func (self *ConnectDeviceForTest) SetGeneric(repoId Id, generic bool) {
	_, err := self.Store.Update(context.Background(), repoId, func(connection *Connection) (*Connection, error) {
		connection.Generic = generic
		return connection, nil
	})
	if err != nil {
		self.world.t.Fatal(err)
	}
}

// A run store's backend whose fsyncs fail while failing is set.
func NewServiceFailingBackendForTest() (SidecarStoreBackend, func(failing bool)) {
	backend := &runSyncFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	return backend, backend.setFailing
}

// The test world's fake clock-driven settings a test edits.
func (self *ServiceWorldForTest) FileCount(prefix string) int {
	listed, err := self.Device.Notes.List(prefix)
	if err != nil {
		self.t.Fatal(err)
	}
	return len(listed)
}
