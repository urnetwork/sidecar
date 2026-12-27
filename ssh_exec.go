//go:build !ios_extension && !sidecar_http && !js

// A native command never takes an SSH user or an origin from a model.
// All callers share the same proof, limits and effect path.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The only arguments a tool can supply. Optional timeout is in seconds.
type SshExecInput struct {
	Host    string `json:"host"`
	Command string `json:"command"`
	Stdin   string `json:"stdin,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
	Timeout *int64 `json:"timeout,omitempty"`
}

// No channel, receipt, access token or resolved host address escapes.
type SshExecResult struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  uint32 `json:"exit_code"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out,omitempty"`
	// The enclave the scheduler chose, for a command that may run in several.
	Host string `json:"host,omitempty"`
	// The output is of the setup before the command, which then did not run.
	SetupFailed bool `json:"setup_failed,omitempty"`
}

// The command and effective bound as the review card shows them.
// Stdin and cwd have dedicated signed fields.
type sshCommandText struct {
	Command string `json:"command"`
	Timeout uint32 `json:"timeout"`
}

// Resolve and validate arguments before interaction with any guest.
// Secret and dialog stand-ins may only reach a separately authorized
// sealed-input implementation. They never become literal command text.
func (self SshExecInput) operation(settings *HarnessSettings) (*sshOperation, error) {
	if settings == nil || !enclaveLaunchWord(self.Host) || self.Command == "" {
		return nil, ErrSshCommandRefused
	}
	for _, value := range []string{self.Host, self.Command, self.Stdin, self.Cwd} {
		if !utf8.ValidString(value) || strings.Contains(value, "⟦") || strings.Contains(value, "⟧") {
			return nil, ErrSshCommandRefused
		}
	}
	var option json.RawMessage
	if self.Timeout != nil {
		option, _ = json.Marshal(*self.Timeout)
	}
	d, err := harnessBashTimeout(settings, option)
	if err != nil || d%time.Second != 0 || d/time.Second > math.MaxUint32 || !sshCommandLimit(settings, uint32(d/time.Second)) {
		return nil, ErrSshCommandRefused
	}
	return &sshOperation{operation: "exec", user: "agent", exec: sshExecFields{Command: self.Command, Cwd: self.Cwd, Stdin: []byte(self.Stdin)}, timeout: uint32(d / time.Second)}, nil
}

// The guest never confirmed the command: it was away, it refused the session, or its answer was lost. The command may
// have run in the last case, so this doesn't say that it did not.
var errSshCommandUnconfirmed = fmt.Errorf("%w: it can't be reached now, or it did not confirm the command", ErrSshCommandRefused)

// An effect and its ephemeral result are private to this invocation.
// A stored outcome has no output and never reconstructs an invocation.
type SshExecTool struct {
	tools      *EnclaveTools
	native     *HarnessRun
	route      *sshCommandRoute
	reach      *harnessCrossingView
	op         sshOperation
	run        *RunFile
	disclosure uint32
	request    *StoredCanonicalAction
	// The facts of the card whose yes the command goes by, nil for this tool's own. Set before the gate runs it.
	asked []harnessYesFact
	tool  string
	// The name the Harness's call gave, for its failures. Empty at the other entry points.
	host string
	// The call may run in several enclaves, so its answer names this one.
	placed   bool
	progress func()
	lock     sync.Mutex
	// The person's Submit in ur's private dialog approved this very call
	// (DESIGN-COMPUTE §37.15), so it needs no kind 24 of its own.
	submitted bool
	started   atomic.Bool
	// The guest confirmed that it runs the command.
	begun  atomic.Bool
	read   atomic.Bool
	result *SshExecResult
}

// File and admission state must refer to precisely the same boot.
func (self *sshCommandRoute) reach(ctx context.Context) (*harnessCrossingView, error) {
	if !self.current(ctx) {
		return nil, ErrSshCommandRefused
	}
	var view *harnessCrossingView
	// a configuration that arrived since is followed, as current follows one
	err := self.grant.local.checkFollowed(ctx, func() error {
		var err error
		view, err = self.core.childReach(ctx, self.target)
		return err
	})
	if err != nil {
		return nil, enclaveTierRefusalOr(err, ErrSshCommandRefused)
	}
	if !view.valid() || view.read == nil || view.read.Version != self.read.Version || view.read.vaultId != self.read.vaultId ||
		view.read.WriterSidecarId != self.read.WriterSidecarId || !self.current(ctx) {
		return nil, ErrSshCommandRefused
	}
	return view, nil
}

// An active service route also counts while Internet egress is off.
// Untagged sponsor proof on this transport excludes other members.
func sshExecOutward(file *RunFile, view *harnessCrossingView) bool {
	return file == nil || !view.valid() || (file.Tainted || file.Scheduled) && view.reaches()
}

// Reconstruct the exact signed content including target, cwd and
// stdin. No user-entered secret or expanded credential enters it.
func (self *SshExecTool) action() (*StoredCanonicalAction, error) {
	var matcher *SecretMatcher
	if self.tools != nil {
		matcher = self.tools.commandMatcher(&self.op)
		if matcher == nil {
			return nil, ErrSshCommandRefused
		}
	}
	return self.actionWithMatcher(matcher)
}

// The authenticated native loop alone can supply the live run. A
// process adapter with the same name or run file still needs a person.
func (self *SshExecTool) nativeCommand() bool {
	run, tools, file := self.native, self.tools, self.run
	if run == nil || run.runs == nil || run.schedule != nil || run.scheduleRestricted ||
		file == nil || !file.NativeHarness || file.Harness != HarnessRunHarnessName || file.Scheduled || !file.Tainted ||
		len(file.Marks) != 0 || len(file.Gaps) != 0 || file.RunId == (Id{}) || file.RunId != run.Id() || !run.Tainted() ||
		self.tool != "ssh_exec" || self.op.operation != "exec" || self.op.user != "agent" ||
		tools == nil || tools.place == nil || tools.run != file.RunId || tools.agent == (Id{}) || tools.agent != run.AgentId() ||
		!self.reach.valid() || tools.place.memberId != self.reach.sponsor {
		return false
	}
	marks, err := run.Marks()
	return err == nil && marks == 0
}

// Use the device's current witness only on its own verified command.
// A nil interface deliberately keeps the mandatory secret rule.
func (self *SshExecTool) actionWithMatcher(matcher *SecretMatcher) (*StoredCanonicalAction, error) {
	view := self.reach
	if !view.valid() || self.run == nil || !sshExecOutward(self.run, view) || !view.reaches() {
		return nil, ErrSshCommandRefused
	}
	mode, ok := enclaveEgressBridgeMode(view.mode)
	egress := uint32(mode)
	if view.mode == EnclaveEgressDirect {
		egress = approvalComputeEgressModeDirect
	} else if !ok {
		return nil, ErrSshCommandRefused
	}
	text, err := json.Marshal(sshCommandText{Command: self.op.exec.Command, Timeout: self.op.timeout})
	if err != nil {
		return nil, err
	}
	send := &protocol.SendFields{TargetMemberId: view.sponsor.Bytes(), Text: string(text), Cwd: self.op.exec.Cwd, Stdin: string(self.op.exec.Stdin)}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(send)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	reasons := []string{}
	for _, reason := range self.run.TaintReasons {
		if reason == "" || reason == RunTaintFileMissing {
			return nil, ErrSshCommandRefused
		}
		reasons = append(reasons, string(reason))
	}
	if self.run.Scheduled && len(reasons) == 0 {
		reasons = []string{approvalScheduledScopeReason}
	}
	if len(reasons) == 0 {
		return nil, ErrSshCommandRefused
	}
	facts := &SafetyAutoFacts{Text: self.op.exec.Command + "\n" + send.Cwd + "\n" + send.Stdin}
	if matcher != nil && self.nativeCommand() {
		facts.Secrets = matcher
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		Tool: self.tool, Subject: view.guest.Bytes(), Enclave: view.enclave, EgressMode: egress, Send: send, BodySha256: digest[:],
		TaintReasons: reasons, Auto: SafetyAutoFields(SidecarActionTaintedSend, facts, nil)})
}

// Before hashing any command, reject values that match this device's
// protected credential material even if entered literally.
func (self *EnclaveTools) commandMatcher(op *sshOperation) *SecretMatcher {
	matcher, err := self.core.SecretMatcher()
	if err != nil || !op.safeCommand(matcher) {
		return nil
	}
	return matcher
}

// Check each unescaped value separately before a hash can be taken.
func (self *sshOperation) safeCommand(matcher *SecretMatcher) bool {
	return matcher != nil && !matcher.Matches([]byte(self.exec.Command)) && !matcher.Matches([]byte(self.exec.Cwd)) && !matcher.Matches(self.exec.Stdin)
}

// Review without sending. Only the registered caller selects the entry
// point. Neither a proxy nor a weaker transport is a usable fallback.
func (self *EnclaveTools) PrepareSshExec(ctx context.Context, tool string, args SshExecInput, progress func()) (*SshExecTool, error) {
	return self.prepareSshExec(ctx, tool, args, progress, nil)
}

// Prepares one command, has ask put it to its person where it needs one, and runs it. Where their yes no
// longer held, since what it rested on changed, nothing was sent, and a new card says what changed, at most
// HarnessSettings.ChangedAskCount cards. A refusal of ask's is answered as it is.
func (self *EnclaveTools) RunSshExec(ctx context.Context, tool string, args SshExecInput, progress func(),
	ask func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error)) (*SshExecResult, error) {
	told := []string(nil)
	for asked := 1; ; asked += 1 {
		cmd, err := self.PrepareSshExec(ctx, tool, args, progress)
		if err != nil {
			return nil, err
		}
		request := cmd.Approval()
		if request == nil {
			return cmd.Finish(ctx, nil)
		}
		request.Summary = harnessYesAskedAgain(told)
		outcome, err := ask(ctx, request)
		if err != nil {
			return nil, err
		}
		changed := harnessYesChangedOf(outcome)
		if changed == nil || ctx.Err() != nil || self.core.settings.Harness.ChangedAskCount <= asked {
			return cmd.Finish(ctx, outcome)
		}
		told = changed.what
	}
}

// Keep the native witness private to the authenticated before-hook.
func (self *EnclaveTools) prepareSshExec(ctx context.Context, tool string, args SshExecInput, progress func(), native *HarnessRun) (*SshExecTool, error) {
	switch tool {
	case "ssh_exec", "enclave_exec", "ur ssh", "ur enclave ssh":
	default:
		return nil, ErrSshCommandRefused
	}
	file := self.current(ctx)
	if file == nil || self.agent == (Id{}) || self.core.settings.Ssh == nil {
		return nil, ErrSshCommandRefused
	}
	op, err := args.operation(self.core.settings.Harness)
	if err != nil || self.commandMatcher(op) == nil {
		return nil, ErrSshCommandRefused
	}
	route, err := self.core.resolveSshCommand(ctx, args.Host, "agent")
	if err != nil || route.target.MemberId != self.place.memberId || route.target.CallerId != self.place.sidecarId {
		return nil, ErrSshCommandRefused
	}
	// what else the command rests on is compared, as its person's yes is
	route.later = true
	view, err := route.reach(ctx)
	if err != nil {
		return nil, err
	}
	version, err := self.disclosure(ctx, view.enclave.Provider)
	if err != nil {
		return nil, err
	}
	op.egress, op.dials = view.mode, view.dials
	op.key = make([]byte, sha256.Size)
	if _, err := rand.Read(op.key); err != nil {
		return nil, err
	}
	if _, err := op.scope(self.core.settings.Ssh, HarnessRunOrigin(self.run, self.agent, file.Tainted)); err != nil {
		return nil, err
	}
	cmd := &SshExecTool{tools: self, native: native, tool: tool, route: route, reach: view, run: file, op: *op, disclosure: version, progress: progress}
	if sshExecOutward(file, view) {
		cmd.request, err = cmd.action()
		if err != nil {
			return nil, err
		}
	}
	return cmd, nil
}

// No automatic upgrade to a different role, setting, right or reach.
func (self *SshExecTool) current(ctx context.Context) bool {
	changed, ok := self.changed(ctx)
	return ok && len(changed) == 0
}

// What a person's yes to this command rests on that is no longer as it was, or false where the command may not run
// whatever they say.
func (self *SshExecTool) changed(ctx context.Context) ([]string, bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	file := self.tools.current(ctx)
	begun := self.request == nil && self.begun.Load()
	if file == nil || self.tools.commandMatcher(&self.op) == nil {
		return nil, false
	}
	if !self.sameRun(file) {
		if self.request == nil || self.started.Load() {
			return nil, false
		}
		return []string{harnessYesRead}, true
	}
	if self.request != nil && len(self.request.Action.GetAuto().GetRules()) == 0 && !self.nativeCommand() {
		return nil, false
	}
	v, err := self.tools.disclosure(ctx, self.reach.enclave.Provider)
	if err != nil || v != self.disclosure {
		return nil, false
	}
	view, err := self.route.reach(ctx)
	if err != nil {
		return nil, false
	}
	if changed := self.yesChanged(view); 0 < len(changed) {
		return changed, true
	}
	return nil, view.sameReach(self.reach) && view.mode == self.op.egress && view.dials == self.op.dials &&
		(self.submitted || begun || sshExecOutward(file, view) == (self.request != nil))
}

// Whether the run is still what the command was prepared for. What the run
// reads while a command that needed no kind 24 runs is not in that command:
// a long one goes on beside other calls as a job, and its reply taints the
// run anyway. One a person submitted goes on for the same reason, since to
// stop it would leave what its private value began half done. Until the guest
// confirmed its start, anything read stops it.
func sshExecSameRun(prepared, now *RunFile, begun bool) bool {
	if now == nil || now.Scheduled != prepared.Scheduled || now.NativeHarness != prepared.NativeHarness || now.Harness != prepared.Harness {
		return false
	}
	return begun && (now.Tainted || !prepared.Tainted) || now.Tainted == prepared.Tainted && slices.Equal(now.TaintReasons, prepared.TaintReasons) &&
		slices.Equal(now.Marks, prepared.Marks) && slices.Equal(now.Gaps, prepared.Gaps)
}

// Whether now is the run this command is for: any change ends one that asks for kind 24, and one that asks for none until
// the guest confirmed its start.
func (self *SshExecTool) sameRun(now *RunFile) bool {
	return sshExecSameRun(self.run, now, self.request == nil && self.begun.Load())
}

// What an approval still being asked rests on that view, a later one, no longer has. A command that needs none, or that
// started, is held to its reach alone.
func (self *SshExecTool) yesChanged(view *harnessCrossingView) []string {
	if self.request == nil || self.started.Load() {
		return nil
	}
	return harnessYesChanged(self.yesFacts(), view.facts())
}

// The facts of the card this command waits on, its own unless an earlier one asked (harnessYesEffect).
func (self *SshExecTool) yesFacts() []harnessYesFact {
	if self.asked != nil {
		return self.asked
	}
	return self.reach.facts()
}

// See harnessYesEffect.
func (self *SshExecTool) askedWith(facts []harnessYesFact) { self.asked = facts }

// A command's bytes name no call, so the yes to one may be spent by a later call of the same: an agent outside the
// Harness asks again once its person has decided (SidecarRestingEffect).
func (self *SshExecTool) RestsOn() []byte { return harnessYesRests(self.reach.facts()) }

// See RestsOn.
func (self *SshExecTool) HeldTo(rests []byte) { self.asked = harnessYesRestsOf(rests) }

// The same command may be asked for again once its person's yes no longer held (SidecarReaskedEffect).
func (self *SshExecTool) AsksAgain() bool { return true }

// A nil request means a verified write, never permission to retry.
func (self *SshExecTool) Approval() *HarnessAuthorizeRequest {
	if self.request == nil {
		return nil
	}
	return &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: self.request, Uses: 1, PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Effect: self}
}

// A successful checked action has an outcome on the same sidecar and
// agent. There is no acting as the person even with tty confirmation.
func sshRunApproval(ctx context.Context, core *Sidecar, req *HarnessAuthorizeRequest, tool string, run, agent Id) (*SidecarOutcome, error) {
	if req == nil {
		return nil, nil
	}
	if core == nil || req.Action == nil || req.Action.Action == nil || req.Kind != SidecarActionTaintedSend || req.Uses != 1 || req.Effect == nil ||
		req.Action.Action.GetTool() != tool || req.Action.Action.GetKind() != uint32(req.Kind) || run == (Id{}) || agent == (Id{}) {
		return nil, ErrSshCommandRefused
	}
	action, err := NewSidecarAction(req.Action, req.PolicyRisk, req.AgentAskedRisk, &run, &agent)
	if err != nil {
		return nil, err
	}
	action.Uses, action.Effect, action.Summary = req.Uses, req.Effect, req.Summary
	if err := core.Authorize(ctx, action, nil); err != nil {
		return nil, err
	}
	return action.Outcome, nil
}

// Require the actual one-use gate to supply this command's unique key.
func sshCommandSpend(ctx context.Context, stored *StoredCanonicalAction, key []byte) (approvalCommandOrigin, bool) {
	zero := approvalCommandOrigin{}
	spend, ok := ApprovalSpendFromContext(ctx)
	origin, has := ctx.Value(approvalCommandOriginKey{}).(approvalCommandOrigin)
	if !ok || !has || origin.run == (Id{}) || origin.agent == (Id{}) || origin.device == (Id{}) || spend.ApprovalId == (Id{}) || len(spend.Decisions) == 0 ||
		!approvalIsCommand(stored) || stored.Action.GetScope() || !bytes.Equal(spend.Action, stored.Bytes) {
		return zero, false
	}
	expected := ApprovalEffectKey(spend.ApprovalId, stored.ActionId(spend.ApprovalId))
	return origin, bytes.Equal(expected[:], key)
}

// The single reservation may only name this same active call.
func (self *SshExecTool) Run(ctx context.Context, key []byte) ([]byte, error) {
	origin, ok := sshCommandSpend(ctx, self.request, key)
	if !ok || origin.run != self.tools.run || origin.agent != self.tools.agent || origin.device != self.route.target.CallerId {
		return nil, ErrSidecarEffectNotDone
	}
	changed, ok := self.changed(ctx)
	if !ok {
		return nil, ErrSidecarEffectNotDone
	}
	if 0 < len(changed) {
		return nil, &harnessYesChangedError{what: changed}
	}
	stored, err := self.action()
	if err != nil || !bytes.Equal(self.request.Bytes, stored.Bytes) {
		return nil, ErrSidecarEffectNotDone
	}
	if err := self.invoke(ctx, key); err != nil {
		return nil, err
	}
	return self.route.target.writer.Bytes(), nil
}

// One command on a reviewed route, with the exact authority that holds
// for its whole length. A person's has no run and no agent.
type sshCommandCall struct {
	core     *Sidecar
	route    *sshCommandRoute
	op       sshOperation
	origin   *HarnessOrigin
	run      Id
	agent    Id
	current  func(context.Context) bool
	progress func()
	// Set once the guest confirmed that it runs the command. Nil where nobody asks.
	begun *atomic.Bool
}

// Bound the caller's wait, including allowance for the guest's final
// stop and stream drain. Only a verified reply can report a timeout.
func (self *sshCommandCall) do(ctx context.Context) (*SshExecResult, error) {
	core := self.core
	settings := core.settings.Ssh
	timeout := time.Duration(self.op.timeout) * time.Second
	cleanup := core.settings.Harness.BashStopTimeout
	if cleanup <= 0 || cleanup > time.Duration(math.MaxInt64)-timeout || settings.ExecStreamMaxByteCount <= 0 {
		return nil, ErrSidecarEffectNotDone
	}
	clock := clockOrReal(core.clock)
	deadline := clock.Now().Add(timeout + cleanup)
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	owner := &Harness{clock: clock}
	wait := &HarnessWait{Row: "K-22", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsCall,
		On: "the guest to finish or confirm the stopped command", Deadline: deadline, RunId: self.run, AgentId: self.agent}
	if call, ok := HarnessCallFromContext(ctx); ok && call.agent != nil {
		owner = call.agent.harness
		wait.CallId = call.ToolCallId()
	}
	client := &sshCommandClient{op: self.op, settings: settings, origin: self.origin,
		current: func() bool { return life.Err() == nil && clock.Now().Before(deadline) && self.current(life) }}
	progress := func() {
		if self.progress != nil && life.Err() == nil {
			self.progress()
		}
	}
	output := &sshExecOutput{limit: settings.ExecStreamMaxByteCount, progress: progress}
	begun := self.begun
	if begun == nil {
		begun = &atomic.Bool{}
	}
	client.onStart = func() {
		begun.Store(true)
		progress()
	}
	client.onOutput = output.append
	done := make(chan struct{})
	var invokeErr error
	go func() { defer close(done); invokeErr = self.route.invoke(life, client) }()
	if err := owner.Wait(ctx, wait, done, nil); err != nil {
		return nil, err
	}
	if invokeErr != nil && core.log != nil {
		// the run is told no more than that the enclave did not confirm it, or that it was refused
		core.log.Infof("[ssh]enclave %s gave no result of a command, begun %t: %v", self.route.target.EnclaveId, begun.Load(), sshEnclaveLogged(invokeErr))
	}
	if invokeErr != nil && !begun.Load() {
		return nil, errSshCommandUnconfirmed
	}
	if invokeErr != nil || !client.current() {
		return nil, ErrSshCommandRefused
	}
	return &SshExecResult{Stdout: output.stdout.String(), Stderr: output.stderr.String(), ExitCode: client.exit,
		Truncated: output.truncated, TimedOut: client.timedOut}, nil
}

// One dispatch of this call under the key its gate reserved.
func (self *SshExecTool) invoke(ctx context.Context, key []byte) error {
	if !self.started.CompareAndSwap(false, true) {
		return ErrSshCommandRefused
	}
	if !self.current(ctx) {
		return ErrSidecarEffectNotDone
	}
	call := &sshCommandCall{core: self.tools.core, route: self.route, op: self.op, run: self.tools.run, agent: self.tools.agent,
		origin: HarnessRunOrigin(self.tools.run, self.tools.agent, self.run.Tainted), current: self.current, progress: self.progress, begun: &self.begun}
	call.op.key = bytes.Clone(key)
	result, err := call.do(ctx)
	if err != nil {
		return err
	}
	self.lock.Lock()
	self.result = result
	self.lock.Unlock()
	return nil
}

// Release the result at most once. Write the local and inherited taint
// before any part of either stream can reach the caller.
func (self *SshExecTool) Finish(ctx context.Context, outcome *SidecarOutcome) (*SshExecResult, error) {
	if self == nil || self.tools == nil || !self.read.CompareAndSwap(false, true) {
		return nil, ErrSshCommandRefused
	}
	if self.request == nil {
		if outcome != nil {
			return nil, ErrSshCommandRefused
		}
		if err := self.invoke(ctx, self.op.key); err != nil {
			return nil, err
		}
	} else if changed := harnessYesChangedOf(outcome); changed != nil {
		return nil, fmt.Errorf("%w: %w", ErrSshCommandRefused, changed)
	} else if outcome == nil || outcome.State != ApprovalOutcomeDone || outcome.Err != nil || !bytes.Equal(outcome.EffectRef, self.reach.guest.Bytes()) {
		return nil, ErrSshCommandRefused
	}
	self.lock.Lock()
	result := self.result
	self.result = nil
	self.lock.Unlock()
	if result == nil || !self.current(ctx) {
		return nil, ErrSshCommandRefused
	}
	return sshExecRelease(ctx, result, self.tools.taint, self.tools.current, self.route.current)
}

// Run a setup the Harness sends before a command it placed. One that ends
// well answers nothing: its streams are dropped unread, so nothing untrusted
// enters the run. Any other end is released as Finish releases a reply.
func (self *SshExecTool) finishSetup(ctx context.Context) (*SshExecResult, error) {
	if self.request != nil || !self.read.CompareAndSwap(false, true) {
		return nil, ErrSshCommandRefused
	}
	if err := self.invoke(ctx, self.op.key); err != nil {
		return nil, err
	}
	self.lock.Lock()
	result := self.result
	self.result = nil
	self.lock.Unlock()
	if result == nil || !self.current(ctx) {
		return nil, ErrSshCommandRefused
	}
	if result.ExitCode == 0 && !result.TimedOut {
		return nil, nil
	}
	return sshExecRelease(ctx, result, self.tools.taint, self.tools.current, self.route.current)
}

// A callback that returns success without writing the taint does
// not release either stream. Observe the persisted reason and a
// current route independently before returning any bytes.
func sshExecRelease(ctx context.Context, result *SshExecResult, taint func(context.Context, RunTaintReason) error, read func(context.Context) *RunFile, current func(context.Context) bool) (*SshExecResult, error) {
	if err := taint(ctx, RunTaintUntrustedData); err != nil {
		return nil, err
	}
	file := read(ctx)
	if file == nil || !file.Tainted || !slices.Contains(file.TaintReasons, RunTaintUntrustedData) || !current(ctx) || ctx.Err() != nil {
		return nil, ErrSshCommandRefused
	}
	return result, nil
}
