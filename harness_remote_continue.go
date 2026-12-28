//go:build !ios_extension && !sidecar_http && !js

// The plan contains no session bytes. Each side derives the target
// from its own live view and reads the selected history independently.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// Only the native launcher can originate the reviewed-person operation.
type harnessContinueLink struct{ owner *Sidecar }

// The local record's live enrollment is the sole native provider. A
// Worker has no SSH implementation and keeps the existing refusal.
func (self *sidecarSessionLiveness) sessionLink() SessionEnclaveLink {
	if self == nil || self.sidecar == nil {
		return nil
	}
	return &harnessContinueLink{owner: self.sidecar}
}

// Derive exactly what the person reviews without opening a transport.
// Do not let a second file with the same name redirect a continuation.
func (self *harnessContinueLink) LocalTarget(ctx context.Context, name string) (SessionEnclaveTarget, error) {
	var none SessionEnclaveTarget
	if _, run := HarnessCallFromContext(ctx); run {
		return none, ErrSessionContinueEnclave
	}
	return self.resolve(ctx, name, nil)
}

// Local-only inspection during a native preflight. Do not dial or
// acquire a management session on behalf of an unconfirmed run. The run that
// is continued has often just made its agent's repo, a new configuration. One
// that arrives meanwhile is followed, and the enclave looked for again under it.
func (self *harnessContinueLink) resolve(ctx context.Context, name string, captured **harnessCrossingView) (SessionEnclaveTarget, error) {
	var target SessionEnclaveTarget
	if self == nil || self.owner == nil || ctx.Err() != nil || name == "" || strings.TrimSpace(name) != name {
		return target, ErrSessionContinueEnclave
	}
	core := self.owner
	core.followSshConfig(ctx)
	authority, ok := core.authority().(*ConfigAuthority)
	if !ok || authority == nil || core.settings == nil || core.settings.Ssh == nil {
		return target, core.noContinuation("this device follows no configuration")
	}
	err := sshCheckFollowed(ctx, authority.client, core.settings.Ssh, func() error {
		local, err := core.sshAttachIdentity()
		if err != nil {
			return core.noContinuation("this device's SSH key does not stand")
		}
		target, err = self.resolveAs(ctx, local, name, captured)
		return err
	})
	return target, err
}

// resolve for local, this device under its registered key, by the
// configuration that stands now. Without a target every field is zero.
func (self *harnessContinueLink) resolveAs(ctx context.Context, local *sshDeviceIdentity, name string, captured **harnessCrossingView) (SessionEnclaveTarget, error) {
	var none SessionEnclaveTarget
	core := self.owner
	store, err := core.EnclaveSettingsStore()
	if err != nil || store == nil {
		return none, core.noContinuation("no store of the enclaves' settings")
	}
	place, err := store.place()
	if err != nil || place == nil || place.sidecarId != local.device {
		return none, core.noContinuation("no vault to read the enclaves' settings in")
	}
	scope, err := core.memberScopeWithin(ctx, core.captureEnclaveCommandScope, place.memberId)
	if err != nil || scope == nil {
		return none, core.noContinuation("the member's scope does not stand")
	}
	id, err := store.ResolveName(ctx, name)
	if err != nil {
		return none, err
	}
	read, err := store.readAt(ctx, place, id)
	if err != nil || read == nil || read.File == nil || read.File.Name != name || read.File.Role != "agents" || len(read.File.Incarnations) == 0 || len(read.PassedOver) != 0 || read.Version != read.base {
		return none, core.noContinuation("the enclave's settings do not stand")
	}
	last := read.File.Incarnations[len(read.File.Incarnations)-1]
	if last == nil || last.SidecarId == nil || *last.SidecarId == (Id{}) || last.Step != EnclaveStepRunning {
		return none, core.noContinuation("the enclave does not run")
	}
	target := RemoteHarnessTarget{Name: "enclave:" + name, NetworkId: local.network, MemberId: place.memberId, CallerId: local.device, EnclaveId: id, Incarnation: last.Incarnation, writer: *last.SidecarId, scope: scope}
	verifier, err := core.EnclaveVerifier()
	if err != nil || verifier == nil {
		return none, core.noContinuation("nothing here verifies an enclave's evidence")
	}
	instance, err := sshEnclaveFromSettings(read.File, target, verifier.formats)
	if err != nil {
		return none, core.noContinuation("the enclave's evidence does not hold")
	}
	key, err := local.registry.HostKey(id, target.writer, instance.keys.GetSshHostPublicKey())
	if err != nil || key == nil {
		return none, core.noContinuation("the enclave's host key does not stand")
	}
	grant := &sshDeviceGrant{local: local, enclave: instance, source: AclSidecarSubject(local.device), target: target.writer, sourceKey: local.signer.PublicKey(), targetKey: key}
	view, err := core.childReach(ctx, target)
	if refused := enclaveTierRefusalOr(err, nil); refused != nil {
		return none, refused
	}
	if err != nil || !view.valid() || view.read == nil || view.read.Version != read.Version || grant.verifyFollowed(ctx) != nil || !target.currentScope() {
		return none, core.noContinuation("this device may not reach the enclave, or its settings moved")
	}
	if captured != nil {
		*captured = view
	}
	return harnessContinuationTarget(view, instance)
}

// The refusal a person hears, which says nothing of the enclave. What was missing is for this device's own log, in
// fixed words, as a command's route has it (sshNoRoute).
func (self *Sidecar) noContinuation(why string) error {
	if self.log != nil {
		self.log.Infof("[harness]no enclave to continue a run in: %s", why)
	}
	return ErrSessionContinueEnclave
}

// Current guest policy includes service and listener dials even when
// the default route is off. A bootstrap mismatch is never a new target.
func harnessContinuationTarget(view *harnessCrossingView, instance *sshEnclaveInstance) (SessionEnclaveTarget, error) {
	if !view.valid() || instance == nil || view.guest != instance.device || view.enclave.Name == "" || Id(view.enclave.EnclaveId) != instance.id || view.enclave.Incarnation != instance.incarnation {
		return SessionEnclaveTarget{}, ErrSessionContinueEnclave
	}
	return SessionEnclaveTarget{EnclaveId: instance.id, SidecarId: instance.device, SponsorId: view.sponsor, Incarnation: instance.incarnation, Name: view.enclave.Name, Role: "agents", Egress: view.mode, ReachesListeners: view.dials}, nil
}

// Never compare only a roster name or accept a caller's re-stated
// destination. The measured host checks its applied runtime policy.
func (self *Harness) continuationReceiver(ctx context.Context, link HarnessAttachLink, caller Id) (*SessionEnclaveContinue, error) {
	native, ok := link.(*sshDeviceLink)
	if !ok || !harnessSponsorPerson(link) || native.grant.enclave == nil || native.grant.source.Id != caller || self.profile() != HarnessProfileEnclave {
		return nil, ErrSessionContinueEnclave
	}
	grant := native.grant
	core := grant.local.core
	role, ok := self.container.(harnessCrossingRole)
	if core == nil || !ok || grant.target != grant.local.device || grant.verifyFollowed(ctx) != nil {
		return nil, ErrSessionContinueEnclave
	}
	continues, err := core.SessionContinue()
	if err != nil || continues == nil || continues.harness != self {
		return nil, ErrSessionContinueEnclave
	}
	return NewSessionEnclaveContinue(continues, core.LocalStore(), func(ctx context.Context) (SessionEnclaveTarget, error) {
		return grant.continuationTarget(ctx, core, role)
	})
}

// What this enclave is for the grant's caller, by the newest configuration it
// was told of. The caller's own agent may have moved that since the link was
// checked, by its new repo, and no key stands here until it is followed. That
// is waited for and both read again, as a person's yes is spent by then.
func (self *sshDeviceGrant) continuationTarget(ctx context.Context, core *Sidecar, role harnessCrossingRole) (SessionEnclaveTarget, error) {
	var target SessionEnclaveTarget
	err := self.local.checkFollowed(ctx, func() error {
		view, err := role.crossingView(ctx)
		if err != nil || !view.valid() || view.owner != core || self.verifyRead(ctx) != nil || ctx.Err() != nil {
			return ErrSessionContinueEnclave
		}
		target, err = harnessContinuationTarget(view, self.enclave)
		return err
	})
	return target, err
}

// The catalog is local. Every other field is part of the person's decision,
// including where the reviewed path ends and the marks it carries (QD-2091).
func harnessContinuationStamp(plan SessionContinuePlan) (string, error) {
	if plan.Enclave == nil || plan.Enclave.ConfirmationId == (Id{}) || plan.RunId == (Id{}) ||
		plan.NodeId == (Id{}) || plan.AgentId == (Id{}) || plan.Model == "" || plan.Live || plan.LiveUnknown != "" ||
		plan.Act != SessionContinueActContinue && plan.Act != SessionContinueActFork {
		return "", ErrSessionEnclaveConfirm
	}
	plan.PreviousModelHere = false
	data, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return "ur:continue:1:" + plan.Enclave.ConfirmationId.String() + ":" + hex.EncodeToString(digest[:]), nil
}

// Select held history. No instructions, approval, caller identity or
// context bytes may accompany a continuation.
func harnessContinuationCommand(plan SessionContinuePlan) (*HarnessRpcCommand, error) {
	stamp, err := harnessContinuationStamp(plan)
	if err != nil {
		return nil, err
	}
	return harnessContinueSelectors(stamp, plan, plan.Enclave.AgentName)
}

// Both destination types carry only canonical selectors on the link.
func harnessContinueSelectors(stamp string, plan SessionContinuePlan, agent string) (*HarnessRpcCommand, error) {
	cmd := NewHarnessRpcCommand(stamp, HarnessRpcContinue)
	if cmd.SetField("run", plan.RunId) != nil || cmd.SetField("at", plan.NodeId) != nil ||
		cmd.SetField("act", plan.Act) != nil || cmd.SetField("model", plan.Model) != nil ||
		agent != "" && cmd.SetField("agent", agent) != nil {
		return nil, ErrSessionEnclaveConfirm
	}
	return cmd, nil
}

// Require the exact version and canonical selectors at the receiver.
// The authenticated peer supplies the person origin, never a line field.
func harnessContinuationSpec(cmd *HarnessRpcCommand) (*SessionContinueSpec, Id, error) {
	return harnessReadContinuation(cmd, "ur:continue:1:")
}

// The receiver supplies the exact domain for its own endpoint type.
func harnessReadContinuation(cmd *HarnessRpcCommand, domain string) (*SessionContinueSpec, Id, error) {
	if cmd == nil || cmd.Type != HarnessRpcContinue || harnessOriginCheck(cmd.Origin) != nil ||
		cmd.Origin.Kind != HarnessOriginPerson {
		return nil, Id{}, ErrSessionEnclaveConfirm
	}
	frame, ok := strings.CutPrefix(cmd.Id, domain)
	text, digest, split := strings.Cut(frame, ":")
	confirmation, valid := harnessWatchId(text)
	if !ok || !split || !valid || len(digest) != 2*sha256.Size || strings.ToLower(digest) != digest {
		return nil, Id{}, ErrSessionEnclaveConfirm
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return nil, Id{}, ErrSessionEnclaveConfirm
	}
	run, runOk := harnessWatchId(cmd.fields.str("run"))
	node, nodeOk := harnessWatchId(cmd.fields.str("at"))
	spec := &SessionContinueSpec{RunId: run, At: node.String()}
	if !runOk || !nodeOk || !cmd.Decode("act", &spec.Act) || spec.Act != SessionContinueActContinue && spec.Act != SessionContinueActFork {
		return nil, Id{}, ErrSessionEnclaveConfirm
	}
	expected := 3
	if cmd.Field("agent") != nil {
		if !cmd.Decode("agent", &spec.Name) || spec.Name == "" {
			return nil, Id{}, ErrSessionEnclaveConfirm
		}
		expected++
	}
	if cmd.Field("model") != nil {
		if !cmd.Decode("model", &spec.Model) || spec.Model == "" {
			return nil, Id{}, ErrSessionEnclaveConfirm
		}
		expected++
	}
	if len(cmd.fields) != expected {
		return nil, Id{}, ErrSessionEnclaveConfirm
	}
	return spec, confirmation, nil
}

// A gated invocation names the very same confirmation and review,
// with a second, independently consumed identifier (QD-2092).
func harnessContinuationVersion(stamp string, key []byte) (string, error) {
	if key == nil {
		return stamp, nil
	}
	suffix, ok := strings.CutPrefix(stamp, "ur:continue:1:")
	if !ok || !validContinuationEffectKey(key) {
		return "", ErrSessionEnclaveConfirm
	}
	return "ur:continue:2:" + suffix + ":" + hex.EncodeToString(key), nil
}

// Split the key without ever interpreting an invalid v2 as v1.
func harnessContinuationFrame(cmd *HarnessRpcCommand) (*SessionContinueSpec, Id, []byte, error) {
	if cmd == nil {
		return nil, Id{}, nil, ErrSessionEnclaveConfirm
	}
	inner := *cmd
	var key []byte
	if frame, ok := strings.CutPrefix(cmd.Id, "ur:continue:2:"); ok {
		last := strings.LastIndexByte(frame, ':')
		if last <= 0 || len(frame)-last-1 != 2*sha256.Size {
			return nil, Id{}, nil, ErrSessionEnclaveConfirm
		}
		value, err := hex.DecodeString(frame[last+1:])
		if err != nil || !validContinuationEffectKey(value) || hex.EncodeToString(value) != frame[last+1:] {
			return nil, Id{}, nil, ErrSessionEnclaveConfirm
		}
		key = value
		inner.Id = "ur:continue:1:" + frame[:last]
	}
	spec, confirmation, err := harnessContinuationSpec(&inner)
	if err != nil {
		return nil, Id{}, nil, err
	}
	return spec, confirmation, key, nil
}

// The guest checks admission before reading its own vault. Recompute the
// review from that vault, then recheck it at the durable spend and start.
func (self *HarnessRpcServer) continueHere(ctx context.Context, link HarnessAttachLink, peer Id, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	if command != nil && strings.HasPrefix(command.Id, harnessDeviceContinuePrefix) {
		return self.continueOnDevice(ctx, link, peer, command)
	}
	spec, confirmation, key, err := harnessContinuationFrame(command)
	if err != nil || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrSessionContinueEnclave
	}
	receiver, err := self.harness.continuationReceiver(ctx, link, peer)
	if err != nil {
		return nil, err
	}
	current, err := receiver.current(ctx)
	if err != nil || receiver.continues.checkTarget(current, peer) != nil || current.SidecarId != receiver.continues.reader.record.writer.sidecarId {
		return nil, ErrSessionContinueEnclave
	}
	work, err := receiver.continues.plan(ctx, spec)
	if err != nil || work.liveErr != nil {
		return nil, ErrSessionContinueRefused
	}
	work.plan.Enclave = &SessionEnclaveReview{Target: current, ConfirmationId: confirmation, AgentName: spec.Name}
	stamp, err := harnessContinuationStamp(*work.plan)
	if err != nil {
		return nil, err
	}
	stamp, err = harnessContinuationVersion(stamp, key)
	if err != nil || stamp != command.Id || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrSessionEnclaveConfirm
	}
	started, err := receiver.receive(ctx, peer, SidecarActConfirmed, *work.plan, key)
	if err != nil || !self.mayListAgents(ctx, link, peer) {
		return nil, ErrSessionContinueRefused
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, started)
}

// Use exactly one verified management link and one send. A lost reply can
// never justify replay, local execution or transfer to another incarnation.
func (self *harnessContinueLink) SendContinuation(ctx context.Context, plan SessionContinuePlan) (*SessionContinued, error) {
	return self.sendConfirmed(ctx, plan, nil, nil)
}

// The link to the enclave of name for one continuation, until end. An app opens it over its member replica, as it does its
// person's own views of that enclave. ur daemon has no replica: there the link stands on the scope that the enclave was
// found by, through a permission made here for this one sending. Nobody else holds it, so nothing but the continuation goes
// over that link, and the enclave's sessions stay as shut to ur daemon's other callers as they were (owner decision 1671).
func (self *harnessContinueLink) openManagement(ctx context.Context, name string) (lease *HarnessManagement, end func(), err error) {
	core := self.owner
	life, stop := context.WithCancel(ctx)
	var permit *harnessLinkPermit
	if core.registeredMemberReplica() == nil {
		permit = &harnessLinkPermit{life: life, capture: core.captureEnclaveCommandScope, current: func() bool { return life.Err() == nil },
			opened: func(*HarnessRemoteSession) error { return nil }}
	}
	lease, err = core.openHarnessManagementAs(life, permit, "enclave:"+name)
	if err != nil {
		stop()
		return nil, nil, err
	}
	return lease, func() {
		lease.Close()
		stop()
	}, nil
}

// Only a successful gate can supply the effect key. The optional guard
// revalidates a tool's exact decision immediately before the signed send.
func (self *harnessContinueLink) sendConfirmed(ctx context.Context, plan SessionContinuePlan, key []byte, currentCall func() bool) (*SessionContinued, error) {
	cmd, err := harnessContinuationCommand(plan)
	if err != nil {
		return nil, err
	}
	cmd.Id, err = harnessContinuationVersion(cmd.Id, key)
	if err != nil {
		return nil, err
	}
	target := plan.Enclave.Target
	current, err := self.LocalTarget(ctx, target.Name)
	if err != nil || current != target {
		return nil, ErrSessionContinueEnclave
	}
	lease, end, err := self.openManagement(ctx, target.Name)
	if err != nil {
		return nil, err
	}
	defer end()
	isCurrent := false
	var reply *HarnessRpcResponse
	err = lease.ask(ctx, lease.startTimeout(), func(ctx context.Context, session *HarnessRemoteSession) (err error) {
		isCurrent = true
		if !session.enclaveEntry || session.runList || session.runLaunch || !harnessSponsorPerson(session.codec.link) {
			return ErrSessionContinueEnclave
		}
		pin := session.codec.link.(*sshDeviceLink).grant.enclave
		if pin == nil || pin.id != target.EnclaveId || pin.device != target.SidecarId || pin.incarnation != target.Incarnation {
			return ErrSessionContinueEnclave
		}
		if fresh, err := self.LocalTarget(ctx, target.Name); err != nil || fresh != target {
			return ErrSessionContinueEnclave
		}
		if currentCall != nil && !currentCall() {
			return ErrSessionEnclaveConfirm
		}
		reply, err = session.call(ctx, cmd, HarnessRpcContinue)
		return err
	})
	if !isCurrent {
		return nil, ErrSessionContinueEnclave
	}
	if err != nil {
		return nil, err
	}
	var started SessionContinued
	if reply == nil || !reply.Success || json.Unmarshal(reply.Data, &started) != nil || started.Plan == nil ||
		started.Name == "" || started.AgentId == (Id{}) || started.NewRunId == (Id{}) || started.NewRunId == plan.RunId {
		return nil, ErrSessionContinueRefused
	}
	stamp, err := harnessContinuationStamp(*started.Plan)
	if err != nil {
		return nil, err
	}
	if stamp, err := harnessContinuationVersion(stamp, key); err != nil || stamp != cmd.Id {
		return nil, ErrSessionEnclaveConfirm
	}
	started.Plan = &plan
	return &started, nil
}
