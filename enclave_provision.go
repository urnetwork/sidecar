//go:build !ios_extension && !sidecar_http

// A device owns one brokered provisioning attempt from the reviewed
// approval through its own authenticated observation of the new guest.
// QD-1669 keeps intermediate secrets and the remaining steps local.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only an already verified host may supply placement, image and device
// services. The requester and the broker cannot select a release or an
// SSH destination. A held image, machine or provider returns an error.
type EnclaveProvisionSource interface {
	EnclaveShapeSource
	EnclaveIndexerQuoteHost
	EnclaveAdminCommandRunner
	Quote(context.Context, EnclaveLaunchReview) (EnclaveLaunchQuote, error)
	Decide(context.Context, []byte) (*bridge.Signed, error)
	RoomImage(context.Context, EnclaveLaunchReview) (EnclaveRoomImage, error)
	RoomPeer(context.Context, EnclaveLifecycleTarget) (*Subprotocol, Id, error)
	RoomHostKey(context.Context, EnclaveLifecycleTarget) ([]byte, error)
	RoomHarnessConfig(context.Context, EnclaveLaunchReview) ([]byte, error)
}

// A source that can revoke the incarnation before the next one starts. The broker ends a machine at once, so a stopped
// room seldom signs its own revocation, and two admitted incarnations of one enclave must never stand.
type enclavePredecessorHost interface {
	settlePredecessor(context.Context, EnclaveLifecycleTarget) error
}

// A source that knows the newest incarnation the broker holds of an enclave, 0 for none. It settles what a start that
// was cut off left behind (EnclaveLauncher.nextIncarnation).
type enclaveIncarnationHost interface {
	latestIncarnation(context.Context, Id) (uint64, error)
}

// Values pinned by the selected current policy and image inventory.
type EnclaveRoomImage struct {
	// True only for a reviewed volume which outlives this incarnation.
	PersistentVolume  bool
	Version           string
	PayloadRootSha256 [sha256.Size]byte
	ProfileExpiresMs  int64
}

// A local step runner. The shared compute client retains its normal
// closed catalog. Only this installation has the approved offer source.
type EnclaveProvisioner struct {
	EnclaveProvisionSource
	device    *Sidecar
	client    *EnclaveClient
	store     *EnclaveSettingsStore
	verifier  *EnclaveVerifier
	admitter  *EnclaveAdmitter
	recorder  *EnclaveRecorder
	gate      *ComputePolicyGate
	lifecycle *EnclaveLifecycle
}

// Register only after all required components and current policy gates
// can be obtained. The ordinary approval lookup remains the sole retry
// entry, and never mints a second identity or repeats a provider create.
func (self *Sidecar) InstallEnclaveProvisioner(source EnclaveProvisionSource, controls *EnclaveLifecycle) (func(), error) {
	if self == nil || source == nil || controls == nil || controls.Sidecar != self || controls.Keeper == nil {
		return nil, ErrEnclaveNoProvider
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	if store != controls.Store || controls.Keeper.Store != store {
		return nil, ErrEnclaveSettingsUnavailable
	}
	base, err := self.EnclaveClient()
	if err != nil {
		return nil, err
	}
	verifier, err := self.EnclaveVerifier()
	if err != nil {
		return nil, err
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	record, err := self.EnclaveRecorder(store)
	if err != nil {
		return nil, err
	}
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: self, State: self.verifiedConfigState, AdminCommands: source, Settings: store.settings})
	if err != nil {
		return nil, err
	}
	client := newEnclaveClient(&enclaveClientArgs{Compute: base.compute, Shapes: source, Formats: base.formats, Settings: base.settings})
	lifecycle := *controls
	host := &EnclaveProvisioner{EnclaveProvisionSource: source, device: self, client: client, store: store, verifier: verifier,
		admitter: admitter, recorder: record, gate: gate, lifecycle: &lifecycle}
	lifecycle.RecordStop = record.Stop
	host.bindLifecycle()
	return self.InstallEnclaveLaunchHost(host)
}

// The same target-bound device controls as the registered launcher.
func (self *EnclaveProvisioner) DeviceLifecycle() *EnclaveLifecycle { return self.lifecycle }

// One attempt. Keep credentials out of recoverable settings and receipts.
type enclaveAttempt struct {
	host     *EnclaveProvisioner
	review   EnclaveLaunchReview
	role     protocol.EnclaveRole
	image    EnclaveRoomImage
	file     *EnclaveSettingsFile
	read     *EnclaveSettingsRead
	state    *EnclaveProvisionState
	hash     [sha256.Size]byte
	identity []byte
	keys     *protocol.EnclavePublicKeys
	target   EnclaveLifecycleTarget
	// Whether this attempt makes the enclave's settings file, which a refusal then takes back.
	first bool
}

// Revalidate the sponsor and freshness ticket on every sensitive step.
// An older acknowledged disclosure under grace never admits a new room.
func (self *enclaveAttempt) current(ctx context.Context) error {
	if !enclaveHousekeepCurrent(ctx) {
		return ErrSidecarGateDenied
	}
	p := self.host
	review := self.review
	if review.Provider != EnclaveProviderCathedral || review.Label != "" || review.NeedsDisclosure || review.DisclosureVersion < 2 {
		return ErrDisclosureRequired
	}
	launcher, err := p.device.EnclaveLauncher()
	if err != nil || launcher.host != p {
		return ErrEnclaveNoProvider
	}
	if err := launcher.actor(&review); err != nil {
		return err
	}
	if err := launcher.mailRole(review.Role); err != nil {
		return err
	}
	if review != self.review {
		return ErrEnclaveLaunchChanged
	}
	if err := launcher.cathedralPolicy(&review); err != nil {
		return err
	}
	disclosure := "enclave:" + review.Provider
	v, err := launcher.check(ctx, disclosure, review.Label)
	if err != nil {
		return err
	}
	if v != nil && v.Page != nil && !v.Covered {
		return v.Required("")
	}
	if v == nil || v.Id != disclosure || !v.Asks || !v.Covered || v.Scope != ComputeDisclosureScopePerson || v.Version != review.DisclosureVersion || v.Acknowledged < v.Version {
		return ErrDisclosureRequired
	}
	op := ComputeRemoteEnclaveCreate
	if review.Incarnation > 1 {
		op = ComputeRemoteEnclaveStart
	}
	if err := p.gate.RemoteWork(ctx, op); err != nil {
		return err
	}
	image, err := p.RoomImage(ctx, review)
	if err != nil {
		return err
	}
	if review.Store && (review.Role != "indexer" || !image.PersistentVolume) || image.Version == "" || image.PayloadRootSha256 == ([sha256.Size]byte{}) || image.ProfileExpiresMs <= p.device.clock.Now().UnixMilli() ||
		(self.image.Version != "" && image != self.image) {
		return ErrEnclaveLaunchChanged
	}
	self.image = image
	return ctx.Err()
}

// A caller must already have spent exactly this approval. The public
// host API cannot open a provider by presenting a fabricated review.
func (self *EnclaveProvisioner) Run(ctx context.Context, review EnclaveLaunchReview, canonical, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(spend.Decisions) == 0 || spend.ApprovalId == (Id{}) || !bytes.Equal(canonical, spend.Action) {
		return nil, ErrSidecarEffectNotDone
	}
	action, err := ParseStoredCanonicalAction(canonical)
	if err != nil || action.Action.GetKind() != uint32(SidecarActionEnclaveCreate) || action.Action.GetVersion() != 5 {
		return nil, ErrSidecarEffectNotDone
	}
	expected := ApprovalEffectKey(spend.ApprovalId, action.ActionId(spend.ApprovalId))
	fields, err := review.fields()
	if err != nil || !proto.Equal(action.Action.GetEnclave(), fields) || !bytes.Equal(effectKey, expected[:]) {
		return nil, ErrSidecarEffectNotDone
	}
	mode, err := enclaveLaunchEgress(review.Egress)
	if err != nil || action.Action.GetEgressMode() != mode {
		return nil, ErrSidecarEffectNotDone
	}
	attempt, err := self.prepare(ctx, review)
	if err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	attempt.state.EffectKey = enclaveWireKey(effectKey)
	if err := attempt.run(ctx, &protocol.EnclaveCreateRequest{Action: canonical, Decisions: spend.Decisions}); err != nil {
		return nil, err
	}
	return review.EnclaveId.Bytes(), nil
}

// Claim no VM until the device, policy, catalog and previous lifecycle
// record agree. Incomplete attempts are never resumed from this file.
func (self *EnclaveProvisioner) prepare(ctx context.Context, review EnclaveLaunchReview) (*enclaveAttempt, error) {
	role, valid := enclaveSettingsRole(review.Role)
	if !valid || review.Incarnation == 0 || review.EnclaveId == (Id{}) || review.NetworkId == (Id{}) || review.DeviceId == (Id{}) {
		return nil, ErrEnclaveSettingsInvalid
	}
	a := &enclaveAttempt{host: self, review: review, role: role}
	if err := a.current(ctx); err != nil {
		return nil, err
	}
	read, err := self.store.Read(ctx, review.EnclaveId)
	if err != nil {
		return nil, err
	}
	tries := 1
	file := read.File
	if review.Incarnation == 1 && file == nil {
		if read.Version != 0 {
			return nil, ErrEnclaveSettingsConflict
		}
		file = &EnclaveSettingsFile{Version: enclaveSettingsVersion, EnclaveId: review.EnclaveId, Name: review.Name, Shape: review.Shape,
			Role: review.Role, Provider: review.Provider, Egress: review.Egress,
			Accepted: enclaveAcceptedTerms(ctx, review, self.device.clock.Now().UnixMilli())}
		a.first = true
	} else {
		if file == nil || len(file.Incarnations) == 0 || file.Name != review.Name || file.Provider != review.Provider || file.Role != review.Role || file.Egress != review.Egress || file.Shape != review.Shape || file.Label != "" {
			return nil, ErrEnclaveSettingsConflict
		}
		previous := file.Incarnations[len(file.Incarnations)-1]
		if previous.Incarnation == review.Incarnation && enclaveUnadmitted(previous) {
			// the start this device saved never reached the broker: the same number again, and no try was used
			file.Incarnations = file.Incarnations[:len(file.Incarnations)-1]
			tries = previous.Tries
			if accepted := enclaveAcceptedTerms(ctx, review, self.device.clock.Now().UnixMilli()); accepted != nil {
				file.Accepted = accepted
			}
		} else if previous.Incarnation != review.Incarnation-1 {
			return nil, ErrEnclaveSettingsConflict
		} else if previous.Step != EnclaveStepRunning {
			if previous.Tries >= self.store.settings.TryMaxCount {
				return nil, ErrEnclaveLaunchChanged
			}
			tries = previous.Tries + 1
		}
		if host, ok := self.EnclaveProvisionSource.(enclavePredecessorHost); ok {
			if old := enclaveLastAdmitted(file); old != nil {
				target := EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: *old.SidecarId, Incarnation: old.Incarnation}
				if err := host.settlePredecessor(ctx, target); err != nil {
					return nil, err
				}
			}
		}
		// the oldest attempts make room for this one
		if excess := len(file.Incarnations) + 1 - self.store.settings.SettingsIncarnationMaxCount; 0 < excess {
			file.Incarnations = slices.Delete(file.Incarnations, 0, excess)
		}
	}
	compute, err := self.client.computeClient()
	if err != nil {
		return nil, err
	}
	bootstrap, err := NewEnclaveBootstrap(&EnclaveBootstrapArgs{EnclaveId: review.EnclaveId, Incarnation: review.Incarnation,
		NetworkId: review.NetworkId, Role: role, ImageVersion: a.image.Version, PayloadRootSha256: a.image.PayloadRootSha256[:],
		BrokerUrl: compute.base.String(), SidecarId: review.DeviceId}, self.client.formats)
	if err != nil {
		return nil, err
	}
	if _, err = self.admitter.place(bootstrap); err != nil {
		return nil, err
	}
	a.read, a.file = read, file
	a.state = &EnclaveProvisionState{Incarnation: review.Incarnation, Tries: tries, Bootstrap: bootstrap}
	a.hash = EnclaveBootstrapSha256(bootstrap)
	file.Incarnations = append(file.Incarnations, a.state)
	return a, nil
}

// No second machine is tried by this attempt. The device requests
// immediate destruction on a failed evidence check. A lost response
// leaves only same-incarnation reconciliation or the uncharged timeout.
func (self *enclaveAttempt) run(ctx context.Context, request *protocol.EnclaveCreateRequest) error {
	p := self.host
	v := self.review
	request.Shape = v.Shape
	request.ProviderPreference = []string{v.Provider}
	request.Role = self.role
	request.Bootstrap = self.state.Bootstrap
	request.BootstrapSha256 = self.hash[:]
	launch, err := p.client.roomLaunch(ctx, request, self.state.EffectKey, v.Incarnation > 1)
	if err != nil {
		return err
	}
	// Saved before the broker is asked, the first start too: the machine is up to a minute old when it is first admitted,
	// and a device that stops in between would otherwise know nothing of the incarnation the broker holds.
	if _, err := self.save(ctx, EnclaveStepCreate); err != nil {
		return errors.Join(ErrSidecarEffectNotDone, err)
	}
	view, err := p.client.askRoom(ctx, launch)
	if err == nil && (!self.matches(view) || view.State != protocol.EnclaveState_ENCLAVE_STATE_CREATING && view.State != protocol.EnclaveState_ENCLAVE_STATE_ATTESTING) {
		err = ErrEnclaveLaunchChanged
	}
	if err != nil {
		if dropErr := self.dropRefused(ctx, err); dropErr != nil {
			return errors.Join(err, dropErr)
		}
		return err
	}
	if err = self.verify(ctx); err != nil {
		stopped, stopErr := p.client.endRoom(ctx, v.EnclaveId, v.Incarnation, false)
		if stopErr != nil || !self.matches(stopped) || stopped.State != protocol.EnclaveState_ENCLAVE_STATE_FAILED {
			return errors.Join(err, stopErr, ErrEnclaveLaunchPending)
		}
		// A terminal failure records the consumed try, never a nonce,
		// enrollment key, secret or pending instruction for a new device.
		_, saveErr := self.save(ctx, EnclaveStepCreate)
		return errors.Join(err, saveErr)
	}
	if err = self.admit(ctx); err != nil {
		return err
	}
	return self.observe(ctx)
}

// Takes back the settings file that this attempt made, where the broker refused the enclave's first start, so that no
// card stays of an enclave that never was. Only where no machine can come of the request any more: the broker says that
// this start has failed, or it refused in its own words and holds nothing. After a lost answer the file stays: the
// person's list shows it, and a start or a removal settles it (nextIncarnation, dropUnplaced).
func (self *enclaveAttempt) dropRefused(ctx context.Context, refusal error) error {
	if !self.first {
		return nil
	}
	view, err := self.host.client.Get(ctx, self.review.EnclaveId)
	if err != nil {
		var refused *ComputeServiceError
		if !enclaveRoomUnknown(err) || !errors.As(refusal, &refused) {
			return nil
		}
	} else if !self.matches(view) || view.State != protocol.EnclaveState_ENCLAVE_STATE_FAILED && view.State != protocol.EnclaveState_ENCLAVE_STATE_DELETED {
		return nil
	}
	_, err = self.host.store.Remove(ctx, self.read)
	return err
}

// Bind every broker answer to these review terms and this B.
func (self *enclaveAttempt) matches(view *protocol.EnclaveView) bool {
	v := self.review
	return view != nil && bytes.Equal(view.EnclaveId, v.EnclaveId[:]) && view.Incarnation == v.Incarnation &&
		view.Role == self.role && view.Shape == v.Shape && view.Provider == v.Provider && view.Label == v.Label &&
		view.PricePerHour == uint64(v.HourNanoUsd) && bytes.Equal(view.BootstrapSha256, self.hash[:]) &&
		view.SetupHost == "" && view.SetupPort == 0
}

// QD-1632. Only the explicitly offered Cathedral path accepts no TEE.
// It does require all five keys and the whole bound identity.
func (self *enclaveAttempt) verify(ctx context.Context) error {
	p := self.host
	nonce, err := p.verifier.Nonce()
	if err != nil {
		return err
	}
	answer, err := p.client.roomKeys(ctx, self.review.EnclaveId, nonce)
	if err != nil {
		return err
	}
	if err = self.current(ctx); err != nil {
		return err
	}
	fields, err := self.review.fields()
	if err != nil {
		return err
	}
	_, err = p.verifier.Verify(ctx, &EnclaveVerifyArgs{Approved: fields, Provider: self.review.Provider, Bootstrap: self.state.Bootstrap, Nonce: nonce, Answer: answer})
	if !errors.Is(err, ErrEnclaveUnattested) || !enclaveProvisionIdentity(answer) {
		return ErrEnclaveEvidenceInvalid
	}
	self.keys = answer.Keys
	self.identity = answer.IdentityPublicKey
	self.state.Keys, err = proto.MarshalOptions{Deterministic: true}.Marshal(self.keys)
	return err
}

// Commit only the public subject needed by the lifecycle and the CAS
// version which the device will check at the next transition.
func (self *enclaveAttempt) save(ctx context.Context, step int) ([]byte, error) {
	self.state.Step = step
	self.state.StepMs = self.host.device.clock.Now().UnixMilli()
	raw, err := MarshalEnclaveSettingsFile(self.file, self.host.store.settings)
	if err != nil {
		return nil, err
	}
	self.read, err = self.host.store.Write(ctx, self.read, self.file)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// The signed admission must be standing, including any required cosign,
// before any auth key or configuration leaves the device.
func (self *enclaveAttempt) admitted() (bool, error) {
	state, err := self.host.device.verifiedConfigState()
	if err != nil {
		return false, err
	}
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) || state.NetworkId() != self.review.NetworkId {
		return false, ErrEnclaveAdmitSigner
	}
	now := self.host.device.clock.Now().UnixMilli()
	id := self.target.SidecarId
	row, standing := state.standingSidecar(id, now)
	if row == nil && state.SidecarRow(id) == nil {
		return false, nil
	}
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || state.Suspended(id) || state.Parked(id) || configRowReadOnly(row) ||
		admission.EnclaveTagId != EnclaveIdTagAtom(self.target.EnclaveId) || admission.Agents != (self.review.Role == "agents") ||
		!bytes.Equal(row.GetIdentityKeySha256(), self.keys.IdentityPublicKey) || admission.Agents && !bytes.Equal(row.GetMemberId(), self.review.MemberId[:]) {
		return false, ErrEnclaveAdmitSigner
	}
	return true, nil
}

// The guest's sealed auth key is one-use and short-lived. No caller
// carries its text, the sponsor's harness configuration or a credential.
func (self *enclaveAttempt) admit(ctx context.Context) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	// another of the person's devices may have removed the enclave since: nothing is admitted for one that is gone
	if _, err := self.unchanged(ctx); err != nil {
		return err
	}
	p := self.host
	self.target = EnclaveLifecycleTarget{EnclaveId: self.review.EnclaveId, Incarnation: self.review.Incarnation, SidecarId: NewId()}
	admission, err := p.admitter.Admit(ctx, &EnclaveAdmitArgs{Bootstrap: self.state.Bootstrap, SidecarId: self.target.SidecarId,
		IdentityPublicKey: self.identity, PersistentDisk: self.image.PersistentVolume, ProfileExpiresMs: self.image.ProfileExpiresMs, Origin: SidecarActConfirmed})
	if err != nil && (!errors.Is(err, ErrSidecarActPending) || admission == nil) {
		return err
	}
	timeout := p.device.clock.After(p.store.settings.AttestingTimeout)
	for {
		ok, err := self.admitted()
		if err != nil {
			return err
		}
		if ok {
			break
		}
		if admission == nil || len(admission.ProposalId) == 0 || !p.device.clock.Now().Before(admission.NotAfter) {
			return ErrEnclaveAdmitSigner
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return ErrEnclaveLaunchPending
		case <-p.device.clock.After(p.store.settings.ReadinessPollInterval):
		}
	}
	if err = self.current(ctx); err != nil {
		return err
	}
	if self.review.Role == "indexer" {
		if err = self.designate(ctx); err != nil {
			return err
		}
	}
	self.state.SidecarId = &self.target.SidecarId
	raw, err := self.save(ctx, EnclaveStepAdmitted)
	if err != nil {
		return err
	}
	defer clear(raw)
	var harness []byte
	if self.review.Role == "agents" {
		harness, err = p.RoomHarnessConfig(ctx, self.review)
		if err != nil {
			return err
		}
		defer clear(harness)
		if len(harness) == 0 {
			return ErrEnclaveSettingsUnavailable
		}
	}
	if ok, err := self.admitted(); err != nil || !ok {
		return ErrEnclaveAdmitSigner
	}
	key, err := p.admitter.MintAuthKey(ctx, self.state.Bootstrap)
	if err != nil {
		return err
	}
	defer key.Erase()
	if ok, err := self.admitted(); err != nil || !ok {
		return ErrEnclaveAdmitSigner
	}
	sealed, err := p.admitter.SealBundle(&EnclaveSealArgs{Bootstrap: self.state.Bootstrap, ProvisioningPublicKey: self.keys.ProvisioningPublicKey,
		SidecarId: self.target.SidecarId, AuthKey: key, EnclaveSettings: raw, HarnessConfig: harness})
	if err != nil {
		return err
	}
	defer clear(sealed)
	if err = self.current(ctx); err != nil {
		return err
	}
	if err = self.subject(ctx); err != nil {
		return err
	}
	view, err := p.client.provision(ctx, self.review.EnclaveId, &protocol.EnclaveProvisionRequest{Incarnation: self.review.Incarnation,
		BootstrapSha256: self.hash[:], SealedBundle: sealed})
	if err != nil {
		return err
	}
	if !self.matches(view) || view.State != protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED {
		return ErrEnclaveLaunchChanged
	}
	return nil
}

// The settings file, which must be as this attempt left it.
func (self *enclaveAttempt) unchanged(ctx context.Context) (*EnclaveSettingsRead, error) {
	actual, err := self.host.store.Read(ctx, self.review.EnclaveId)
	if err != nil {
		return nil, err
	}
	if actual.File == nil || actual.Version != self.read.Version || actual.base != self.read.base || actual.vaultId != self.read.vaultId {
		return nil, ErrEnclaveSettingsConflict
	}
	return actual, nil
}

// An admission change or a new signed file invalidates every observation.
func (self *enclaveAttempt) subject(ctx context.Context) error {
	ok, err := self.admitted()
	if err != nil || !ok {
		return ErrEnclaveAdmitSigner
	}
	actual, err := self.unchanged(ctx)
	if err != nil {
		return err
	}
	target, _, err := enclaveAdmittedTarget(actual.File, self.host.store.settings)
	if err != nil || target != self.target {
		return ErrEnclaveSettingsConflict
	}
	return nil
}

// Wait for step 8 under a bounded join interval. Every step 9 reading
// comes from a fresh authenticated peer exchange.
func (self *enclaveAttempt) observe(ctx context.Context) error {
	p := self.host
	deadline := p.device.clock.After(p.store.settings.JoiningTimeout)
	for {
		if err := self.subject(ctx); err != nil {
			return err
		}
		view, err := p.client.Get(ctx, self.target.EnclaveId)
		if err != nil {
			return err
		}
		if !self.matches(view) {
			return ErrEnclaveLaunchChanged
		}
		switch view.State {
		case protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED:
		case protocol.EnclaveState_ENCLAVE_STATE_JOINING:
			poll, cancel := context.WithTimeout(ctx, p.store.settings.ReadinessPollTimeout)
			report, err := self.health(poll)
			cancel()
			if err != nil {
				return err
			}
			if report != nil {
				return self.running(ctx, report)
			}
		default:
			return ErrEnclaveLaunchChanged
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return ErrEnclaveLaunchPending
		case <-p.device.clock.After(p.store.settings.ReadinessPollInterval):
		}
	}
}

// The overlay peer must be the enrolled guest on both sides of the
// exchange. Replacing a transport or key requires a new observation.
func (self *enclaveAttempt) health(ctx context.Context) (*protocol.EnclaveReadyReport, error) {
	p := self.host
	link, client, err := p.RoomPeer(ctx, self.target)
	if err != nil || link == nil || client == (Id{}) {
		return nil, nil
	}
	peer, ok := link.PeerIdentity(client)
	if !ok {
		return nil, nil
	}
	if peer == nil || peer.SidecarId != self.target.SidecarId || !bytes.Equal(peer.IdentityPublicKey, self.identity) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	nonce, err := p.verifier.Nonce()
	if err != nil {
		return nil, err
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
	if err != nil {
		return nil, err
	}
	raw, err := link.Call(ctx, client, protocol.MessageType_EVIDENCE, body, nil)
	if err != nil {
		return nil, nil
	}
	result := &protocol.EnclaveEvidenceResult{}
	after, ok := link.PeerIdentity(client)
	if !ok || after == nil || !samePeerIdentity(peer, after) || !enclaveReadCanonical(raw, result) ||
		!bytes.Equal(result.Bootstrap, self.state.Bootstrap) || !enclaveRoomAnswer(result.Answer, false) ||
		!proto.Equal(result.Answer.Keys, self.keys) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	report := &protocol.EnclaveReadyReport{Role: self.role}
	if self.review.Role == "indexer" {
		if result.CardsTakenOver || result.HarnessServing {
			return nil, ErrEnclaveEvidenceInvalid
		}
		if !result.MailReceiverUp || !result.SearchUp {
			return nil, nil
		}
		report.MailReceiverUp, report.SearchUp = true, true
		return report, nil
	}
	if result.MailReceiverUp || result.MailReceiving || result.SearchUp {
		return nil, ErrEnclaveEvidenceInvalid
	}
	if !result.CardsTakenOver || !result.HarnessServing {
		return nil, nil
	}
	actual, err := p.RoomHostKey(ctx, self.target)
	if err != nil {
		return nil, nil
	}
	if !bytes.Equal(actual, self.keys.SshHostPublicKey) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	state, err := p.device.verifiedConfigState()
	if err != nil || state == nil {
		return nil, ErrEnclaveAdmitSigner
	}
	keyId := sha256.Sum256(actual)
	key := state.RegisteredKey(keyId[:])
	if key == nil {
		return nil, nil
	}
	if key.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_SSH || !bytes.Equal(key.GetSigner(), self.target.SidecarId.Bytes()) ||
		!bytes.Equal(key.GetPublicKey(), actual) || key.GetRevokedAt() != 0 || p.device.clock.Now().UnixMilli() >= key.GetNotAfter() ||
		state.CascadeVoids(key.GetSigner(), key.GetAt()) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	report.HostKeyVerified, report.HarnessServing, report.CardsTakenOver = true, true, true
	return report, nil
}

// A confirmed running response follows the device's own observation.
// Record exactly once on the winning CAS, never in an effect lookup.
func (self *enclaveAttempt) running(ctx context.Context, report *protocol.EnclaveReadyReport) error {
	if err := self.current(ctx); err != nil {
		return err
	}
	if err := self.subject(ctx); err != nil {
		return err
	}
	view, err := self.host.client.provision(ctx, self.review.EnclaveId, &protocol.EnclaveProvisionRequest{Incarnation: self.review.Incarnation, BootstrapSha256: self.hash[:], Ready: report})
	if err != nil {
		return err
	}
	if !self.matches(view) || view.State != protocol.EnclaveState_ENCLAVE_STATE_RUNNING {
		return ErrEnclaveLaunchChanged
	}
	if _, err := self.save(ctx, EnclaveStepRunning); err != nil {
		return err
	}
	return self.host.recorder.Running(ctx, self.target, EnclaveReadiness{HarnessServing: report.HarnessServing, CardsTakenOver: report.CardsTakenOver,
		MailReceiverUp: report.MailReceiverUp, SearchUp: report.SearchUp})
}

// A lookup is observational. Even a lost response never starts another
// room, replays an approval or resumes another device's operation.
func (self *EnclaveProvisioner) Lookup(ctx context.Context, canonical, key []byte) (*SidecarOutcome, error) {
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	action, err := ParseStoredCanonicalAction(canonical)
	if err != nil || action.Action.GetKind() != uint32(SidecarActionEnclaveCreate) || action.Action.GetVersion() != 5 || len(key) != sha256.Size {
		return uncertain, ErrEnclaveLaunchChanged
	}
	fields := action.Action.GetEnclave()
	id, err := IdFromBytes(fields.GetEnclaveId())
	if err != nil || id == (Id{}) || fields.GetProvider() != EnclaveProviderCathedral || fields.GetLabel() != "" || fields.GetIncarnation() == 0 {
		return uncertain, ErrEnclaveLaunchChanged
	}
	view, err := self.client.effectView(ctx, id, key)
	if err != nil {
		return uncertain, err
	}
	if fields.Incarnation != view.Incarnation || fields.Provider != view.Provider || fields.Label != view.Label ||
		fields.Shape != view.Shape || fields.PricePerHour != view.PricePerHour || view.State != protocol.EnclaveState_ENCLAVE_STATE_RUNNING {
		return uncertain, nil
	}
	read, err := self.store.Read(ctx, id)
	if err != nil {
		return uncertain, err
	}
	target, _, err := enclaveKeeperTarget(read.File, self.store.settings)
	if err != nil || target.Incarnation != fields.Incarnation {
		return uncertain, nil
	}
	current := read.File.Incarnation(target.Incarnation)
	hash := EnclaveBootstrapSha256(current.Bootstrap)
	if current.EffectKey != enclaveWireKey(key) || !bytes.Equal(hash[:], view.BootstrapSha256) {
		return uncertain, ErrEnclaveLaunchChanged
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: id.Bytes()}, nil
}

// Native authority for a personal action or designated keeper. Authorize
// must independently confirm the exact action and communicate its proof
// to the authenticated operation guard. A transport flag cannot do it.
type EnclaveStartAuthority interface {
	AuthorizeEnclaveStart(context.Context, EnclaveLifecycleTarget, EnclaveLaunchReview, uint32, [sha256.Size]byte) error
}

// A new approved profile or any tool call still needs a full kind 19.
// The standing form can only restart an unchanged, already placed room.
func (self *EnclaveProvisioner) restart(ctx context.Context, target EnclaveLifecycleTarget, mode uint32) (EnclaveLifecycleTarget, error) {
	none := EnclaveLifecycleTarget{}
	source, ok := self.EnclaveProvisionSource.(EnclaveStartAuthority)
	if !ok || (mode != EnclaveStartPerson && mode != EnclaveStartKeeper) {
		return none, ErrSidecarGateDenied
	}
	card, err := self.lifecycle.Keeper.Card(ctx, target.EnclaveId)
	if err != nil || card == nil || card.Target != target || !card.CanStart || mode == EnclaveStartKeeper && !card.Restart {
		return none, ErrSidecarGateDenied
	}
	read, err := self.store.Read(ctx, target.EnclaveId)
	if err != nil || read.File == nil {
		return none, ErrEnclaveSettingsUnavailable
	}
	actual, _, err := enclaveKeeperTarget(read.File, self.store.settings)
	if err != nil || actual != target {
		return none, ErrEnclaveSettingsConflict
	}
	launch, err := self.device.EnclaveLauncher()
	if err != nil || launch.host != self {
		return none, ErrEnclaveNoProvider
	}
	reserve := false
	spec := EnclaveLaunchSpec{StartId: target.EnclaveId, Name: read.File.Name, ReserveMonth: &reserve}
	review, err := launch.plan(ctx, spec, target.EnclaveId)
	if err != nil {
		return none, err
	}
	if review.Incarnation != target.Incarnation+1 || review.ReserveMonth || review.NeedsDisclosure {
		return none, ErrEnclaveLaunchChanged
	}
	attempt, err := self.prepare(ctx, *review)
	if err != nil {
		return none, err
	}
	key, err := EnclaveStartEffectKey(mode, attempt.state.Bootstrap)
	if err != nil {
		return none, err
	}
	if !enclaveHousekeepCurrent(ctx) {
		return none, ErrSidecarGateDenied
	}
	if err = source.AuthorizeEnclaveStart(ctx, target, *review, mode, key); err != nil {
		return none, err
	}
	if err = launch.recheck(ctx, spec, *review); err != nil {
		return none, err
	}
	fresh, err := self.lifecycle.Keeper.Card(ctx, target.EnclaveId)
	if err != nil || fresh == nil || !enclaveHousekeepCurrent(ctx) || fresh.Target != target || !fresh.CanStart || mode == EnclaveStartKeeper && !fresh.Restart {
		return none, ErrSidecarGateDenied
	}
	attempt.state.EffectKey = enclaveWireKey(key[:])
	if err = attempt.run(ctx, &protocol.EnclaveCreateRequest{StartAuthority: mode}); err != nil {
		return none, err
	}
	return attempt.target, nil
}

// The network designation follows the standing admission and names the stable enclave id, once: with the first of its
// computers that is let in, whatever its number, since those before it may have failed. A later one goes on under the
// designation that stands, and where that was taken back since, nothing names it again without the person's new setup.
// Replacing another enclave's is a separate act.
func (self *enclaveAttempt) designate(ctx context.Context) error {
	device := self.host.device
	state, err := device.verifiedConfigState()
	if err != nil || state == nil || state.NetworkId() != self.review.NetworkId {
		return ErrEnclaveIndexerUnavailable
	}
	now := device.clock.Now().UnixMilli()
	_, role, allowed := enclaveIndexerAdministrator(state, self.review.DeviceId, now)
	if !allowed || self.review.Store && (role != bridge.MemberRole_MEMBER_ROLE_OWNER || !self.image.PersistentVolume) {
		return ErrEnclaveIndexerAdmin
	}
	row, standing := state.standingSidecar(self.target.SidecarId, now)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents || admission.EnclaveTagId != EnclaveIdTagAtom(self.target.EnclaveId) ||
		self.review.Store && row.GetCapabilities()&configCapabilityPersistentDisk == 0 {
		return ErrEnclaveAdmitSigner
	}
	prior, exists := state.EnclaveIndexer(now, 0, nil)
	if exists && prior.EnclaveId == self.target.EnclaveId && 1 < self.target.Incarnation {
		return nil
	}
	if exists || state.enclaveEverLetIn(self.target.EnclaveId, self.target.SidecarId) {
		return ErrEnclaveSettingsConflict
	}
	follower := device.ConfigFollower()
	if follower == nil {
		return ErrEnclaveIndexerUnavailable
	}
	designation := &IndexerDesignation{Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Services: []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_MAIL, protocol.IndexerService_INDEXER_SERVICE_SEARCH},
		Store:    self.review.Store, EnclaveId: &self.target.EnclaveId, ConfigKey: follower.CurrentConfigKey}
	return device.DesignateIndexerSidecar(ctx, designation, SidecarActConfirmed, nil)
}
