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
	"sync"
	"time"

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
// was cut off left behind (EnclaveLauncher.nextIncarnation). Its method is exported so that a source of another package
// can know it too.
type enclaveIncarnationHost interface {
	LatestIncarnation(context.Context, Id) (uint64, error)
}

// A source that only adds to another one, which it answers.
type enclaveProvisionSourceWrapper interface {
	wrappedProvisionSource() EnclaveProvisionSource
}

// Source as T, or the source it wraps: whoever asks whether a provision source can do more than its interface asks each
// of them.
func enclaveProvisionSourceAs[T any](source EnclaveProvisionSource) (T, bool) {
	if found, ok := source.(T); ok {
		return found, true
	}
	if wrapper, ok := source.(enclaveProvisionSourceWrapper); ok {
		return enclaveProvisionSourceAs[T](wrapper.wrappedProvisionSource())
	}
	var none T
	return none, false
}

// Values pinned by the selected current policy and image inventory.
type EnclaveRoomImage struct {
	// True only for a reviewed volume which outlives this incarnation.
	PersistentVolume  bool
	Version           string
	PayloadRootSha256 [sha256.Size]byte
	ProfileExpiresMs  int64
}

var _ EnclaveInspector = (*EnclaveProvisioner)(nil)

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
	stops     *EnclaveStopReader
	gate      *ComputePolicyGate
	lifecycle *EnclaveLifecycle
	// The installed controls' own revocation, for incarnations other than the one the settings name last.
	revoke func(context.Context, EnclaveLifecycleTarget, []byte) error

	stateLock sync.Mutex
	// The incarnations whose running record this process saw to: false while a pass looks, true once none is missing.
	runningRecords map[enclaveStopKey]bool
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
	stops, err := self.EnclaveStopReader(store)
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
		admitter: admitter, recorder: record, stops: stops, gate: gate, lifecycle: &lifecycle}
	lifecycle.RecordStop = record.Stop
	host.bindLifecycle()
	return self.InstallEnclaveLaunchHost(host)
}

// The same target-bound device controls as the registered launcher.
func (self *EnclaveProvisioner) DeviceLifecycle() *EnclaveLifecycle { return self.lifecycle }

// What the cards show of this device's enclave beside its saved settings: the broker's view of the incarnation the
// settings name (EnclaveInspector). A broker that doesn't answer, or holds another incarnation, leaves the card its
// settings alone, so one enclave between two incarnations never hides the others.
func (self *EnclaveProvisioner) InspectEnclave(ctx context.Context, enclaveId Id, incarnation uint64) (*EnclaveInspection, error) {
	if source, ok := enclaveProvisionSourceAs[EnclaveInspector](self.EnclaveProvisionSource); ok {
		return source.InspectEnclave(ctx, enclaveId, incarnation)
	}
	view, err := self.client.Get(ctx, enclaveId)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if enclaveRoomUnknown(err) || err == nil && view.GetIncarnation() < incarnation {
		return nil, errors.Join(ErrEnclaveSettingsUnavailable, errEnclaveUnplaced)
	}
	if err != nil {
		return nil, errors.Join(ErrEnclaveSettingsUnavailable, err)
	}
	if view.GetIncarnation() != incarnation {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return &EnclaveInspection{View: view}, nil
}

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
	// Whether this attempt makes the enclave's settings file, which a refusal then takes back whole.
	first bool
	// Whether the broker may have been told that the enclave is ready, from which it runs and is charged.
	reported bool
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
	if err := launcher.settledCathedralPolicy(ctx, &review); err != nil {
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
		if file == nil || len(file.Incarnations) == 0 || file.Name != review.Name || file.Provider != review.Provider || file.Role != review.Role || enclaveEgressAtStart(file.Egress) != review.Egress || file.Shape != review.Shape || file.Label != "" {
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
		} else if tries, err = enclaveNextTry(previous, review.Incarnation, self.store.settings); err != nil {
			return nil, err
		}
		if host, ok := enclaveProvisionSourceAs[enclavePredecessorHost](self.EnclaveProvisionSource); ok {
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
	// every write from here on names this incarnation, whose machine a direct's approval never named (§11.8)
	file.endDirect()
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
	file.addIncarnation(a.state, self.store.settings)
	return a, nil
}

// Which try the start of incarnation is, after previous. A room the broker made and the settings never named was a try,
// and so was each that never became ready, however it ended. ErrEnclaveLaunchChanged past the last.
func enclaveNextTry(previous *EnclaveProvisionState, incarnation uint64, settings *EnclaveSettings) (int, error) {
	if incarnation <= previous.Incarnation {
		return 0, ErrEnclaveSettingsConflict
	}
	used := incarnation - previous.Incarnation - 1
	if previous.Step < EnclaveStepJoined {
		used += uint64(previous.Tries)
	}
	if uint64(settings.TryMaxCount) <= used {
		return 0, ErrEnclaveLaunchChanged
	}
	return int(used) + 1, nil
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
	// and a device that stops in between would otherwise know nothing of the incarnation the broker holds. The number and
	// the consumed try leave an enclave its sponsor can start again or remove. Never a nonce, enrollment key, secret or
	// pending instruction for a new device.
	if _, err := self.save(ctx, EnclaveStepCreate); err != nil {
		return errors.Join(ErrSidecarEffectNotDone, err)
	}
	EnclaveSellerAsked(ctx)
	view, err := p.client.askRoom(ctx, launch, p.device.clock, p.store.settings)
	if err == nil && (!self.matches(view) || view.State != protocol.EnclaveState_ENCLAVE_STATE_CREATING && view.State != protocol.EnclaveState_ENCLAVE_STATE_ATTESTING) {
		err = ErrEnclaveLaunchChanged
	}
	if err != nil {
		refused := enclaveLimitRefused(err, p.device.clock.Now())
		if dropErr := self.dropRefused(ctx, err); dropErr != nil {
			return errors.Join(refused, dropErr)
		}
		return refused
	}
	if err = self.verify(ctx); err != nil {
		stopped, stopErr := p.client.endRoom(ctx, v.EnclaveId, v.Incarnation, false)
		if stopErr != nil || !self.matches(stopped) || stopped.State != protocol.EnclaveState_ENCLAVE_STATE_FAILED {
			return errors.Join(err, stopErr, ErrEnclaveLaunchPending)
		}
		return &EnclaveUnprovenStartError{Try: self.state.Tries, TryMaxCount: p.store.settings.TryMaxCount, cause: err}
	}
	if err = self.admit(ctx); err == nil {
		err = self.observe(ctx)
	}
	if err != nil {
		self.abandon(ctx, err)
	}
	return err
}

// Takes back the settings file that this attempt made, where the broker refused the enclave's first start, so that no
// card stays of an enclave that never was, or what this attempt added to it, where a later one was refused
// (dropRefusedLater). Only where no machine can come of the request any more: the broker says that this start has
// failed, or it refused in its own words and holds nothing. After a lost answer the file stays: the person's list shows
// it, and a start or a removal settles it (nextIncarnation, changeUnran).
func (self *enclaveAttempt) dropRefused(ctx context.Context, refusal error) error {
	view, err := self.host.client.Get(ctx, self.review.EnclaveId)
	if !self.first {
		if err != nil {
			return nil
		}
		return self.dropRefusedLater(ctx, refusal, view)
	}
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

// Takes this attempt's incarnation out of the settings where the broker refused it in its own words, as at a limit, and
// still holds the one before as its newest, by view. The enclave stands stopped as it was: what reads its admitted
// incarnation, as its keeper and an import's page do, reads it on, and the start may be asked for again, with no try used.
func (self *enclaveAttempt) dropRefusedLater(ctx context.Context, refusal error, view *protocol.EnclaveView) error {
	var refused *ComputeServiceError
	if !errors.As(refusal, &refused) || !bytes.Equal(view.GetEnclaveId(), self.review.EnclaveId[:]) || self.review.Incarnation <= view.GetIncarnation() ||
		len(self.file.Incarnations) < 2 {
		return nil
	}
	file := *self.file
	file.Incarnations = slices.Clone(file.Incarnations[:len(file.Incarnations)-1])
	_, err := self.host.store.Write(ctx, self.read, &file)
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
	answer, err := p.client.awaitRoomKeys(ctx, self.review.EnclaveId, nonce, p.device.clock, p.store.settings)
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

// api answers an admission before this device's own follower applies its
// entry, so wait to read it there. A proposal waits for its cosign too,
// until it expires.
func (self *enclaveAttempt) awaitAdmitted(ctx context.Context, admission *EnclaveAdmission) error {
	return self.awaitStep(ctx, "the enclave's admission", self.host.store.settings.AttestingTimeout, func(ctx context.Context) error {
		return self.readAdmitted(ctx, admission)
	})
}

// One step of the enclave's start, at most limit: past it the launch is still pending, and the person is told.
func (self *enclaveAttempt) awaitStep(ctx context.Context, on string, limit time.Duration, step func(ctx context.Context) error) error {
	clock := self.host.device.clock
	wait := &HarnessWait{Row: "K-44", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: on, Deadline: clock.Now().Add(limit)}
	_, err := waitForWork(ctx, clock, wait, func(ctx context.Context) (struct{}, error) { return struct{}{}, step(ctx) })
	if errors.Is(err, ErrHarnessWaitDeadline) {
		return ErrEnclaveLaunchPending
	}
	return err
}

// Reads until the follower holds the admission or it can no longer come.
func (self *enclaveAttempt) readAdmitted(ctx context.Context, admission *EnclaveAdmission) error {
	clock, settings := self.host.device.clock, self.host.store.settings
	for {
		ok, err := self.admitted()
		if ok || err != nil {
			return err
		}
		if admission == nil || len(admission.ProposalId) != 0 && !clock.Now().Before(admission.NotAfter) {
			return ErrEnclaveAdmitSigner
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-clock.After(settings.ReadinessPollInterval):
		}
	}
}

// Turns the network's config key where a revocation asks for it, as the one of the incarnation before this does. A
// device may and an enclave may not, and a room joins only once it is turned, so without this one started right after
// a stop waits on a hint to some device of the network. A key service that cannot answer now leaves it to that hint.
func (self *EnclaveProvisioner) turnConfigKey(ctx context.Context) error {
	follower := self.device.ConfigFollower()
	if follower == nil {
		return ctx.Err()
	}
	if _, err := follower.CurrentConfigKey(ctx); err != nil {
		self.device.log.Infof("[enclave]the config key was not looked at before an admission: %v", err)
	}
	return ctx.Err()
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
	// The broker made this room only once the enclave's last one was gone, so
	// an earlier guest that still stands could not revoke itself. One enclave
	// never has two admitted incarnations from here on.
	if err := p.revokeStanding(ctx, self.review.EnclaveId, self.state.EffectKey); err != nil {
		return err
	}
	if err := p.turnConfigKey(ctx); err != nil {
		return err
	}
	self.target = EnclaveLifecycleTarget{EnclaveId: self.review.EnclaveId, Incarnation: self.review.Incarnation, SidecarId: NewId()}
	// kept before it is admitted, so whoever closes a launch cut off here knows which guest to revoke
	self.state.SidecarId = &self.target.SidecarId
	if _, err := self.save(ctx, EnclaveStepVerified); err != nil {
		return err
	}
	admission, err := p.admitter.Admit(ctx, &EnclaveAdmitArgs{Bootstrap: self.state.Bootstrap, SidecarId: self.target.SidecarId,
		IdentityPublicKey: self.identity, PersistentDisk: self.image.PersistentVolume, ProfileExpiresMs: self.image.ProfileExpiresMs, Origin: SidecarActConfirmed})
	if err != nil && (!errors.Is(err, ErrSidecarActPending) || admission == nil) {
		return err
	}
	if err = self.awaitAdmitted(ctx, admission); err != nil {
		return err
	}
	if err = self.current(ctx); err != nil {
		return err
	}
	if self.review.Role == "indexer" {
		if err = self.designate(ctx); err != nil {
			return err
		}
	}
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
	return p.client.handBundle(ctx, self.review.EnclaveId, &protocol.EnclaveProvisionRequest{Incarnation: self.review.Incarnation,
		BootstrapSha256: self.hash[:], SealedBundle: sealed}, self.matches, p.device.clock, p.store.settings)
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
	return self.awaitStep(ctx, "the enclave to join", self.host.store.settings.JoiningTimeout, self.observeJoined)
}

// Reads the enclave until it is running.
func (self *enclaveAttempt) observeJoined(ctx context.Context) error {
	p := self.host
	for {
		err := self.subject(ctx)
		if errors.Is(err, ErrEnclaveAdmitSigner) || errors.Is(err, ErrEnclaveSettingsConflict) {
			return err
		}
		var view *protocol.EnclaveView
		if err == nil {
			if view, err = p.client.Get(ctx, self.target.EnclaveId); err != nil && !enclaveAskAgain(ctx, err) {
				return err
			}
		}
		// settings or a broker that could not be read now are read again, and nothing follows until they are
		if err == nil {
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
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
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
	testHookBarrier("enclave.provision.health.answered", self.target.SidecarId.String())
	result := &protocol.EnclaveEvidenceResult{}
	after, ok := link.PeerIdentity(client)
	if !ok || !samePeerIdentity(peer, after) {
		// its Hello ended or was renewed as it answered, which says nothing of the room: the next look compares whoever
		// answers then
		return nil, nil
	}
	if !enclaveReadCanonical(raw, result) || !bytes.Equal(result.Bootstrap, self.state.Bootstrap) ||
		!enclaveRoomAnswer(result.Answer, false) || !proto.Equal(result.Answer.Keys, self.keys) {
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
	// Kept before the report that starts the charge, so a device cut off past
	// it still finds an enclave to finish, stop or remove (finish).
	if _, err := self.save(ctx, EnclaveStepJoined); err != nil {
		return err
	}
	var err error
	if self.reported, err = self.host.client.reportReady(ctx, self.review.EnclaveId, &protocol.EnclaveProvisionRequest{Incarnation: self.review.Incarnation, BootstrapSha256: self.hash[:], Ready: report},
		self.matches, self.current, self.host.device.clock, self.host.store.settings); err != nil {
		return err
	}
	if _, err := self.save(ctx, EnclaveStepRunning); err != nil {
		read, readErr := self.host.store.Read(ctx, self.target.EnclaveId)
		if readErr != nil {
			return err
		}
		if target, _, targetErr := enclaveKeeperTarget(read.File, self.host.store.settings); targetErr != nil || target != self.target {
			return err
		}
		if errors.Is(err, ErrEnclaveSettingsConflict) {
			// a pass of the sponsor's finished it first, and recorded it (finish)
			return nil
		}
		// this write arrived and its answer was lost, so its record is still to be made
	}
	return self.host.recordRunning(ctx, self.target, EnclaveReadiness{HarnessServing: report.HarnessServing, CardsTakenOver: report.CardsTakenOver,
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
	attempt, err := self.prepareRestart(ctx, target, mode)
	if err != nil {
		return EnclaveLifecycleTarget{}, &enclaveStartUnaskedError{cause: err}
	}
	if err = attempt.run(ctx, &protocol.EnclaveCreateRequest{StartAuthority: mode}); err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	return attempt.target, nil
}

// A start that ended before the provider was asked for a room, so nothing runs or is charged. It reads as its cause.
type enclaveStartUnaskedError struct {
	cause error
}

// The cause's words.
func (self *enclaveStartUnaskedError) Error() string {
	return self.cause.Error()
}

// The cause.
func (self *enclaveStartUnaskedError) Unwrap() error {
	return self.cause
}

// Whether err ended a start before the provider was asked for a room.
func enclaveStartAskedNothing(err error) bool {
	var unasked *enclaveStartUnaskedError
	return errors.As(err, &unasked)
}

// Everything of a restart that precedes its first request for a room, by the same checks as its approval's.
func (self *EnclaveProvisioner) prepareRestart(ctx context.Context, target EnclaveLifecycleTarget, mode uint32) (*enclaveAttempt, error) {
	source, ok := enclaveProvisionSourceAs[EnclaveStartAuthority](self.EnclaveProvisionSource)
	if !ok || (mode != EnclaveStartPerson && mode != EnclaveStartKeeper) {
		return nil, ErrSidecarGateDenied
	}
	card, err := self.lifecycle.Keeper.Card(ctx, target.EnclaveId)
	if err != nil || card == nil || card.Target != target || !card.CanStart || mode == EnclaveStartKeeper && !card.Restart {
		return nil, ErrSidecarGateDenied
	}
	read, err := self.store.Read(ctx, target.EnclaveId)
	if err != nil || read.File == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	actual, _, err := enclaveRanTarget(read.File, self.store.settings)
	if err != nil || actual != target {
		return nil, ErrEnclaveSettingsConflict
	}
	launch, err := self.device.EnclaveLauncher()
	if err != nil || launch.host != self {
		return nil, ErrEnclaveNoProvider
	}
	reserve := false
	spec := EnclaveLaunchSpec{StartId: target.EnclaveId, Name: read.File.Name, ReserveMonth: &reserve}
	review, err := launch.plan(ctx, spec, target.EnclaveId)
	if err != nil {
		return nil, err
	}
	// past one that never ran, the number is a later one
	if review.Incarnation <= target.Incarnation || review.ReserveMonth || review.NeedsDisclosure {
		return nil, ErrEnclaveLaunchChanged
	}
	attempt, err := self.prepare(ctx, *review)
	if err != nil {
		return nil, err
	}
	key, err := EnclaveStartEffectKey(mode, attempt.state.Bootstrap)
	if err != nil {
		return nil, err
	}
	if !enclaveHousekeepCurrent(ctx) {
		return nil, ErrSidecarGateDenied
	}
	if err = source.AuthorizeEnclaveStart(ctx, target, *review, mode, key); err != nil {
		return nil, err
	}
	if err = launch.recheck(ctx, spec, *review); err != nil {
		return nil, err
	}
	fresh, err := self.lifecycle.Keeper.Card(ctx, target.EnclaveId)
	if err != nil || fresh == nil || !enclaveHousekeepCurrent(ctx) || fresh.Target != target || !fresh.CanStart || mode == EnclaveStartKeeper && !fresh.Restart {
		return nil, ErrSidecarGateDenied
	}
	attempt.state.EffectKey = enclaveWireKey(key[:])
	return attempt, nil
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
	if needed, err := enclaveDesignationNeeded(self.file, self.target, prior, exists); err != nil || !needed {
		return err
	}
	if state.enclaveEverLetIn(self.target.EnclaveId, self.target.SidecarId) {
		// another incarnation was let in before: the designation it had was withdrawn, and a start restores none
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

// Whether target, the newest incarnation of file, still has to be designated, where the network's indexer is prior. A
// start keeps the designation its enclave has. Where every earlier incarnation ended before its own, this one makes it.
// One missing since an earlier incarnation was designated was withdrawn, and a start restores none.
func enclaveDesignationNeeded(file *EnclaveSettingsFile, target EnclaveLifecycleTarget, prior *ConfigEnclaveIndexer, exists bool) (bool, error) {
	if exists {
		if target.Incarnation == 1 || prior.EnclaveId != target.EnclaveId {
			return false, ErrEnclaveSettingsConflict
		}
		return false, nil
	}
	if slices.ContainsFunc(file.Incarnations, func(earlier *EnclaveProvisionState) bool {
		return earlier.Incarnation != target.Incarnation && earlier.Step >= EnclaveStepAdmitted
	}) {
		return false, ErrEnclaveSettingsConflict
	}
	return true, nil
}
