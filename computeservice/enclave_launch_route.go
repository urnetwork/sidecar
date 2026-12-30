// C3 create and start bind the exact offer and bootstrap before
// admission, using separate person, keeper and approval checks.
package computeservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/protocol"
)

// Every accepted key has one wire encoding.
func enclaveKey(key [sha256.Size]byte) string {
	return base64.RawURLEncoding.EncodeToString(key[:])
}

// Nothing about the per-room token survives the relay's lifetime.
func enclaveVmToken() []byte {
	var entropy [sha256.Size]byte
	rand.Read(entropy[:])
	defer clear(entropy[:])
	return base64.RawURLEncoding.AppendEncode(nil, entropy[:])
}

// Scope the input to the route, device and bootstrap. An omitted
// selector always means a complete signed approval.
func (self *EnclaveBroker) launch(req *ComputeRequest, id sidecar.Id) {
	body := &protocol.EnclaveCreateRequest{}
	if !enclaveBody(req, body) {
		return
	}
	c := req.Caller
	b, err := sidecar.ParseEnclaveBootstrap(body.Bootstrap, self.rooms.settings.Enclave.Formats)
	hash := sidecar.EnclaveBootstrapSha256(body.Bootstrap)
	start := req.route.Name == ComputeRouteEnclaveStart
	if err != nil || b.GetCloud() != "" || !bytes.Equal(hash[:], body.BootstrapSha256) || !enclaveManager(c, body.Role) ||
		b.Role != body.Role || !bytes.Equal(b.NetworkId, c.NetworkId[:]) || !bytes.Equal(b.SidecarId, c.SidecarId[:]) ||
		b.Incarnation == 0 || start != (b.Incarnation > 1) || start && !bytes.Equal(b.EnclaveId, id[:]) || len(body.ProviderPreference) > 1 ||
		len(body.ProviderPreference) == 1 && body.ProviderPreference[0] != sidecar.EnclaveProviderCathedral {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	id, err = sidecar.IdFromBytes(b.EnclaveId)
	if err != nil || id == (sidecar.Id{}) {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	check := EnclaveBrokerCheck{Route: req.route.Name, Launch: body}
	if start {
		check.Current, err = self.records.latestEnclave(req.Ctx, c.NetworkId, id)
		if err != nil || check.Current == nil || check.Current.Ref.NetworkId != c.NetworkId || check.Current.Ref.EnclaveId != id ||
			check.Current.Role != b.Role || check.Current.Ref.Incarnation+1 != b.Incarnation && check.Current.Ref.Incarnation != b.Incarnation {
			req.RefuseCode(ComputeRefusalScope)
			return
		}
	}
	key, err := base64.RawURLEncoding.DecodeString(req.IdempotencyKey())
	if err != nil || len(key) != sha256.Size || enclaveKey([sha256.Size]byte(key)) != req.IdempotencyKey() {
		req.RefuseCode(ComputeRefusalInvalid)
		return
	}
	check.EffectKey = [sha256.Size]byte(key)
	if err := self.rooms.installation.unpinned(b.GetImageVersion()); err != nil {
		// no right of the caller's changes what the policy pins, so a new start hears that there is no machine for it;
		// one that was taken before the policy changed may have a room, and is refused below as any other is
		ref := EnclaveIncarnation{NetworkId: c.NetworkId, EnclaveId: id, Incarnation: b.Incarnation}
		if _, readErr := self.rooms.Read(req.Ctx, ref); errors.Is(readErr, ErrEnclaveNotFound) {
			req.engine.log.Warningf("[compute] an enclave launch was not taken: %v", err)
			req.RefuseCode(ComputeRefusalCapacity)
			return
		}
	}
	if !self.rooms.installation.permits(req.Ctx, c, check) || self.authority.AuthorizeEnclave(req.Ctx, c, check) != nil {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	offer, err := self.authority.EnclaveOffer(req.Ctx, c, check)
	if err != nil || offer == nil || offer.Shape == nil || offer.Shape.ShapeId != body.Shape || offer.Shape.Label != sidecar.ComputeLabelNone ||
		offer.PricePerHourNanoUsd <= 0 || offer.Tier == "" {
		// as in dispatch, the device reads unavailable alone
		req.engine.log.Warningf("[compute] an enclave launch was not taken: no offer of the shape: %v", err)
		req.Unavailable()
		return
	}
	launch := &EnclaveLaunchRequest{NetworkId: c.NetworkId, SidecarId: c.SidecarId, Role: b.Role, Egress: offer.Egress, Shape: offer.Shape,
		PricePerHourNanoUsd: offer.PricePerHourNanoUsd, Tier: offer.Tier, AccountCpuMaxCount: offer.AccountCpuMaxCount, Kept: offer.Kept, Charge: offer.Charge,
		Spec: &ComputeVmSpec{EnclaveId: id, Incarnation: b.Incarnation, ShapeId: body.Shape, ImageVersion: b.ImageVersion, Bootstrap: body.Bootstrap, BootstrapSha256: hash[:]}}
	if !enclaveAuthorizeLaunch(req, check, offer, launch) {
		req.RefuseCode(ComputeRefusalScope)
		return
	}
	if self.rooms.installation != nil {
		launch.recheck = self.recheckLaunch(req, check, offer, launch)
	}
	self.dispatch(req, launch, start)
}

// A keeper must have current, explicit authority for this exact restart.
// A personal start must be independently authenticated for this operation.
// Neither form can claim a new reserve or change the prior profile.
func enclaveAuthorizeLaunch(req *ComputeRequest, check EnclaveBrokerCheck, offer *EnclaveBrokerOffer, launch *EnclaveLaunchRequest) bool {
	body := check.Launch
	if body.StartAuthority != sidecar.EnclaveStartApproved {
		key, err := sidecar.EnclaveStartEffectKey(body.StartAuthority, body.Bootstrap)
		prev := check.Current
		launch.keeperRestart = body.StartAuthority == sidecar.EnclaveStartKeeper
		return err == nil && key == check.EffectKey && check.Route == ComputeRouteEnclaveStart && prev != nil &&
			len(body.Decisions) == 0 && len(body.Action) == 0 && prev.ShapeId == body.Shape && prev.Provider == ComputeProviderIdCathedral &&
			prev.Egress == offer.Egress && prev.Role == body.Role && prev.PricePerHourNanoUsd == offer.PricePerHourNanoUsd &&
			(body.StartAuthority != sidecar.EnclaveStartKeeper || offer.Kept && offer.KeeperMachineAllowed && enclaveKeeperMayFollow(prev, offer))
	}
	if len(body.Decisions) == 0 {
		return false
	}
	action, err := sidecar.ParseStoredCanonicalAction(body.Action)
	if err != nil || action.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) || action.Action.GetVersion() != 5 ||
		sidecar.CheckCanonicalActionForServer(action) != nil {
		return false
	}
	decisions := make([]*sidecar.StoredApprovalDecision, 0, len(body.Decisions))
	for _, raw := range body.Decisions {
		decision, err := sidecar.ParseStoredApprovalDecision(raw)
		if err != nil {
			return false
		}
		decisions = append(decisions, decision)
	}
	state := offer.CommunitySpend
	if !req.Caller.Community {
		state, err = computeBudgetRaiseConfigState(req.Caller)
		if err != nil {
			return false
		}
	}
	if state == nil {
		return false
	}
	spend, err := sidecar.SpendableSet(decisions, &sidecar.SpendInput{Action: action, Spender: req.Caller.SidecarId, Now: req.Now()}, state, &sidecar.SpendSettings{DecisionSkew: 0})
	if err != nil || spend == nil || spend.Uses != 1 || check.EffectKey != sidecar.ApprovalEffectKey(spend.ApprovalId, action.ActionId(spend.ApprovalId)) {
		return false
	}
	launch.Authorization = &EnclaveAuthorization{ApprovalId: spend.ApprovalId, EffectKey: check.EffectKey}
	launch.ApprovedAction = bytes.Clone(body.Action)
	_, err = launch.approvedMonth()
	return err == nil
}

// Whether prev ended in a way that a keeper starts the enclave again after: lost by its seller, stopped by a balance that
// is funded again, or a keeper's own start for either that failed before it ran.
func enclaveKeeperMayFollow(prev *EnclaveRecord, offer *EnclaveBrokerOffer) bool {
	switch {
	case !prev.VmGone:
		return false
	case prev.State == enclaveFailed:
		return prev.StateCause == EnclaveCauseProviderLost || offer.LossConfirmed || offer.SuspensionRecovered
	}
	return prev.State == enclaveStopped && offer.SuspensionRecovered
}

// Replays read the committed row and never replace a VM's token. A new
// relay lives only for the approved provisioning interval.
func (self *EnclaveBroker) dispatch(req *ComputeRequest, launch *EnclaveLaunchRequest, start bool) {
	ref := EnclaveIncarnation{NetworkId: launch.NetworkId, EnclaveId: launch.Spec.EnclaveId, Incarnation: launch.Spec.Incarnation}
	previous, err := self.rooms.Read(req.Ctx, ref)
	if err == nil && previous != nil {
		if !launch.madeRoom(previous) {
			req.RefuseCode(ComputeRefusalScope)
			return
		}
		req.Reply(self.view(req.Ctx, previous))
		return
	}
	if !errors.Is(err, ErrEnclaveNotFound) {
		req.Unavailable()
		return
	}
	launch.Spec.VmToken = enclaveVmToken()
	defer clear(launch.Spec.VmToken)
	if !self.relay.begin(self.rooms.clock, ref, launch.Spec.VmToken, launch.Spec.Bootstrap) {
		req.Unavailable()
		return
	}
	run := self.rooms.Create
	if start {
		run = self.rooms.Start
	}
	row, err := run(req.Ctx, launch)
	if err != nil || row == nil || row.Ref != ref || !bytes.Equal(row.BootstrapSha256[:], launch.Spec.BootstrapSha256) {
		self.relay.close(ref)
		if errors.Is(err, ErrEnclavePaused) {
			req.Refuse(&ComputeRefusal{Code: ComputeRefusalPaused, RetryAfter: req.engine.settings.PausedRetryAfter})
			return
		}
		if errors.Is(err, ErrEnclaveKeeperLimit) {
			// the one answer of this code here: a person has to start it
			req.RefuseCode(ComputeRefusalRateLimited)
			return
		}
		if devices := (*EnclaveDeviceLimitError)(nil); errors.As(err, &devices) {
			req.Refuse(&ComputeRefusal{Code: ComputeRefusalDeviceLimit, Devices: devices})
			return
		}
		if refusal := enclaveFundsRefusal(err); refusal != nil {
			req.Refuse(refusal)
			return
		}
		var limit *enclaveLimitReachedError
		if errors.As(err, &limit) {
			req.Refuse(&ComputeRefusal{Code: ComputeRefusalRateLimited, Reason: limit.reason, RetryAfter: limit.retryAfter})
			return
		}
		// the device reads unavailable alone, so the cause is said here, naming no network and no enclave
		req.engine.log.Warningf("[compute] an enclave launch was not taken: %v", err)
		req.Unavailable()
		return
	}
	req.Reply(self.view(req.Ctx, row))
}

// Whether previous is the committed row of exactly this launch.
func (self *EnclaveLaunchRequest) madeRoom(previous *EnclaveRecord) bool {
	ref := EnclaveIncarnation{NetworkId: self.NetworkId, EnclaveId: self.Spec.EnclaveId, Incarnation: self.Spec.Incarnation}
	return previous.SponsorSidecarId == self.SidecarId && previous.Ref == ref && previous.Role == self.Role &&
		previous.Egress == self.Egress && previous.ShapeId == self.Shape.ShapeId && previous.PricePerHourNanoUsd == self.PricePerHourNanoUsd &&
		bytes.Equal(previous.BootstrapSha256[:], self.Spec.BootstrapSha256) && enclaveApprovalMatches(previous.Authorization, self.Authorization)
}

// Why the ledger would not fund a start: its month or first interval past the balance, or money that open holds stand
// in front of, which waits. The device offers a plan for the first alone (DESIGN-COMPUTE.md §48.15). Nil for any
// other failure.
func enclaveFundsRefusal(err error) *ComputeRefusal {
	if errors.Is(err, ErrEnclaveReserveUnfunded) {
		return &ComputeRefusal{Code: ComputeRefusalInsufficientQuota, Reason: string(controller.ComputeRefusalBalance)}
	}
	var refused *enclaveHoldRefusedError
	if !errors.As(err, &refused) {
		return nil
	}
	switch refused.refusal.Reason {
	case controller.ComputeRefusalBalance:
		return &ComputeRefusal{Code: ComputeRefusalInsufficientQuota, Reason: string(controller.ComputeRefusalBalance)}
	case controller.ComputeRefusalHeld:
		return &ComputeRefusal{Code: ComputeRefusalHeld, RetryAfter: refused.refusal.RetryAfter}
	}
	return nil
}

// Replay never mixes approval and personal or keeper authority.
func enclaveApprovalMatches(a, b *EnclaveAuthorization) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// The first approval never turns into a standing grant during a wait.
// Revalidate the operation-specific authority and every offer field
// outside the lifecycle transaction, preserving the original decision.
func (self *EnclaveBroker) recheckLaunch(req *ComputeRequest, check EnclaveBrokerCheck, offer *EnclaveBrokerOffer, launch *EnclaveLaunchRequest) func(context.Context) error {
	first := *offer
	shape := *offer.Shape
	launch.Shape = &shape
	original := *launch
	body := proto.Clone(check.Launch).(*protocol.EnclaveCreateRequest)
	return func(ctx context.Context) error {
		caller := req.currentEnclaveManager(ctx, body.Role)
		if caller == nil || !proto.Equal(check.Launch, body) || !self.rooms.installation.permits(ctx, caller, check) ||
			self.authority.AuthorizeEnclave(ctx, caller, check) != nil {
			return ErrEnclaveInvalid
		}
		current, err := self.authority.EnclaveOffer(ctx, caller, check)
		if err != nil || current == nil || current.Shape == nil || *current.Shape != shape || current.PricePerHourNanoUsd != first.PricePerHourNanoUsd ||
			current.Tier != first.Tier || current.AccountCpuMaxCount != first.AccountCpuMaxCount || current.Egress != first.Egress ||
			current.Kept != first.Kept || current.KeeperMachineAllowed != first.KeeperMachineAllowed || current.SuspensionRecovered != first.SuspensionRecovered ||
			current.LossConfirmed != first.LossConfirmed ||
			!proto.Equal(check.Launch, body) {
			return ErrEnclaveInvalid
		}
		proof := original
		proof.Authorization = nil
		proof.ApprovedAction = nil
		read := &ComputeRequest{engine: req.engine, Caller: caller, Ctx: ctx}
		if !enclaveAuthorizeLaunch(read, check, current, &proof) || !enclaveApprovalMatches(original.Authorization, proof.Authorization) ||
			!bytes.Equal(original.ApprovedAction, proof.ApprovedAction) {
			return ErrEnclaveInvalid
		}
		return nil
	}
}

// Resolve the principal again after a wait without emitting another
// HTTP response. The new snapshot must still identify the same actor.
func (req *ComputeRequest) currentEnclaveManager(ctx context.Context, role protocol.EnclaveRole) *ComputeCaller {
	if ctx.Err() != nil || req == nil || req.engine == nil || req.Principal == nil || req.Caller == nil || !req.Now().Before(req.Principal.ExpiresAt) {
		return nil
	}
	auth := req.engine.deps.AuthState
	if auth == nil || auth.CheckRevocation(ctx, req.Principal) != nil {
		return nil
	}
	gate := req.engine.host.GatesOrClosed().Service(sidecar.ServiceGateCompute)
	if !gate.Admits(req.Principal.NetworkId) || !gate.Writes() {
		return nil
	}
	caller, features, answer := computeCallerAndFeatures(ctx, auth, req.Principal)
	was := req.Caller
	if answer != ComputeAuthAllowed || computeFeaturesLacking(features) != 0 || !enclaveManager(caller, role) ||
		caller.NetworkId != was.NetworkId || caller.MemberId != was.MemberId || caller.SidecarId != was.SidecarId ||
		caller.ClientId != was.ClientId || caller.Role != was.Role || caller.Community != was.Community {
		return nil
	}
	return caller
}
