// From posture to enforcement (§17.8's engine, D-BRIDGE-18, D-BRIDGE-21): SetPending, SetState and ApplyDeltas go
// through the posture, which owns the machine, the store and offline verification (SDK-M4-01), and each decision it
// returns becomes the provider hook's next state, built off the packet path and published, then the flows the new state
// no longer keeps end. Revoke is that same path for the sidecar role's own revocations (AclSuspendEffects), so its
// immediate reset and a later state agree, and run's timer is that path for expiries and drains.
//
// D-BRIDGE-21's order on every path: compute the next state, publish it (generation g+1), then CloseFlows on each tag
// that state no longer keeps (bridge_disposition.go), on every NAT the hook is installed on, outside every lock, with
// testHookBarrier between the swap and the closes. A flow that resolved at g and dials across the swap is caught by
// connect's recheck, which reads g+1 before its first byte.
//
// Pending, with no rules, publishes a state that denies every Network flow; enforcing{nodoc} comes only from a state the
// posture verified, never from an unsigned value; and what the posture refuses leaves what is published as it was.
// Between states a delta names only ids, so the overlay's SidecarRevoke, MemberRevoke, Suspend, GrantRevoke and
// BridgeWithdraw narrow the rows by the sidecar, member, grant and rule ids they hold, a covered one included, until
// the next state confirms or reverses it.
//
// The state path's argument: the posture takes a state's log beside it (question sdk-m4-01-state-proof), so SetState
// and ApplyDeltas carry a PostureLog where §18.6's deviceBridge writes the state and the deltas alone.

package device

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A revocation Revoke does not take.
var ErrBridgeRevocationRefused = errors.New("bridge revocation refused")

// The overlay kind a revocation's statement type narrows by.
var bridgeRevocationKinds = map[bridge.SignedType]PostureOverlayKind{
	bridge.SignedType_SIGNED_SIDECAR_REVOKE:  PostureOverlaySidecarRevoke,
	bridge.SignedType_SIGNED_MEMBER_REVOKE:   PostureOverlayMemberRevoke,
	bridge.SignedType_SIGNED_SUSPEND:         PostureOverlaySuspend,
	bridge.SignedType_SIGNED_GRANT_REVOKE:    PostureOverlayGrantRevoke,
	bridge.SignedType_SIGNED_BRIDGE_WITHDRAW: PostureOverlayBridgeWithdraw,
	// a forwarding Delegation's revocation: its key's flows end, and none the sidecar's identity key admitted
	bridge.SignedType_SIGNED_DELEGATION_REVOKE: PostureOverlayDelegationRevoke,
}

// The hook a host or an sdk provider installs on its provider NATs: the bridge's policy, with a binder that keeps each
// NAT's closer, so a revocation ends flows on every NAT the hook is on, overlapping client generations included.
type bridgeEgressHook struct {
	*BridgeEgressPolicy
	bridge *Bridge
}

var (
	_ connect.EgressHook       = (*bridgeEgressHook)(nil)
	_ connect.EgressHookBinder = (*bridgeEgressHook)(nil)
)

// Rejects a newly processed flow against the latest local reach restriction, even while a posture write is stalled.
func (self *bridgeEgressHook) ResolveEgress(flow *connect.EgressFlow) connect.EgressDecision {
	state := self.state.Load()
	denied := connect.EgressDecision{Verdict: connect.EgressVerdictDeny, PolicyGeneration: state.generation}
	if self.bridge.localReach.Load().refusesFlow(self.profile, state, flow) {
		self.noteSshRefusal(state, flow, true)
		return denied
	}
	testHookBarrier("bridge_local_reach.resolve.before", "")
	var reachEvent BridgeReachEvent
	decision := self.BridgeEgressPolicy.resolveEgress(state, flow, &reachEvent)
	if self.bridge.localReach.Load().refusesFlow(self.profile, state, flow) {
		self.noteSshRefusal(state, flow, true)
		return denied
	}
	self.noteEgressReach(&reachEvent)
	if decision.Verdict != connect.EgressVerdictLocalTcp {
		self.noteSshRefusal(state, flow, false)
	}
	return decision
}

// connect.EgressHookBinder: keeps the NAT's closer until the hook leaves it, and hands it the deliverer that stands,
// under the bridge's operation lock, which SetDeliverer holds as it installs one (bridge_listeners.go), so a NAT bound
// as the tun comes or goes takes the newest.
func (self *bridgeEgressHook) BindFlowCloser(closer connect.EgressFlowCloser) (unbind func()) {
	var closerId int
	func() {
		self.bridge.operationLock.Lock()
		defer self.bridge.operationLock.Unlock()
		closerId = self.bridge.closers.Add(closer)
		if box := self.bridge.deliverer.Load(); box != nil && box.deliverer != nil {
			if nat, ok := closer.(bridgeDeliverNat); ok {
				nat.SetEgressDeliverer(box.deliverer)
			}
		}
	}()
	return func() {
		self.bridge.closers.Remove(closerId)
	}
}

// §18.6's EgressHook (C5, §17.6): the provider hook to install with LocalUserNat.SetEgressHook, the same value on every
// call, so installing it again keeps the flows it decided.
func (self *Bridge) EgressHook() connect.EgressHook {
	return self.hook
}

// Calls callback, on the goroutine that published, after each publish of what the bridge enforces, once its flows
// have ended; the returned function removes it. A callback must not block, and runs under no lock of the bridge's.
func (self *Bridge) AddChangeCallback(callback func()) func() {
	callbackId := self.changeCallbacks.Add(callback)
	return func() {
		self.changeCallbacks.Remove(callbackId)
	}
}

// legacy -> pending, once the sidecar role has a sidecar_id (§18.6). See Posture.SetPending.
func (self *Bridge) SetPending(pending *bridge.Pending) error {
	return self.apply(func() (PostureDecision, bool, error) {
		decision, err := self.posture.SetPending(pending)
		return decision, false, err
	})
}

// The sidecar role's compiled view, with the log that vouches for it (§17.8). See Posture.SetState. A state the
// posture refuses, a forged has_document among them, publishes nothing.
func (self *Bridge) SetState(state *bridge.BridgeState, log *PostureLog) error {
	return self.apply(func() (PostureDecision, bool, error) {
		decision, err := self.posture.SetState(state, log)
		return decision, false, err
	})
}

// An immutable runtime limit, independent of the persisted posture log.
type bridgeLocalReach struct {
	version uint64
	pending bool
	refused map[connect.Id]bool
	overlay []PostureOverlayEntry
}

// Whether this limit refuses a flow's subject, or requires the whole bridge to wait for proof, as state's resolve finds
// the subject (§17.6's subject row): a verified principal's, and at an sdk provider before C16, which verifies none,
// C13's sealed subject through state's compiled client ids, so a refused sidecar's flows end there as at a host
// (D-ACL-27). A flow the public role passes as with no hook, any but a Network one at an sdk provider, is no island
// reach, and the limit leaves it to the policy, as a pending posture does. No lock and no allocation.
func (self *bridgeLocalReach) refusesFlow(profile BridgePolicyProfile, state *bridgePolicyState, flow *connect.EgressFlow) bool {
	switch {
	case self == nil:
		return false
	case flow != nil && profile.publicRole() && flow.ProvideMode != protocol.ProvideMode_Network:
		return false
	case self.pending:
		return true
	case flow == nil:
		return false
	case flow.Principal != nil:
		return self.refused[flow.Principal.Subject]
	case !profile.principals():
		subject := state.sdkSubject(flow)
		if subject == nil {
			// The publication has no subject row for this sidecar.
			return state.posture.Enforcing()
		}
		return subject != state.otherClient && self.refused[subject.sidecarId]
	}
	return false
}

// Whether two versions have the same effect on reach.
func (self *bridgeLocalReach) sameRefusals(other *bridgeLocalReach) bool {
	if self == other {
		return true
	}
	if self == nil {
		return !other.pending && len(other.refused) == 0
	}
	if other == nil {
		return !self.pending && len(self.refused) == 0
	}
	return self.pending == other.pending && maps.Equal(self.refused, other.refused)
}

// SetLocalReachRefusals narrows the live router and hook while the daemon revalidates island reach. An older version
// cannot lift a newer refusal. The packet path takes it immediately and the bridge's run loop republishes its policy.
func (self *Bridge) SetLocalReachRefusals(version uint64, sidecars []connect.Id, pending bool) {
	limit := &bridgeLocalReach{version: version, pending: pending, refused: make(map[connect.Id]bool, len(sidecars))}
	for _, sidecarId := range sidecars {
		limit.refused[sidecarId] = true
		limit.overlay = append(limit.overlay, PostureOverlayEntry{Kind: PostureOverlaySidecarRevoke, Id: sidecarId.Bytes()})
	}
	for {
		previous := self.localReach.Load()
		if previous != nil && previous.version >= version {
			return
		}
		if self.localReach.CompareAndSwap(previous, limit) {
			if previous.sameRefusals(limit) {
				return
			}
			state := self.policy.advanceGeneration()
			self.CheckClock()
			self.closeRefusedReachFlows(state, limit)
			return
		}
	}
}

// Ends already-admitted flows for newly limited peers without taking the posture writer's lock.
func (self *Bridge) closeRefusedReachFlows(state *bridgePolicyState, limit *bridgeLocalReach) {
	if !limit.pending && len(limit.refused) == 0 {
		return
	}
	narrowed := *state
	if limit.pending {
		narrowed.posture = PosturePending
	} else {
		narrowed.harnessBySidecarId = maps.Clone(state.harnessBySidecarId)
		narrowed.subjectBySidecarId = maps.Clone(state.subjectBySidecarId)
		for peer := range limit.refused {
			delete(narrowed.subjectBySidecarId, peer)
			delete(narrowed.harnessBySidecarId, peer)
		}
	}
	now := self.clock.Now()
	self.closeFlows(bridgeDispositionTags(state, now, &narrowed, now, self.settings.PolicyProfile, self.policy.listed.Load()))
}

// Verified projection deltas between states (§8.9). See Posture.ApplyDeltas.
func (self *Bridge) ApplyDeltas(log *PostureLog) error {
	return self.apply(func() (PostureDecision, bool, error) {
		decision, err := self.posture.ApplyDeltas(log)
		return decision, false, err
	})
}

// AclSuspendEffects' path (§8.6): narrows what is in force at once, by a revocation the sidecar role verified and is
// applying, then publishes and ends the flows it closes, as a verified entry between states does. statementType names
// what id is: a sidecar_id for SIGNED_SIDECAR_REVOKE, a member_id for SIGNED_MEMBER_REVOKE, a subject for
// SIGNED_SUSPEND, a grant_id for SIGNED_GRANT_REVOKE, a rule_id, reset, for SIGNED_BRIDGE_WITHDRAW and a forwarding
// Delegation's delegation_id for SIGNED_DELEGATION_REVOKE, which denies that Delegation's key alone. n is the
// revocation's own log position: it holds until a state at or past n confirms or reverses it, so no state compiled
// before the entry, however late it finishes, no timer and no lower state removes it (DESIGN-DETAILS 12.2.5, 12.3's
// DenialsOutlive). 0 is refused: read as the state's pin plus one, it would be dropped by a state compiled below n that
// finishes after it. It only narrows, so it needs no signature here, and it never widens what a state allows.
func (self *Bridge) Revoke(statementType bridge.SignedType, id []byte, n uint64) error {
	kind, ok := bridgeRevocationKinds[statementType]
	if !ok {
		return fmt.Errorf("%w: type %#x revokes nothing here", ErrBridgeRevocationRefused, int32(statementType))
	}
	if len(id) == 0 || self.settings.RevocationIdMaxByteCount < len(id) {
		return fmt.Errorf("%w: an id of %d bytes", ErrBridgeRevocationRefused, len(id))
	}
	if n == 0 {
		return fmt.Errorf("%w: position 0, where a denial is held at its own", ErrBridgeRevocationRefused)
	}
	return self.apply(func() (PostureDecision, bool, error) {
		decision := self.posture.Decision()
		entry := PostureOverlayEntry{Kind: kind, N: n, Id: bytes.Clone(id)}
		if kind == PostureOverlayBridgeWithdraw {
			entry.WithdrawMode = bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_RESET
		}
		if slices.ContainsFunc(self.revocations, func(held PostureOverlayEntry) bool {
			return postureOverlayEntryEqual(held, entry)
		}) {
			return decision, false, nil
		}
		if self.settings.RevocationMaxCount <= len(self.revocations) {
			return decision, false, fmt.Errorf("%w: past the %d held between states", ErrBridgeRevocationRefused, self.settings.RevocationMaxCount)
		}
		self.revocations = append(self.revocations, entry)
		return decision, true, nil
	})
}

// Publishes again at the clock's now, so what lapsed since ends: run's timer, and its check after CheckClock.
func (self *Bridge) refresh() {
	self.apply(func() (PostureDecision, bool, error) {
		return self.posture.Decision(), true, nil
	})
}

// The state's pin, 0 before one.
func bridgeDecisionPinN(decision PostureDecision) uint64 {
	if decision.BridgeState == nil {
		return 0
	}
	return decision.BridgeState.GetAuth().GetVersion()
}

// Runs call, which returns the posture's decision, whether to publish even if it is unchanged, and call's error, then
// adopts the decision, and outside every lock ends the flows the new state no longer keeps and tells the change
// callbacks. Returns call's error.
func (self *Bridge) apply(call func() (PostureDecision, bool, error)) error {
	var callErr error
	var closeTags []uint64
	published := false
	func() {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		decision, force, err := call()
		callErr = err
		closeTags, published = self.adoptWithLock(decision, force)
	}()
	self.closeFlows(closeTags)
	if published {
		for _, callback := range self.changeCallbacks.Get() {
			connect.HandleError(callback)
		}
	}
	return callErr
}

// Asks each provider to close flows under the supplied affected rule tags.
func (self *Bridge) closeFlows(tags []uint64) {
	if len(tags) == 0 {
		return
	}
	testHookBarrier("bridge_state.close.before", "")
	for _, closer := range self.closers.Get() {
		for _, tag := range tags {
			closer.CloseFlows(tag)
		}
	}
	testHookBarrier("bridge_state.close.after", "")
}

// Takes what the posture decided: its state's rules parsed once, Revoke's narrowing that the state has not passed,
// and, when anything the hook reads changed or force says the clock moved, the hook's next state published and the
// tags it no longer keeps returned. Rebuilds what Route reads every time, so a link's change or a held entry's end
// reaches it too, signs links as the posture's identity, and swaps in the state's private names. Sets the counts and
// the next deadline either way. Returns the tags, and whether it published or changed the route export or the names,
// which the change callbacks hear of.
func (self *Bridge) adoptWithLock(decision PostureDecision, force bool) ([]uint64, bool) {
	previous, previousRules, previousAlarms := func() (PostureDecision, *bridge.BridgeRules, []BridgeAlarm) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.decision, self.rules, self.alarms
	}()
	var rules *bridge.BridgeRules
	alarms := []BridgeAlarm{}
	if decision.State.Enforcing() && decision.BridgeState != nil {
		if decision.BridgeState == previous.BridgeState && previous.State.Enforcing() {
			rules, alarms = previousRules, previousAlarms
		} else {
			parsed, err := ParseBridgeRules(decision.BridgeState.GetRules(), self.settings)
			if err != nil {
				alarms = append(alarms, BridgeAlarm{Kind: BridgeAlarmRulesRefused, Reason: err.Error()})
			} else {
				rules = parsed
			}
		}
	}
	// a state at or past a revocation confirms or reverses it, and a wipe to legacy ends them all
	statePinN := bridgeDecisionPinN(decision)
	revocationCount := len(self.revocations)
	self.revocations = slices.DeleteFunc(self.revocations, func(entry PostureOverlayEntry) bool {
		return decision.State == PostureLegacy || entry.N <= statePinN
	})
	routeOverlay := slices.Concat(decision.Overlay, self.revocations)
	policyOverlay := routeOverlay
	effectiveState := decision.State
	local := self.localReach.Load()
	if local != nil {
		policyOverlay = slices.Concat(routeOverlay, local.overlay)
		if effectiveState.Enforcing() && local.pending {
			effectiveState = PosturePending
		}
	}
	localReachChanged := self.adoptedLocalReach != local
	changed := force || localReachChanged || revocationCount != len(self.revocations) || decision.State != previous.State ||
		decision.BridgeState != previous.BridgeState ||
		!slices.EqualFunc(decision.Overlay, previous.Overlay, postureOverlayEntryEqual) ||
		!bytes.Equal(decision.NetworkId, previous.NetworkId) || !bytes.Equal(decision.SidecarId, previous.SidecarId)

	now := self.clock.Now()
	closeTags := []uint64{}
	if changed {
		previousState := self.policy.state.Load()
		self.policy.Publish(&BridgePolicyInput{
			State:       effectiveState,
			BridgeState: decision.BridgeState,
			Rules:       rules,
			Overlay:     policyOverlay,
			NetworkId:   decision.NetworkId,
			SidecarId:   decision.SidecarId,
			// nil while unknown, which rule 0 reads as every address
			LocalAddresses: self.localAddrs,
		})
		closeTags = bridgeDispositionTags(previousState, self.publishedAt, self.policy.state.Load(), now, self.settings.PolicyProfile,
			self.policy.listed.Load())
		self.publishedAt = now
	}
	times := scanBridgeRulesTimes(rules, now, self.settings)

	// the sender: links sign as the posture's identity, and Route reads the rules in force with the same narrowing
	self.links.SetIdentity(decision.NetworkId, decision.SidecarId)
	var routeRules *bridge.BridgeRules
	if decision.State.Enforcing() {
		routeRules = bridgeRouteRulesFor(rules, self.settings, self.enclaveEgress)
	}
	routeState, routeFindings, routeNext := self.buildRouteWithLock(routeRules, routeOverlay, now)
	var previousRoutes []netip.Prefix
	if previousRouteState := self.routeState.Load(); previousRouteState != nil {
		previousRoutes = previousRouteState.routes
	}
	testHookBarrier("bridge_state.route_swap.before", "")
	self.routeState.Store(routeState)
	testHookBarrier("bridge_state.route_swap.after", "")
	var routes []netip.Prefix
	if routeState != nil {
		routes = routeState.routes
	}
	routesChanged := !slices.Equal(previousRoutes, routes)
	// §12.9's names, versioned with the rules: a new zone for each state in force, none outside enforcing
	zoneChanged := false
	if decision.BridgeState != previous.BridgeState || decision.State != previous.State {
		var zone *BridgeZone
		if decision.State.Enforcing() && decision.BridgeState != nil {
			blocks := []netip.Prefix{}
			for _, prefix := range []*bridge.BridgeIpv4Prefix{rules.GetBlock(), rules.GetPreviousBlock()} {
				if block, ok := bridgeRulePrefix(prefix); ok {
					blocks = append(blocks, block)
				}
			}
			zone = NewBridgeZone(decision.BridgeState.GetNames(), decision.BridgeState.GetNameZones(), self.settings).
				withBlocks(blocks).withNameTargets(rules)
		}
		zoneChanged = self.zone.Swap(zone) != zone
	}
	self.adoptedLocalReach = local
	next := times.next
	if !routeNext.IsZero() && (next.IsZero() || routeNext.Before(next)) {
		next = routeNext
	}

	testHookBarrier("bridge.adopt.before", "")
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.decision = decision
		self.rules = rules
		self.alarms = alarms
		self.drainingCount = times.drainingCount
		self.expiredCount = times.expiredCount
		self.routeFindings = routeFindings
		self.egressMode = routeRules.GetEgress().GetMode()
		self.defaultEgressRequired = self.egressMode == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS &&
			routeRules.GetEgress().GetRequireDefaultEgress()
	}()
	testHookBarrier("bridge.adopt.after", "")
	self.deadline.Set(next)
	return closeTags, changed || routesChanged || zoneChanged
}

// What the bridge enforces: the posture's decision it last adopted, a copy whose BridgeState and pins the caller must
// not change. A producer reads its pins to hand the entries above them (BRIDGE-M4-17's catch-up). Its Overdue is the
// one that adoption read: DecisionNow reads the clock's.
func (self *Bridge) Decision() PostureDecision {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.decision
}

// The posture's decision at the clock's now, adopted: its Overdue at now and, where a point of the overdue alarm's
// schedule has passed since the posture last raised one, PostureAlarmCompileOverdue among its Alarms (Posture.Decision;
// DESIGN-DETAILS 4.2.5, QD-696). A forwarding role's producer reads its sink at each NextAlarmAt, which is where the
// alarm is raised, so it reads this rather than Decision, whose Overdue is as old as the last adoption. Publishes only
// what changed, as a link's change does, and answers the decision this call adopted.
func (self *Bridge) DecisionNow() PostureDecision {
	var decision PostureDecision
	self.apply(func() (PostureDecision, bool, error) {
		decision = self.posture.Decision()
		return decision, false, nil
	})
	return decision
}

// The sidecar role, a full reader, found a base that does not compile from its head, or found it again: the posture
// is pending until it says otherwise (Posture.SetFork), and the narrowing it publishes ends the flows it closes.
func (self *Bridge) SetFork(fork bool) error {
	return self.apply(func() (PostureDecision, bool, error) {
		decision, err := self.posture.SetFork(fork)
		return decision, false, err
	})
}

// The sidecar role refused the base at from: a state at or past it is dropped (Posture.DropState), and the flows it opened
// end.
func (self *Bridge) DropState(from uint64) error {
	return self.apply(func() (PostureDecision, bool, error) {
		decision, err := self.posture.DropState(from)
		return decision, false, err
	})
}
