//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const safetyApprovalDisclosureId = "approvals:auto"

// The member's stored preference and disclosure status. Readiness for automatic decisions also depends on the
// device's runtime and the network's policy.
type SafetyApprovalSettings struct {
	// The preference that counts, auto where the member's config holds no approvals key.
	Preference string `json:"mode"`
	// The version of approvals:auto in the currently verified policy.
	DisclosureVersion uint32 `json:"disclosure_version"`
	// The member's config acknowledges that exact version.
	Acknowledged bool `json:"acknowledged"`
	// The devices whose settings aren't used since they count no longer, which the page says in one line each, and the
	// question about this one while the person hasn't answered it.
	PassedOver  []*MemberHarnessConfigPassedOver `json:"passed_over,omitempty"`
	Unconfirmed *MemberHarnessConfigUnconfirmed  `json:"unconfirmed,omitempty"`

	// The member whose config this is, for auto_ok's check that it decides under that member's settings alone.
	memberId Id
	// What the person said should have been asked, or why that doesn't read (safety_marks.go).
	marks    []*SafetyMark
	marksErr error
}

// What the approvals settings show (DESIGN-COMPUTE §27.10, §27.11): the stored switch and the acknowledgment, beside
// the network's say, this device's count today and approvals:auto's summary line, each left out where it does not read
// on this device now. Only the stored switch and the acknowledgment are the person's; the rest is context.
type SafetyApprovalOverview struct {
	SafetyApprovalSettings
	// Whether the network's compute block lets the check decide every kind it may decide (ComputePolicyView's
	// ApprovalAutoAllowed; one boolean since QD-1676), nil where the policy does not read. A person's ask stands
	// whatever it says.
	NetworkAllows *bool `json:"network_allows,omitempty"`
	// This device's automatic approvals in the current UTC day, nil where its safety component does not read.
	TodayCount *int `json:"today_count,omitempty"`
	// How many requests its check left to the person in that day, nil where its record does not read.
	TodayAskedCount *int `json:"today_asked_count,omitempty"`
	// approvals:auto's summary line, empty where none renders.
	Summary string `json:"summary,omitempty"`
}

// The overview of settings on this Sidecar.
func (self *Sidecar) safetyApprovalOverview(settings *SafetyApprovalSettings) *SafetyApprovalOverview {
	overview := &SafetyApprovalOverview{SafetyApprovalSettings: *settings}
	if view, err := self.ComputePolicy(); err == nil {
		allows := true
		for _, kind := range safetyAutoKinds {
			allows = allows && view.ApprovalAutoAllowed(kind)
		}
		overview.NetworkAllows = &allows
	}
	if component, err := self.Safety(); err == nil {
		if count, err := component.Limits().TodayCount(); err == nil {
			overview.TodayCount = &count
		}
		if vault, err := component.vault(); err == nil {
			if identity := self.Identity(); identity != nil {
				count := safetyAskedCount(vault, identity.SidecarId, component.clock.Now().UTC().Truncate(24*time.Hour).UnixMilli())
				overview.TodayAskedCount = &count
			}
		}
	}
	if registry, err := self.ComputeDisclosureRegistry(); err == nil {
		if line, err := registry.Line(safetyApprovalDisclosureId, ""); err == nil {
			overview.Summary = line
		}
	}
	return overview
}

// The settings and what the settings surfaces show beside them, through this Sidecar's native replica: an app's
// AutoApprovals().Settings.
func (self *Sidecar) SafetyApprovalOverview(ctx context.Context) (*SafetyApprovalOverview, error) {
	settings, err := self.SafetyApprovalSettings(ctx)
	if err != nil {
		return nil, err
	}
	return self.safetyApprovalOverview(settings), nil
}

// Reads the member's preference and acknowledgment through this Sidecar's already-open native
// replica. The answer is a read-only snapshot. An unavailable or superseded scope returns no settings.
func (self *Sidecar) SafetyApprovalSettings(ctx context.Context) (*SafetyApprovalSettings, error) {
	return self.safetyApprovalSettingsFrom(ctx, self.safetyApprovalScope, nil, self.checkSafetyApprovalScope)
}

// Reads one vault snapshot. The optional source observation can wait, so the release judges the signed disclosure
// afterward and then checks ownership without the source's callbacks.
func (self *Sidecar) safetyApprovalSettingsFrom(ctx context.Context, takeScope func() (safetyApprovalScope, error),
	observeSource, checkScope func(safetyApprovalScope) error) (*SafetyApprovalSettings, error) {
	if self.isClosed() {
		return nil, ErrSidecarClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	registry, err := self.ComputeDisclosureRegistry()
	if err != nil {
		return nil, err
	}
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	scope, err := takeScope()
	if err != nil {
		return nil, err
	}
	policy, version, err := safetyApprovalDisclosure(gate, registry)
	if err != nil {
		return nil, err
	}
	var place *memberHarnessConfigPlace
	if actor, ok := ctx.Value(approvalEnclaveContextKey{}).(*approvalEnclaveActor); ok {
		place = scope.enclaveModePlace(store, actor)
		if place == nil {
			return nil, ErrHarnessConfigUnavailable
		}
	} else {
		place, _, err = store.place()
		if err != nil {
			return nil, err
		}
		if !scope.owns(place) {
			return nil, ErrHarnessConfigUnavailable
		}
	}

	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopScope := context.AfterFunc(scope.lifetime, cancel)
	defer stopScope()
	stopOwner := context.AfterFunc(self.ctx, cancel)
	defer stopOwner()
	bindingMatches := func() bool {
		unlock, ok := self.lockEnrollCheck()
		if !ok {
			return false
		}
		defer unlock()
		return self.safetyApprovalBindingMatches(scope.identity)
	}()
	if !bindingMatches {
		return nil, ErrHarnessConfigUnavailable
	}
	if observeSource != nil {
		if err := observeSource(scope); err != nil {
			return nil, err
		}
	}
	if err := checkScope(scope); err != nil {
		return nil, err
	}
	if err := readCtx.Err(); err != nil {
		return nil, err
	}
	config, readErr := store.readAt(readCtx, place)
	var settings *SafetyApprovalSettings
	if readErr == nil {
		settings, readErr = readSafetyApprovalSettings(config, version)
	}
	if settings != nil {
		settings.memberId = place.memberId
	}
	if current, scopeErr := takeScope(); scopeErr != nil {
		return nil, scopeErr
	} else if current != scope {
		return nil, ErrHarnessConfigUnavailable
	}
	// Exclude binding changes from this final check through the local policy judgment and return.
	unlock, ok := self.lockEnrollCheck()
	if !ok {
		return nil, ErrHarnessConfigUnavailable
	}
	defer unlock()
	if !self.safetyApprovalBindingMatches(scope.identity) {
		return nil, ErrHarnessConfigUnavailable
	}
	if observeSource != nil {
		if err := observeSource(scope); err != nil {
			return nil, err
		}
	}
	currentPolicy, currentVersion, err := safetyApprovalDisclosure(gate, registry)
	if scopeErr := checkScope(scope); scopeErr != nil {
		return nil, scopeErr
	}
	if err := readCtx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if policy != currentPolicy || version != currentVersion {
		return nil, ErrDisclosureChanged
	}
	return settings, readErr
}

// Sets the member's one approval preference on their confirmed act on an approval-capable native device.
// An app confirms this in its own UI. Disclosure acknowledgment is its own act.
func (self *Sidecar) SetSafetyApprovalSettings(ctx context.Context, args *MemberHarnessConfigUpdateArgs, settingsJson string) error {
	return self.setSafetyApprovalSettingsFrom(ctx, args, settingsJson, self.safetyApprovalScope, nil, self.checkSafetyApprovalScope)
}

// Writes the one switch through the owner takeScope selects: the native replica's, or the daemon's follower and EVS
// component (approvals.mode). observeSource, where set, checks the EVS client's own view at each binding check.
func (self *Sidecar) setSafetyApprovalSettingsFrom(ctx context.Context, args *MemberHarnessConfigUpdateArgs, settingsJson string,
	takeScope func() (safetyApprovalScope, error), observeSource, checkScope func(safetyApprovalScope) error) error {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return err
	}
	mode, err := SafetyApprovalModeOf(settingsJson)
	if err != nil {
		return err
	}
	endTurn, err := self.approvalsModeTurn(ctx)
	if err != nil {
		return err
	}
	defer endTurn()
	// a config that moves on under the write starts it over, whole
	return self.harnessConfigAct(ctx, safetyApprovalModeChange(mode, safetyApprovalTurnsAutoOn), ErrSafetyApprovalSettingsChanged, func(act *harnessConfigAct) (func() error, error) {
		scope, err := takeScope()
		if err != nil {
			return nil, err
		}
		stands := func() error {
			if observeSource != nil {
				if err := observeSource(scope); err != nil {
					return err
				}
			}
			return self.withSafetyApprovalWriteBinding(ctx, scope, checkScope, nil, nil)
		}
		if err := act.owns(scope.identity); err != nil {
			return stands, err
		}
		scope.sent = &act.sent
		store, err := self.MemberHarnessConfig()
		if err != nil {
			return stands, err
		}
		place, _, err := store.place()
		if err != nil {
			return stands, err
		}
		if !scope.owns(place) {
			return stands, fmt.Errorf("%w: the network's config moved on before the write", ErrHarnessConfigUnavailable)
		}
		if err := checkHarnessConfigWriter(place.authority, place.sidecarId); err != nil {
			return stands, err
		}
		act.apply = safetyApprovalModeChange(mode, store.turnsApprovalsOn)
		_, err = self.updateSafetyApprovalSettingsAt(ctx, scope, store, place, observeSource, checkScope, nil, mode, act.change)
		return stands, err
	})
}

// Waits for the write's turn behind the choices made on this device before it, one of which may wait out a config that
// moves on (harnessConfigAct). A choice names no value it replaces, so out of turn a person's last one would find what it
// asks for in the file and end, and the one they took back with it would land after it. What ends the turn is answered.
func (self *Sidecar) approvalsModeTurn(ctx context.Context) (func(), error) {
	var locked <-chan struct{}
	if self.instance != nil {
		_, locked = self.instance.State()
	}
	began := &harnessConfigAct{identity: self.safetyApprovalIdentity()}
	testHookBarrier("approvals.mode.turn", "")
	if err := self.approvalsModeLock.LockWithin(ctx); err != nil {
		return nil, err
	}
	if identity := self.safetyApprovalIdentity(); identity != nil {
		if err := began.owns(identity); err != nil {
			self.approvalsModeLock.Unlock()
			return nil, err
		}
	}
	select {
	case <-locked:
		// what a person asked for before the lock does not go on after it
		self.approvalsModeLock.Unlock()
		return nil, fmt.Errorf("%w: this device was locked before the change was made", ErrHarnessConfigUnavailable)
	default:
	}
	return self.approvalsModeLock.Unlock, nil
}

// Binds the confirmed edit to one scope (the native replica's, or the daemon's follower and EVS component) during the
// read, each signing call and each send. observeSource, where set, checks the EVS client's own view at each binding
// check; withReview, where set, holds a native review's signed policy across each check and signing call.
func (self *Sidecar) updateSafetyApprovalSettingsAt(ctx context.Context, scope safetyApprovalScope, store *MemberHarnessConfig,
	place *memberHarnessConfigPlace, observeSource, checkScope func(safetyApprovalScope) error,
	withReview func(func() error) error, mode string, change MemberHarnessConfigChange) (bool, error) {
	saving := &harnessSaving{
		save: HarnessSaveApprovals, facts: approvalsOnFacts(), needed: func(*MemberHarnessConfigRead) bool { return mode != safetyApprovalModeAsk },
		// a person reviewed the explanation of exactly this change
		provesApprovals: withReview != nil && mode == safetyApprovalModeAuto,
	}
	writeCtx, cancel := self.safetyApprovalOperationContext(ctx, scope)
	defer cancel()
	check := func() error {
		if observeSource != nil {
			if err := observeSource(scope); err != nil {
				return err
			}
		}
		return self.withSafetyApprovalWriteBinding(writeCtx, scope, checkScope, withReview, nil)
	}
	if err := check(); err != nil {
		return false, err
	}
	pin := scope.state.Pin()
	var admittedSends atomic.Uint64
	guard := &evsFileWriteGuard{
		sign: func(plan *EvsPushPlan, sign func() (*bridge.Signed, error)) (*bridge.Signed, error) {
			if plan.RepoId != place.vaultId || plan.SignerSidecarId != place.sidecarId ||
				plan.ClientId != scope.identity.ClientId || !proto.Equal(plan.Auth, pin) {
				return nil, ErrHarnessConfigUnavailable
			}
			var signed *bridge.Signed
			err := self.withSafetyApprovalWriteBinding(writeCtx, scope, checkScope, withReview, func() error {
				var err error
				signed, err = sign()
				return err
			})
			return signed, err
		},
		beforeSend: func(statement *EvsStatement) error {
			if err := statement.Verify(scope.identity.IdentityPublicKey); err != nil {
				cancel()
				return fmt.Errorf("%w: the settings push was signed under another identity", ErrHarnessConfigUnavailable)
			}
			if err := check(); err != nil {
				cancel()
				return err
			}
			admittedSends.Add(1)
			scope.noteSent()
			return nil
		},
		refused: scope.noteRefused,
	}
	var edited bool
	_, err := store.updateAt(writeCtx, place, saving, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		if err := check(); err != nil {
			return nil, err
		}
		edits, err := change(config)
		edited = len(edits) != 0
		return edits, err
	}, guard)
	if withReview == nil {
		return edited, err
	}
	if err != nil {
		if sends := admittedSends.Load(); sends != 0 {
			// A refusal can settle a sole submission. A lost answer or an earlier submission may have committed.
			refusal, refused := EvsErrorOf(err)
			definitiveRefusal := (refused && !refusal.OutcomeUnknown) || errors.Is(err, ErrSafetyApprovalSettingsChanged)
			if sends != 1 || !definitiveRefusal {
				return false, fmt.Errorf("%w: %w", ErrSafetyApprovalSettingsUnconfirmed, err)
			}
		}
		return false, err
	}
	if err := check(); err != nil {
		if edited {
			return true, fmt.Errorf("%w: %w", ErrSafetyApprovalSettingsCommitted, err)
		}
		return false, err
	}
	return edited, nil
}

// Ends an operation when the owner or any part of its captured lifetime ends.
func (self *Sidecar) safetyApprovalOperationContext(ctx context.Context, scope safetyApprovalScope) (context.Context, context.CancelFunc) {
	operation, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-scope.instanceChanged:
		case <-scope.followerChanged:
		case <-scope.lifetime.Done():
		case <-self.ctx.Done():
		case <-operation.Done():
		}
		cancel()
	}()
	return operation, cancel
}

// Edits only the approvals key and skips a write where the preference already matches. Without
// turnsAutoOn, in a browser, it only ever narrows it, to ask: turning them on there is safetyApprovalTurnOnChange.
func safetyApprovalModeChange(mode string, turnsAutoOn bool) MemberHarnessConfigChange {
	return func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		previous, err := safetyApprovalMode(config)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnreadable, err)
		}
		if previous == mode && config.unconfirmed(harnessApprovalsKey) == nil {
			return nil, nil
		}
		if mode == safetyApprovalModeAuto && !turnsAutoOn {
			return nil, errSafetyApprovalTurnsOnElsewhere
		}
		return []*MemberHarnessConfigEdit{{
			Path: []string{harnessApprovalsKey}, Value: json.RawMessage(`{"mode":"` + mode + `"}`),
		}}, nil
	}
}

// Turns automatic approvals on in one write, the mode and the acknowledgment of their explanation at the version the person
// was shown: what a browser writes, whose one proof is of both (safety_modes_proof.go).
func safetyApprovalTurnOnChange(version uint32) MemberHarnessConfigChange {
	setMode, acknowledge := safetyApprovalModeChange(safetyApprovalModeAuto, true), computeDisclosureAckChange(safetyApprovalDisclosureId, version)
	return func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		edits, err := setMode(config)
		if err != nil || safetyApprovalAcknowledged(config, version) {
			return edits, err
		}
		acknowledgment, err := acknowledge(config)
		return append(edits, acknowledgment...), err
	}
}

// Refuses a browser the act that turns automatic approvals on without the person's proof.
var errSafetyApprovalTurnsOnElsewhere = fmt.Errorf("%w: a browser turns automatic approvals on only with the person's passkey", ErrHarnessConfigRefused)

// Whether a write of the member's config turns automatic approvals on, whatever key it was for: the mode becomes auto,
// which a config without the key has too, or their disclosure is acknowledged, without which auto decides nothing.
func safetyApprovalTurnedOn(before *MemberHarnessConfigRead, after *MemberHarnessConfigRead) bool {
	// a mode that does not read decides nothing
	if mode, err := safetyApprovalMode(after); err == nil && mode == safetyApprovalModeAuto {
		if previous, err := safetyApprovalMode(before); err != nil || previous != safetyApprovalModeAuto {
			return true
		}
	}
	version, written := safetyApprovalAcknowledgedVersion(after), safetyApprovalWrittenVersion(after)
	return version != 0 && version != safetyApprovalAcknowledgedVersion(before) ||
		written != 0 && written != safetyApprovalWrittenVersion(before)
}

// Whether the person may acknowledge the disclosure of id on this device. A browser leaves the one of automatic
// approvals to an app or ur, since acknowledging it turns them on.
func AcknowledgesDisclosureHere(id string) bool {
	return safetyApprovalTurnsAutoOn || id != safetyApprovalDisclosureId
}

// Checks the same binding across local signing. Vault reads and network sends take place outside enrollLock.
func (self *Sidecar) withSafetyApprovalWriteBinding(ctx context.Context, scope safetyApprovalScope,
	checkScope func(safetyApprovalScope) error, withReview func(func() error) error, sign func() error) error {
	unlock, ok := self.lockEnrollCheck()
	if !ok {
		return fmt.Errorf("%w: this device's enrollment is changing", ErrHarnessConfigUnavailable)
	}
	defer unlock()
	check := func() error {
		if !self.safetyApprovalBindingMatches(scope.identity) {
			return fmt.Errorf("%w: this device's connection is not the one its enrollment names", ErrHarnessConfigUnavailable)
		}
		if withReview != nil {
			if err := withReview(nil); err != nil {
				return err
			}
		}
		if err := checkScope(scope); err != nil {
			return err
		}
		return ctx.Err()
	}
	if err := check(); err != nil || sign == nil {
		return err
	}
	var err error
	if withReview == nil {
		err = sign()
	} else {
		err = withReview(sign)
	}
	if err != nil {
		return err
	}
	return check()
}

// The lifetime and verified config that own one vault read.
type safetyApprovalScope struct {
	replica          *MemberReplica
	follower         *SidecarConfigFollower
	lifetime         context.Context
	identity         *SidecarIdentity
	client           *ConfigClient
	state            *ConfigState
	evs              *EvsClient
	authorityChanges uint64
	instanceChanged  <-chan struct{}
	followerChanged  <-chan struct{}
	// Set before each push of a write bound to the scope is handed to the store, and cleared once the store refused all of
	// them. Nil where nobody asks.
	sent *atomic.Bool
}

// Notes that a push is handed to the store, from where it may land whatever is heard of it.
func (self safetyApprovalScope) noteSent() {
	if self.sent != nil {
		self.sent.Store(true)
	}
}

// Notes that the store refused each push handed to it, so that none landed or will.
func (self safetyApprovalScope) noteRefused() {
	if self.sent != nil {
		self.sent.Store(false)
	}
}

// Reports an observed lifetime change, including a lock followed by an unlock on the same instance.
func (self safetyApprovalScope) ended() bool {
	select {
	case <-self.instanceChanged:
		return true
	case <-self.followerChanged:
		return true
	case <-self.lifetime.Done():
		return true
	default:
		return false
	}
}

// Takes a live native replica and its current installed authority. It holds no locks over the
// vault read. The same scope must still own the result when it returns.
func (self *Sidecar) safetyApprovalScope() (safetyApprovalScope, error) {
	if self.isClosed() {
		return safetyApprovalScope{}, ErrSidecarClosed
	}
	if self.ctx == nil || self.instance == nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	replica := self.MemberReplica()
	if replica == nil || replica.follower == nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	instanceState, instanceChanged := self.instance.State()
	followerState, followerChanged := replica.follower.state.Get()
	if instanceState != SidecarInstanceOpen || followerState != SidecarConfigFollowerStanding {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	identity := self.safetyApprovalIdentity()
	if identity == nil || replica.identity.NetworkId != identity.NetworkId ||
		replica.identity.SidecarId != identity.SidecarId || replica.identity.ClientId != identity.ClientId ||
		replica.identity.Generation != identity.Generation {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	client := replica.Config()
	evs := replica.Evs()
	if client == nil || evs == nil || evs.NetworkId() != identity.NetworkId || client.Fork() != nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	state := client.State()
	authority, changes := func() (*ConfigAuthority, uint64) {
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		authority, _ := self.authorities.authority.(*ConfigAuthority)
		return authority, self.authorities.changes
	}()
	if authority == nil || authority.client != client || state == nil || state.NetworkId() != identity.NetworkId {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	return safetyApprovalScope{
		replica: replica, lifetime: replica.ctx, identity: identity, client: client, state: state, evs: evs,
		authorityChanges: changes, instanceChanged: instanceChanged, followerChanged: followerChanged,
	}, nil
}

// Rechecks the in-memory owner and authority after potentially blocking lookups.
func (self *Sidecar) checkSafetyApprovalScope(scope safetyApprovalScope) error {
	self.stateLock.Lock()
	closed := self.closed
	sameIdentity := self.identity == scope.identity && self.networkId != nil && *self.networkId == scope.identity.NetworkId
	self.stateLock.Unlock()
	if closed || self.ctx.Err() != nil {
		return ErrSidecarClosed
	}
	if scope.ended() {
		return errHarnessConfigStopped
	}
	if !sameIdentity || scope.client.Fork() != nil || scope.client.State() != scope.state {
		return fmt.Errorf("%w: the network's config moved on during the read", ErrHarnessConfigUnavailable)
	}
	self.authorities.stateLock.Lock()
	defer self.authorities.stateLock.Unlock()
	if self.authorities.changes != scope.authorityChanges {
		return fmt.Errorf("%w: the network's authority was replaced during the read", ErrHarnessConfigUnavailable)
	}
	return nil
}

// Samples the live identity. Replacing it installs a different immutable value.
func (self *Sidecar) safetyApprovalIdentity() *SidecarIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.identity == nil || self.networkId == nil || self.identity.NetworkId != *self.networkId {
		return nil
	}
	return self.identity
}

// Checks the committed binding while the caller holds enrollLock.
func (self *Sidecar) safetyApprovalBindingMatches(identity *SidecarIdentity) bool {
	if identity.Generation <= 0 || self.BoundGeneration() != identity.Generation {
		return false
	}
	row, ok := self.networkRecordOf(identity.NetworkId)
	return ok && !row.ReplaceRequired && row.SidecarId == identity.SidecarId && row.ClientId == identity.ClientId &&
		(row.Generation == 0 || row.Generation == identity.Generation)
}

// Checks the authority and EVS client selected by MemberHarnessConfig before the file is read.
func (self safetyApprovalScope) owns(place *memberHarnessConfigPlace) bool {
	if place == nil || place.sidecarId != self.identity.SidecarId {
		return false
	}
	authority, ok := place.authority.(*memberHarnessConfigStateAuthority)
	vault, hasVault := place.vault.(*EvsRepo)
	return ok && authority.state == self.state && authority.ConfigWriter(place.sidecarId, place.memberId) &&
		hasVault && vault.Client() == self.evs && vault.RepoId() == place.vaultId
}

// Reads the versioned disclosure under a current verified policy. The registry must use that same policy.
func safetyApprovalDisclosure(gate *ComputePolicyGate, registry *ComputeDisclosureRegistry) (uint64, uint32, error) {
	disclosure, err := registry.Disclosure(safetyApprovalDisclosureId)
	if err != nil {
		return 0, 0, err
	}
	now, state := gate.store.judged()
	policy := state.newest
	if policy == nil || !now.Before(gate.policyNotAfter(policy, state.acceptedMs)) {
		return 0, 0, ErrComputePolicyNotCurrent
	}
	if disclosure.PolicyVersion != policy.Version || state.highestSeen != policy.Version ||
		!disclosure.Asks || disclosure.Version() == 0 {
		return 0, 0, ErrComputeDisclosurePolicyUnavailable
	}
	return policy.Version, disclosure.Version(), nil
}

// Reads the preference and the personal acknowledgment out of the same file version.
func readSafetyApprovalSettings(config *MemberHarnessConfigRead, version uint32) (*SafetyApprovalSettings, error) {
	if config.Source == MemberHarnessConfigSourceUnreadable || config.Gap != "" {
		return nil, ErrHarnessConfigUnreadable
	}
	preference, err := safetyApprovalMode(config)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnreadable, err)
	}
	marks, marksErr := readSafetyMarks(config)
	return &SafetyApprovalSettings{
		marks: marks, marksErr: marksErr,
		Preference: preference, DisclosureVersion: version,
		Acknowledged: safetyApprovalAcknowledged(config, version), PassedOver: config.PassedOverDevices, Unconfirmed: config.unconfirmed(harnessApprovalsKey),
	}, nil
}

// The personal acknowledgment matches exactly. A version in grace applies to other disclosure checks.
func safetyApprovalAcknowledged(config *MemberHarnessConfigRead, version uint32) bool {
	ack := readComputeDisclosureAcks(config)
	return ack.Gap == "" && ack.Versions[safetyApprovalDisclosureId] == version
}

// The version of their explanation that the person acknowledged, 0 for none and where the acknowledgments don't read.
func safetyApprovalAcknowledgedVersion(config *MemberHarnessConfigRead) uint32 {
	if ack := readComputeDisclosureAcks(config); ack.Gap != "" {
		return 0
	}
	return safetyApprovalWrittenVersion(config)
}

// The version that the file holds for their explanation, also where another acknowledgment beside it doesn't read, which
// keeps it from counting only until somebody repairs that one.
func safetyApprovalWrittenVersion(config *MemberHarnessConfigRead) uint32 {
	return readComputeDisclosureAcks(config).Versions[safetyApprovalDisclosureId]
}

// Returns the preference that counts, auto where there is none, and ask where the file doesn't read.
func safetyApprovalMode(config *MemberHarnessConfigRead) (string, error) {
	raw, present := config.Key(harnessApprovalsKey)
	if !present {
		if config.Source == MemberHarnessConfigSourceUnreadable {
			return safetyApprovalModeAsk, nil
		}
		return safetyApprovalModeAuto, nil
	}
	return parseSafetyApprovalMode(raw)
}

// The one switch settingsJson names, auto or ask, as SetSafetyApprovalSettings reads it: for a remote-mode app, which
// sends the switch to the daemon's approvals.mode, so it refuses what the local write would before anything is sent.
func SafetyApprovalModeOf(settingsJson string) (string, error) {
	mode, err := parseSafetyApprovalMode([]byte(settingsJson))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHarnessConfigEdit, err)
	}
	return mode, nil
}
