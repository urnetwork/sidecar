//go:build !ios_extension && !sidecar_http

// The device's compute policy (DESIGN-COMPUTE §5.4, IC-9): the newest verified policy and the highest version anything
// verified has named, kept in the sidecar's own sealed store (§5.9's attest class), so both survive a restart. Every
// reader of the policy reads it here: CTRUST's disclosure registry, INFER's router, SRCH's search line, CONN's
// services line and ENC's profiles; and ATTEST-M12-01's gate and fetcher feed it.
//
//   - Only higher: Offer takes a verified policy only when its version is above the newest held, and never one older
//     than the release's copy, which is the floor a fresh install starts from. An equal version with other bytes is
//     refused as a conflict, since one version has one document.
//   - Persisted first: a newer policy is taken only once its state file has committed, so a crash leaves the old
//     state or the new and a policy is never held that a restart would forget. The highest version seen rises in
//     memory even when its write fails, which only stops more.
//   - Publication: an accepted offer tells the owning Sidecar once the new policy is committed and visible.
//   - Past not_after: the newest policy stays the newest, and answers not current (ComputePolicy.Current); the gate
//     decides what that stops (ATTEST-M12-01).
//   - Before enrollment, or while the keychain is locked, the store's file cannot be read: the release's copy serves
//     alone, nothing new is taken, and the file is read at the first call that can.
//   - The gate's state lives here too (ATTEST-M12-01), in the same file so one commit moves it whole: the newest
//     current ticket taken, and the clock's floor, the instant now never reads earlier than (attest_gate.go).
//
// The state file is reverified as it is read, the policy and the ticket each at the instant it was first taken, so a
// build whose format or pins changed drops what it no longer takes rather than trusting it. Safe for concurrent use: writeLock serializes every
// read and write of the file and is held across that I/O, stateLock guards the snapshot readers take, never across
// I/O, and writeLock is always taken first.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The component's directory, its file class (§5.9) and its state file.
const (
	computePolicyStoreDirectory = "attest"
	computePolicyStoreClass     = "attest"
	computePolicyStateName      = "policy.state"
	computePolicyStateFormat    = 1
)

// An offered policy that verifies but is older than the newest held.
var ErrComputePolicyStale = errors.New("compute policy older than the newest held")

// An offered policy of the newest held version with other bytes: one version has one document.
var ErrComputePolicyConflict = errors.New("compute policy conflicts with the one held at its version")

// SidecarEventComputePolicyChanged tells readers to refresh the disclosures of the newest verified policy.
const SidecarEventComputePolicyChanged SidecarEventKind = "compute_policy_changed"

// What NewComputePolicyStore builds on.
type ComputePolicyStoreArgs struct {
	// The component's sealed directory. Required.
	Store SidecarStore
	// Required.
	Verifier *ComputePolicyVerifier
	// Required.
	Settings *AttestSettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger

	// Tells the owner a newer policy was committed and published in memory.
	onAccepted func()

	// The release's copy a test stands in, where releaseGiven is set; else the embedded one.
	releaseDocument  []byte
	releaseSignature []byte
	releaseGiven     bool
}

// The state file's content.
type computePolicyStateFile struct {
	Format int `json:"format"`
	// The newest policy taken, and its signature.
	Document  []byte `json:"document,omitempty"`
	Signature []byte `json:"signature,omitempty"`
	// When this device first took it, unix milliseconds.
	AcceptedMs int64 `json:"accepted_ms,omitempty"`
	// The highest version anything verified has named.
	HighestSeen uint64 `json:"highest_seen"`
	// The newest current ticket taken, its file, and when it was taken, unix milliseconds.
	Ticket           []byte `json:"ticket,omitempty"`
	TicketAcceptedMs int64  `json:"ticket_accepted_ms,omitempty"`
	// The instant now never reads earlier than, unix milliseconds.
	ClockFloorMs int64 `json:"clock_floor_ms,omitempty"`
}

// What readers see.
type computePolicyState struct {
	newest *ComputePolicy
	// When this device first took newest, unix milliseconds: for the release's copy, when this process verified it.
	acceptedMs  int64
	highestSeen uint64
	// The newest current ticket taken, or nil, and when it was taken.
	ticket           *ComputePolicyTicket
	ticketAcceptedMs int64
	// The instant now never reads earlier than; zero for none.
	clockFloor time.Time
}

// The installed network and actual sealed keychain used for an authenticated policy operation.
type computePolicyStoreScope struct {
	networkId *Id
	keychain  *keychain
}

// The verified version held by the scope, separate from the gate's rollback state.
type computeDisclosureObservation struct {
	scope      computePolicyStoreScope
	ownerId    Id
	version    uint64
	accepted   *ComputePolicy
	acceptedMs int64
}

// The verified document and ticket and the conservative floors read from one selected policy file.
type computePolicyFileState struct {
	scope     computePolicyStoreScope
	state     computePolicyState
	malformed bool
}

// Which verified content an ordinary write is allowed to replace in its selected file.
type computePolicyWriteKind uint8

const (
	computePolicyWriteFloors computePolicyWriteKind = iota
	computePolicyWriteOffer
	computePolicyWriteTicket
)

// A scoped policy record that cannot safely be preserved by an ordinary write.
var errComputePolicyStateMalformed = errors.New("the sealed compute policy state does not decode")

// The file selected for one ordinary policy load or commit.
type computePolicyStateAccess struct {
	scope   computePolicyStoreScope
	ownerId Id
	open    func() (io.ReadCloser, error)
	create  func() (SidecarStoreWriter, error)
}

// The newest verified compute policy and the highest version seen, persisted.
type ComputePolicyStore struct {
	store      SidecarStore
	verifier   *ComputePolicyVerifier
	settings   *AttestSettings
	clock      Clock
	log        Logger
	onAccepted func()
	// The release's copy, verified, or nil.
	release *ComputePolicy
	// A test device's own release, in place of this process's. Always nil in a shipped build.
	buildForTest atomic.Pointer[inferReleaseBuild]

	// Serializes the file's reads and writes, held across their I/O.
	writeLock sync.Mutex
	// Whether the file has been read; guarded by writeLock.
	loaded bool

	stateLock   sync.Mutex
	state       computePolicyState
	observation computeDisclosureObservation
	// What the currently selected file actually holds, including the floors that can be higher in memory.
	fileState computePolicyFileState
}

// A store over args, holding the release's copy at once and the file from the first call that can read it.
func NewComputePolicyStore(args *ComputePolicyStoreArgs) (*ComputePolicyStore, error) {
	if args == nil || args.Store == nil || args.Verifier == nil || args.Settings == nil {
		return nil, errors.New("compute policy store: a store, a verifier and settings")
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	self := &ComputePolicyStore{
		store:      args.Store,
		verifier:   args.Verifier,
		settings:   args.Settings,
		clock:      clock,
		log:        log,
		onAccepted: args.onAccepted,
	}
	document, signature := args.releaseDocument, args.releaseSignature
	if !args.releaseGiven {
		var err error
		document, signature, err = computePolicyReleaseCopy()
		if err != nil {
			self.log.Errorf("[attest]the release's copy of the compute policy is unreadable: %s", err)
		}
	}
	now := self.clock.Now()
	if document != nil {
		release, err := self.verifier.Verify(document, signature, now)
		if err != nil {
			self.log.Errorf("[attest]the release's copy of the compute policy is refused: %s", err)
		} else {
			self.release = release
			self.state = computePolicyState{newest: release, acceptedMs: now.UnixMilli(), highestSeen: release.Version}
		}
	}
	self.tryLoad()
	self.logIgnoredLines(self.snapshot().newest)
	return self, nil
}

// The optional lines of the newest policy that this build ignores (attest_policy_optional.go), without reading the file:
// what ur doctor shows, since a line written there by mistake would pass unseen otherwise.
func (self *ComputePolicyStore) IgnoredOptionalLines() []string {
	policy := self.snapshot().newest
	if policy == nil {
		return nil
	}
	return policy.IgnoredOptionalLines()
}

// Logs the optional lines this build ignores in a policy it now uses. The names are the signer's, as the format bounds
// them.
func (self *ComputePolicyStore) logIgnoredLines(policy *ComputePolicy) {
	if policy == nil {
		return
	}
	if names := policy.IgnoredOptionalLines(); 0 < len(names) {
		self.log.Warningf("[attest]compute policy %d: this build ignores the optional lines %s", policy.Version, strings.Join(names, ", "))
	}
}

// The newest verified policy, or nil where the device holds none: no release's copy and nothing fetched. It may be
// past its not_after; the gate reads that.
func (self *ComputePolicyStore) Newest() *ComputePolicy {
	self.tryLoad()
	return self.snapshot().newest
}

// The last authenticated version observation, without loading or touching any keychain.
func (self *ComputePolicyStore) disclosureObservation() computeDisclosureObservation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.observation
}

// Publishes the exact signed policy accepted by a successful commit in this installed namespace.
func (self *ComputePolicyStore) observeAcceptedDisclosure(access computePolicyStateAccess, accepted *ComputePolicy, acceptedMs int64) {
	if access.scope.keychain == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.observation = computeDisclosureObservation{
		scope: access.scope, ownerId: access.ownerId, version: accepted.Version, accepted: accepted, acceptedMs: acceptedMs,
	}
}

// The verified policy version and the sidecar identity it belongs to. Zero names an empty policy store.
type ComputeDisclosurePolicySnapshot struct {
	NetworkId     Id     `json:"network_id"`
	SidecarId     Id     `json:"sidecar_id"`
	Generation    int64  `json:"generation"`
	PolicyVersion uint64 `json:"policy_version"`
}

// The followed sidecar cannot establish its policy selection.
var errDisclosurePolicySelection = errors.New("the disclosure policy selection is unavailable")

// Reads the selected enrollment's verified policy observation without using the sealed store or extending its idle time.
func (self *Sidecar) CurrentDisclosurePolicy() (*ComputeDisclosurePolicySnapshot, error) {
	identity, networkId, instance := self.disclosurePolicyEnrollment()
	if identity == nil {
		return nil, errDisclosurePolicySelection
	}
	if err := instance.stateError(); err != nil {
		return nil, err
	}
	store, err := self.ComputePolicyStore()
	if err != nil {
		return nil, err
	}
	observation := store.disclosureObservation()
	scope := observation.scope
	if scope.networkId != networkId || scope.keychain == nil || scope.keychain.instance != instance ||
		(observation.ownerId != (Id{}) && observation.ownerId != identity.SidecarId) {
		return nil, errDisclosurePolicySelection
	}
	state, instanceChanged := instance.State()
	if state != SidecarInstanceOpen {
		return nil, errDisclosurePolicySelection
	}
	if !scope.keychainInstalled(instance) {
		return nil, errDisclosurePolicySelection
	}
	if current, network, opened := self.disclosurePolicyEnrollment(); current != identity || network != networkId || opened != instance {
		return nil, errDisclosurePolicySelection
	}
	select {
	case <-instanceChanged:
		return nil, errDisclosurePolicySelection
	default:
	}
	return &ComputeDisclosurePolicySnapshot{
		NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, Generation: identity.Generation, PolicyVersion: observation.version,
	}, nil
}

// Samples the installed open keychain without opening a replacement.
func (self computePolicyStoreScope) keychainInstalled(instance *SidecarInstance) bool {
	instance.stateLock.Lock()
	defer instance.stateLock.Unlock()
	return instance.networkIdKeychains[*self.networkId] == self.keychain
}

// Captures the immutable enrollment and installed network together.
func (self *Sidecar) disclosurePolicyEnrollment() (*SidecarIdentity, *Id, *SidecarInstance) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.instance == nil || self.identity == nil || self.networkId == nil ||
		self.identity.NetworkId != *self.networkId {
		return nil, nil, nil
	}
	return self.identity, self.networkId, self.instance
}

// The highest policy version anything verified has named, a policy or a ticket; 0 where nothing has.
func (self *ComputePolicyStore) HighestSeen() uint64 {
	self.tryLoad()
	return self.snapshot().highestSeen
}

// The release's copy, verified, or nil where this build carries none it takes.
func (self *ComputePolicyStore) Release() *ComputePolicy {
	return self.release
}

// Verifies document and its detached signature, and takes the policy when it is newer than the newest held, once its
// state has committed. Returns the policy taken, or the newest held where the offer is that same document. Refusals:
// what the verifier refuses (ErrComputePolicyRefused), ErrComputePolicyStale for an older version,
// ErrComputePolicyConflict for the held version with other bytes, and the store's error while its file cannot be
// read or written, which takes nothing.
func (self *ComputePolicyStore) Offer(document []byte, signature []byte) (*ComputePolicy, error) {
	return self.offerWith(self.verifier, document, signature)
}

// Verifies document and signature under verifier and persists the policy, verifying them again under the same
// verifier at the store's decision time where that is later than the first check's.
func (self *ComputePolicyStore) offerWith(verifier *ComputePolicyVerifier, document []byte, signature []byte) (*ComputePolicy, error) {
	now := self.now()
	policy, err := verifier.Verify(document, signature, now)
	if err != nil {
		return nil, err
	}
	self.writeLock.Lock()
	accepted := false
	defer func() {
		self.writeLock.Unlock()
		if accepted && self.onAccepted != nil {
			self.onAccepted()
		}
	}()
	if err := self.loadWithWriteLock(); err != nil {
		// what it names still counts, in memory, which only stops more
		self.raiseHighestSeen(policy.Version)
		return nil, err
	}
	if held, err := existingComputePolicy(policy, self.snapshot().newest); held != nil || err != nil {
		return held, err
	}
	access, err := self.preparePolicyWrite()
	if err != nil {
		self.raiseHighestSeen(policy.Version)
		return nil, err
	}
	state := self.snapshot()
	decisionTime := self.clock.Now().UTC()
	if decisionTime.Before(state.clockFloor) {
		decisionTime = state.clockFloor
	}
	if now.Before(decisionTime) {
		now = decisionTime
		policy, err = verifier.Verify(document, signature, now)
		if err != nil {
			return nil, err
		}
	}
	if native, ok := self.store.(*computeAttestSidecarStore); ok {
		scoped := self.persistedState().state
		held, err := existingComputePolicy(policy, scoped.newest)
		if err != nil {
			return nil, err
		}
		if held != nil {
			if !native.scopeCurrent(access.scope, access.ownerId) {
				return nil, errDisclosurePolicySelection
			}
			// This explicit verified offer adopts the durable document at its original acceptance time.
			state.newest = policy
			state.acceptedMs = scoped.acceptedMs
			state.highestSeen = max(state.highestSeen, policy.Version)
			self.setState(state)
			return policy, nil
		}
	}
	next := state
	next.newest = policy
	next.acceptedMs = now.UnixMilli()
	next.highestSeen = max(state.highestSeen, policy.Version)
	versionKey := strconv.FormatUint(policy.Version, 10)
	testHookBarrier("attest_policy_store.commit.before", versionKey)
	if err := self.writeStateWithWriteLock(access, next, computePolicyWriteOffer); err != nil {
		self.raiseHighestSeen(policy.Version)
		return nil, err
	}
	self.setState(next)
	self.observeAcceptedDisclosure(access, policy, next.acceptedMs)
	accepted = true
	self.logIgnoredLines(policy)
	testHookBarrier("attest_policy_store.commit.after", versionKey)
	return policy, nil
}

// Resolves an offer needing no replacement of held. Repeating its bytes publishes no new acceptance.
func existingComputePolicy(candidate *ComputePolicy, held *ComputePolicy) (*ComputePolicy, error) {
	if held == nil || held.Version < candidate.Version {
		return nil, nil
	}
	if candidate.Version < held.Version {
		return nil, fmt.Errorf("%w: version %d, holding %d", ErrComputePolicyStale, candidate.Version, held.Version)
	}
	if !bytes.Equal(candidate.document, held.document) {
		return nil, fmt.Errorf("%w: version %d", ErrComputePolicyConflict, candidate.Version)
	}
	return held, nil
}

// Records that something verified named version, persisting it where it rises. The rise holds in memory even when
// the write fails, whose error is returned: a device that cannot record a newer version still does no remote work
// under an older one.
func (self *ComputePolicyStore) noteVersionSeen(version uint64) error {
	if persistedHighestSeen, _ := self.persisted(); version <= persistedHighestSeen {
		return nil
	}
	self.raiseHighestSeen(version)
	versionKey := strconv.FormatUint(version, 10)
	testHookBarrier("attest_policy_store.seen.raised", versionKey)
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	access, err := self.preparePolicyWrite()
	if err != nil {
		return err
	}
	if access.scope.keychain != nil && version <= self.persistedState().state.highestSeen {
		return nil
	}
	state := self.snapshot()
	// a commit that read the state before the rise above may have written it back without it
	state.highestSeen = max(state.highestSeen, version)
	testHookBarrier("attest_policy_store.seen.before", versionKey)
	if err := self.writeStateWithWriteLock(access, state, computePolicyWriteFloors); err != nil {
		return err
	}
	self.setState(state)
	testHookBarrier("attest_policy_store.seen.after", versionKey)
	return nil
}

// The newest policy and when this device first took it, unix milliseconds.
func (self *ComputePolicyStore) newestAccepted() (*ComputePolicy, int64) {
	self.tryLoad()
	state := self.snapshot()
	return state.newest, state.acceptedMs
}

// The time and one snapshot the gate judges by, so the policy, the version seen and the ticket it reads agree.
func (self *ComputePolicyStore) judged() (time.Time, computePolicyState) {
	self.tryLoad()
	state := self.snapshot()
	now := self.clock.Now()
	if now.Before(state.clockFloor) {
		now = state.clockFloor
	}
	return now, state
}

// The time the store and the gate judge at: the device's clock, but never earlier than the clock's floor (§5.4's
// clock rule, attest_gate.go).
func (self *ComputePolicyStore) now() time.Time {
	self.tryLoad()
	now := self.clock.Now()
	if floor := self.snapshot().clockFloor; now.Before(floor) {
		return floor
	}
	return now
}

// The newest current ticket taken, or nil. It may have lapsed since; the gate judges that.
func (self *ComputePolicyStore) heldTicket() *ComputePolicyTicket {
	self.tryLoad()
	return self.snapshot().ticket
}

// Takes ticket, verified and current, where it is newer than the one held, raising the clock's floor to its start and
// the highest version seen to what it names, in one commit; returns the ticket held after. An older one changes
// nothing. The store's error, while its file cannot be written, takes nothing but what memory holds of the version
// and the floor, which only stop more.
func (self *ComputePolicyStore) keepTicket(ticket *ComputePolicyTicket) (*ComputePolicyTicket, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	if err := self.loadWithWriteLock(); err != nil {
		self.raiseHighestSeen(ticket.PolicyVersion)
		self.raiseClockFloorInMemory(ticket.NotBefore)
		return nil, err
	}
	if held := self.snapshot().ticket; held != nil && !ticket.newerThan(held) {
		return held, nil
	}
	access, err := self.preparePolicyWrite()
	if err != nil {
		self.raiseHighestSeen(ticket.PolicyVersion)
		self.raiseClockFloorInMemory(ticket.NotBefore)
		return nil, err
	}
	state := self.snapshot()
	acceptedAt := self.clock.Now()
	if native, ok := self.store.(*computeAttestSidecarStore); ok {
		if acceptedAt.Before(state.clockFloor) {
			acceptedAt = state.clockFloor
		}
		verified, err := self.verifier.VerifyTicket(ticket.file, acceptedAt)
		if err != nil {
			return nil, err
		}
		ticket = verified
		if !ticket.Current(acceptedAt, self.settings) {
			return nil, ErrComputePolicyTicketLapsed
		}
		scoped := self.persistedState().state
		if scoped.ticket != nil && !ticket.newerThan(scoped.ticket) {
			if !bytes.Equal(scoped.ticket.file, ticket.file) {
				return nil, fmt.Errorf("%w: a newer or different freshness ticket is already stored", ErrComputePolicyRefused)
			}
			if !native.scopeCurrent(access.scope, access.ownerId) {
				return nil, errDisclosurePolicySelection
			}
			state.ticket = ticket
			state.ticketAcceptedMs = scoped.ticketAcceptedMs
			state.highestSeen = max(state.highestSeen, ticket.PolicyVersion)
			if state.clockFloor.Before(ticket.NotBefore) {
				state.clockFloor = ticket.NotBefore
			}
			self.setState(state)
			return ticket, nil
		}
	}
	next := state
	next.ticket = ticket
	next.ticketAcceptedMs = acceptedAt.UnixMilli()
	next.highestSeen = max(next.highestSeen, ticket.PolicyVersion)
	if next.clockFloor.Before(ticket.NotBefore) {
		next.clockFloor = ticket.NotBefore
	}
	startKey := strconv.FormatInt(ticket.NotBefore.UnixMilli(), 10)
	testHookBarrier("attest_policy_store.ticket.before", startKey)
	if err := self.writeStateWithWriteLock(access, next, computePolicyWriteTicket); err != nil {
		self.raiseHighestSeen(ticket.PolicyVersion)
		self.raiseClockFloorInMemory(ticket.NotBefore)
		return nil, err
	}
	self.setState(next)
	testHookBarrier("attest_policy_store.ticket.after", startKey)
	return ticket, nil
}

// Raises the clock's floor to floor, persisting it where it rises; in memory even when the write fails, whose error
// is returned.
func (self *ComputePolicyStore) raiseClockFloor(floor time.Time) error {
	if _, persistedClockFloor := self.persisted(); !persistedClockFloor.Before(floor) {
		return nil
	}
	self.raiseClockFloorInMemory(floor)
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	access, err := self.preparePolicyWrite()
	if err != nil {
		return err
	}
	if access.scope.keychain != nil && !self.persistedState().state.clockFloor.Before(floor) {
		return nil
	}
	state := self.snapshot()
	// as noteVersionSeen: a commit that read the state before the rise may have written it back without it
	if state.clockFloor.Before(floor) {
		state.clockFloor = floor
	}
	if err := self.writeStateWithWriteLock(access, state, computePolicyWriteFloors); err != nil {
		return err
	}
	self.setState(state)
	return nil
}

// Raises the clock's floor in memory alone.
func (self *ComputePolicyStore) raiseClockFloorInMemory(floor time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state.clockFloor.Before(floor) {
		self.state.clockFloor = floor
	}
}

// A copy of the state.
func (self *ComputePolicyStore) snapshot() computePolicyState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state
}

// Replaces the state with one a commit wrote, keeping the highest version seen and the clock's floor no lower than
// memory holds: those rise in memory before their writer takes writeLock, so a commit that read the state before a
// rise must not take it back. The writer of the rise writes it once it holds writeLock.
func (self *ComputePolicyStore) setState(state computePolicyState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state.highestSeen = max(state.highestSeen, self.state.highestSeen)
	if state.clockFloor.Before(self.state.clockFloor) {
		state.clockFloor = self.state.clockFloor
	}
	self.state = state
}

// The last state read from or committed to a selected file.
func (self *ComputePolicyStore) persistedState() computePolicyFileState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.fileState
}

// The durable floor checkpoint for the currently selected store.
func (self *ComputePolicyStore) persisted() (uint64, time.Time) {
	file := self.persistedState()
	if native, ok := self.store.(*computeAttestSidecarStore); ok && !native.scopeCurrent(file.scope, Id{}) {
		return 0, time.Time{}
	}
	return file.state.highestSeen, file.state.clockFloor
}

// Raises the highest version seen in memory alone.
func (self *ComputePolicyStore) raiseHighestSeen(version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.state.highestSeen = max(self.state.highestSeen, version)
}

// Reads the file where it has not been read and no other call holds the file: a reader never waits on a write.
func (self *ComputePolicyStore) tryLoad() {
	if !self.writeLock.TryLock() {
		return
	}
	defer self.writeLock.Unlock()
	if err := self.loadWithWriteLock(); err != nil && !errors.Is(err, ErrSidecarStoreLocked) {
		self.log.Warningf("[attest]the compute policy's state is unreadable: %s", err)
	}
}

// Loads the first readable state for the ordinary gate, keeping the release and every conservative floor.
func (self *ComputePolicyStore) loadWithWriteLock() error {
	if self.loaded {
		return nil
	}
	access, err := self.policyStateAccess()
	if errors.Is(err, ErrSidecarStoreAbsent) {
		self.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	return self.loadPolicyFile(access, true)
}

// Authenticates a new open keychain on a trusted lifecycle wake. Readers never invoke this path.
func (self *ComputePolicyStore) refreshDisclosureScope(ctx context.Context, scope computeAttestDisclosureScope) error {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	native, ok := self.store.(*computeAttestSidecarStore)
	if !ok || ctx.Err() != nil || native.sidecar.currentDisclosureScope() != scope {
		return nil
	}
	if native.scopeCurrent(self.persistedState().scope, scope.ownerId) {
		return nil
	}
	access, err := self.policyStateAccess()
	if err != nil {
		return err
	}
	if access.scope.networkId != scope.networkId || access.scope.keychain.instance != scope.instance ||
		access.ownerId != scope.ownerId || ctx.Err() != nil || native.sidecar.currentDisclosureScope() != scope {
		return nil
	}
	file, err := self.readStatePolicy(access)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || native.sidecar.currentDisclosureScope() != scope {
		return nil
	}
	return self.applyPolicyFile(access, file, false)
}

// Pins a write's destination and loads its actual document, ticket and floors before deciding what to commit.
func (self *ComputePolicyStore) preparePolicyWrite() (computePolicyStateAccess, error) {
	access, err := self.policyStateAccess()
	if err != nil {
		return computePolicyStateAccess{}, err
	}
	if !self.loaded || self.persistedState().scope != access.scope {
		if err := self.loadPolicyFile(access, !self.loaded); err != nil {
			return computePolicyStateAccess{}, err
		}
	}
	if access.scope.keychain != nil && self.persistedState().malformed {
		return computePolicyStateAccess{}, errComputePolicyStateMalformed
	}
	return access, nil
}

// Loads a selected file under writeLock.
func (self *ComputePolicyStore) loadPolicyFile(access computePolicyStateAccess, initializeGate bool) error {
	file, err := self.readStatePolicy(access)
	if err != nil {
		return err
	}
	return self.applyPolicyFile(access, file, initializeGate)
}

// Only ordinary gate initialization can adopt a loaded policy or ticket.
func (self *ComputePolicyStore) applyPolicyFile(access computePolicyStateAccess, file computePolicyFileState, initializeGate bool) error {
	if native, ok := self.store.(*computeAttestSidecarStore); ok && !native.scopeCurrent(access.scope, access.ownerId) {
		return errDisclosurePolicySelection
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fileState = file
	persisted := file.state
	if persisted.newest != nil {
		self.state.highestSeen = max(self.state.highestSeen, persisted.newest.Version)
		if initializeGate && (self.state.newest == nil || self.state.newest.Version < persisted.newest.Version) {
			self.state.newest = persisted.newest
			self.state.acceptedMs = persisted.acceptedMs
		}
	}
	self.state.highestSeen = max(self.state.highestSeen, persisted.highestSeen)
	if self.state.newest != nil {
		self.state.highestSeen = max(self.state.highestSeen, self.state.newest.Version)
	}
	if persisted.ticket != nil {
		self.state.highestSeen = max(self.state.highestSeen, persisted.ticket.PolicyVersion)
		if initializeGate && (self.state.ticket == nil || persisted.ticket.newerThan(self.state.ticket)) {
			self.state.ticket = persisted.ticket
			self.state.ticketAcceptedMs = persisted.ticketAcceptedMs
		}
	}
	if self.state.clockFloor.Before(persisted.clockFloor) {
		self.state.clockFloor = persisted.clockFloor
	}
	self.recheckDisclosureObservation(file, access.ownerId)
	if initializeGate {
		self.loaded = true
	}
	return nil
}

// A legacy file has no acceptance origin. A warm reopen can authenticate this enrollment's existing acceptance witness.
func (self *ComputePolicyStore) recheckDisclosureObservation(file computePolicyFileState, ownerId Id) {
	if file.scope.keychain == nil || file.malformed {
		return
	}
	previous := self.observation
	policy := file.state.newest
	if previous.accepted != nil && previous.scope.networkId == file.scope.networkId &&
		previous.scope.keychain.instance == file.scope.keychain.instance {
		if previous.ownerId != (Id{}) && previous.ownerId != ownerId {
			return
		}
		if policy != nil && previous.acceptedMs == file.state.acceptedMs && bytes.Equal(previous.accepted.document, policy.document) &&
			bytes.Equal(previous.accepted.signature, policy.signature) {
			previous.scope = file.scope
			self.observation = previous
		}
		return
	}
	if policy == nil || (self.release != nil && policy.Version <= self.release.Version) {
		observation := computeDisclosureObservation{scope: file.scope}
		if self.release != nil {
			observation.version = self.release.Version
		}
		self.observation = observation
	}
}

// Opens the ordinary policy state through its selected storage and records native sealed provenance when it has one.
func (self *ComputePolicyStore) policyStateAccess() (computePolicyStateAccess, error) {
	if native, ok := self.store.(*computeAttestSidecarStore); ok {
		return native.policyStateAccess()
	}
	return computePolicyStateAccess{
		open:   func() (io.ReadCloser, error) { return self.store.Open(computePolicyStateName) },
		create: func() (SidecarStoreWriter, error) { return self.store.Create(computePolicyStateName) },
	}, nil
}

// Reads the selected sealed state and reverifies its policy and ticket at their recorded acceptance times.
func (self *ComputePolicyStore) readStatePolicy(access computePolicyStateAccess) (computePolicyFileState, error) {
	result := computePolicyFileState{scope: access.scope}
	data, err := computePolicyReadStoreFile(access.open, self.settings.StateMaxByteCount)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return result, nil
	}
	if err != nil {
		return computePolicyFileState{}, err
	}
	file, err := decodeComputePolicyStateFile(data)
	if err != nil {
		self.log.Errorf("[attest]the compute policy's state does not decode, and is dropped: %s", err)
		result.malformed = true
		return result, nil
	}
	if file.Document != nil {
		result.state.newest, err = self.verifier.Verify(file.Document, file.Signature, time.UnixMilli(file.AcceptedMs))
		if err != nil {
			self.log.Errorf("[attest]the compute policy held is refused by this build, and is dropped: %s", err)
			result.state.newest = nil
		} else {
			result.state.acceptedMs = file.AcceptedMs
		}
	}
	if file.Ticket != nil {
		result.state.ticket, err = self.verifier.VerifyTicket(file.Ticket, time.UnixMilli(file.TicketAcceptedMs))
		if err != nil {
			self.log.Errorf("[attest]the freshness ticket held is refused by this build, and is dropped: %s", err)
			result.state.ticket = nil
		} else {
			result.state.ticketAcceptedMs = file.TicketAcceptedMs
		}
	}
	result.state.highestSeen = file.HighestSeen
	if 0 < file.ClockFloorMs {
		result.state.clockFloor = time.UnixMilli(file.ClockFloorMs).UTC()
	}
	return result, nil
}

// Writes the pinned file. A scoped write preserves its own policy and ticket unless that verified content was taken here.
func (self *ComputePolicyStore) writeStateWithWriteLock(access computePolicyStateAccess, state computePolicyState, kind computePolicyWriteKind) error {
	if access.scope.keychain != nil {
		prior := self.persistedState().state
		if kind != computePolicyWriteOffer {
			state.newest, state.acceptedMs = prior.newest, prior.acceptedMs
		}
		if kind != computePolicyWriteTicket {
			state.ticket, state.ticketAcceptedMs = prior.ticket, prior.ticketAcceptedMs
		}
		state.highestSeen = max(state.highestSeen, prior.highestSeen)
		if state.clockFloor.Before(prior.clockFloor) {
			state.clockFloor = prior.clockFloor
		}
	}
	file := &computePolicyStateFile{Format: computePolicyStateFormat, HighestSeen: state.highestSeen}
	if state.newest != nil {
		file.Document = state.newest.document
		file.Signature = state.newest.signature
		file.AcceptedMs = state.acceptedMs
	}
	if state.ticket != nil {
		file.Ticket = state.ticket.file
		file.TicketAcceptedMs = state.ticketAcceptedMs
	}
	if !state.clockFloor.IsZero() {
		file.ClockFloorMs = state.clockFloor.UnixMilli()
	}
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	if err := computePolicyWriteStoreFile(access.create, data); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fileState = computePolicyFileState{scope: access.scope, state: state}
	return nil
}

// The state file's content, exactly one document of this format, or an error.
func decodeComputePolicyStateFile(data []byte) (*computePolicyStateFile, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	file := &computePolicyStateFile{}
	if err := decoder.Decode(file); err != nil {
		return nil, errors.New("not a state file")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("bytes after the state")
	}
	if file.Format != computePolicyStateFormat || (file.Document == nil) != (file.Signature == nil) {
		return nil, errors.New("not this format's state")
	}
	return file, nil
}

// The whole policy file, read to its end under the byte cap so every chunk is authenticated.
func computePolicyReadStoreFile(open func() (io.ReadCloser, error), maxByteCount int) ([]byte, error) {
	reader, err := open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(maxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < len(data) {
		return nil, fmt.Errorf("%s is larger than %d bytes", computePolicyStateName, maxByteCount)
	}
	return data, nil
}

// Replaces the policy file with data, durably, whole or not at all.
func computePolicyWriteStoreFile(create func() (SidecarStoreWriter, error), data []byte) error {
	writer, err := create()
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
