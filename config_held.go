// What a held log still learns (DESIGN-COMPUTE §16.6's hold; owner decision 1247). A release that meets a base it cannot
// read, one turning on a feature it lacks or whose policy holds a word it does not know, applies nothing from there: the
// rights it holds stay as they were at the entry before, until it is updated. Rights that the network took away since must
// not stay with them, so the reader reads on past that base for the removals of people and devices alone:
//
//	a statement  a MemberRevoke or a SidecarRevoke, or the AuthorityProposal and the cosigns that complete one, judged by
//	             its own rule on what this reader knows. Every other statement moves the position and nothing else
//	a tick       the ephemeral devices it reaps, and a proposal of the two types it activates
//	a base       a person or a device that its rows no longer hold, or hold as revoked or parked, where a config writer this
//	             reader knows signed it. A removal that no longer stands among the entries, or whose signer joined after the
//	             hold, arrives here
//
// Only rights go: nothing past the hold admits, grants or restores anything here, and a removal that was reversed since
// stays until the update. An entry this reader can't judge, for its signer joined past the hold, is passed.
//
// What it gives is the log's own state without the removed people and devices (ConfigState.judged), at the log's own
// position, which does not move: a pin past the hold would claim that this reader judged entries it cannot read. So a
// reader that skips an equal position asks configRemovedThrough beside it. What was signed at the log's position is
// judged by the state as it stood there (StateAt), as everywhere.
//
// The hold and the removals are kept with the log (configClientDocument.Held). A restart answers both before its first
// read, and lets them go once the log itself stood at the newest position the held reader read, which only a release that
// can read the held base reaches.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person or a device that lost its rights past the hold: exactly one of the two ids. Kept with the log.
type configHeldRemoval struct {
	MemberId  *Id `json:"member_id,omitempty"`
	SidecarId *Id `json:"sidecar_id,omitempty"`
	// the entry that removed it, and api's time for it
	N      uint64 `json:"n"`
	TimeMs int64  `json:"time_ms,omitempty"`
	// a device's: why, and whether a compromise parked it rather than revoked it
	Reason bridge.SidecarRevokeReason `json:"reason,omitempty"`
	Parked bool                       `json:"parked,omitempty"`
}

// A hold as its log keeps it. Never changed once stored: the follower stores another.
type configHeld struct {
	fork *ConfigForkError
	// the newest entry read past the hold, the held base's own before any
	through      uint64
	throughChain [sha256.Size]byte
	removals     []configHeldRemoval
	// the log's own state without the removed, nil while nobody was
	state *ConfigState
}

// The walk past a hold, for the follower alone. Its state holds the log's rows without the removed, at the entry it read
// last.
type configHeldWalk struct {
	state *ConfigState
	// the newest base read, which the next one never rolls back
	header *bridge.ProjectionHeader
	// api served a second log past the hold: the walk ended, and the log keeps what it learned before
	ended bool
}

// One entry past the hold that removed somebody.
type configHeldStep struct {
	kept     *configKeptEntry
	removals []configHeldRemoval
}

// state without the removed people and devices; nil where nobody was removed.
func configStateWithout(state *ConfigState, removals []configHeldRemoval) *ConfigState {
	if len(removals) == 0 {
		return nil
	}
	next := &configStateBuilder{state: configCopyState(state)}
	next.state.judged, next.state.removedThrough = state, removals[len(removals)-1].N
	for _, removal := range removals {
		configApplyHeldRemoval(next, removal)
	}
	return next.finish()
}

// Takes one removed person or device from next.
func configApplyHeldRemoval(next *configStateBuilder, removal configHeldRemoval) {
	if removal.MemberId != nil {
		next.deleteMember(*removal.MemberId)
		return
	}
	if removal.SidecarId == nil {
		return
	}
	row := next.sidecarForWrite(*removal.SidecarId)
	if row == nil {
		return
	}
	if removal.Parked {
		if row.GetRevokedAt() == 0 && row.GetParkedAt() == 0 {
			row.ParkedAt = removal.N
			configDropForwardingKey(next, *removal.SidecarId, removal.N)
		}
		return
	}
	configRevokeRow(row, removal.N, removal.Reason)
	configEndForwarding(next, *removal.SidecarId, removal.N)
}

// The entry past its position that newly removed somebody from the state view is, 0 for none: what a reader that takes one
// view for each position compares beside it.
func configRemovedThrough(view any) uint64 {
	if state, ok := view.(*ConfigState); ok && state != nil && state.judged != nil {
		return state.removedThrough
	}
	return 0
}

// The same of an authority, whose Pin does not move as people and devices are removed past a hold.
func authorityRemovedThrough(authority SidecarAuthority) uint64 {
	if held, ok := authority.(*ConfigAuthority); ok {
		return configRemovedThrough(held.client.State())
	}
	return 0
}

// Who lost their rights between two states of the walk, people first, each in id order.
func configHeldRemovals(before *ConfigState, after *ConfigState) []configHeldRemoval {
	removals := []configHeldRemoval{}
	for _, memberId := range slices.SortedFunc(maps.Keys(before.members), Id.Cmp) {
		if after.members[memberId] == nil {
			removals = append(removals, configHeldRemoval{MemberId: &memberId, N: after.n, TimeMs: after.timeMs})
		}
	}
	for _, sidecarId := range slices.SortedFunc(maps.Keys(before.sidecars), Id.Cmp) {
		row, next := before.sidecars[sidecarId], after.sidecars[sidecarId]
		switch {
		case row == next || row.GetRevokedAt() != 0:
		case next.GetRevokedAt() != 0:
			removals = append(removals, configHeldRemoval{SidecarId: &sidecarId, N: after.n, TimeMs: after.timeMs, Reason: next.GetRevokeReason()})
		case row.GetParkedAt() == 0 && next.GetParkedAt() != 0:
			removals = append(removals, configHeldRemoval{SidecarId: &sidecarId, N: after.n, TimeMs: after.timeMs, Parked: true})
		}
	}
	return removals
}

// The hold this log was kept with, until the log itself stood where the walk past it had read to; nil for none. Fork
// answers it, so nothing acts on the log before.
func (self *ConfigLog) keptHold() *ConfigForkError {
	if held := self.held.Load(); held != nil {
		return held.fork
	}
	return nil
}

// Stores the log's next own state, and what a hold it was kept with takes from it. For the log's applying goroutine.
func (self *ConfigLog) storeState(next *ConfigState) {
	self.state.Store(next)
	if held := self.held.Load(); held != nil {
		self.adoptHeld(held)
	}
}

// Takes over the hold held, from the file or from the log this one replaces, unless this log stands past all it read.
// For the log's applying goroutine.
func (self *ConfigLog) adoptHeld(held *configHeld) {
	state := self.state.Load()
	if held == nil || held.through <= state.n && self.stopped() == nil {
		self.held.Store(nil)
		return
	}
	next := *held
	next.state = configStateWithout(state, held.removals)
	self.held.Store(&next)
}

// The fork at the newest position the walk past a hold read, where the log now shows another entry there; nil for none.
func (self *ConfigLog) heldFork(entry *bridge.AuthEntry, chain [sha256.Size]byte, entryBytes []byte) *ConfigForkError {
	held := self.held.Load()
	if held == nil || entry.GetN() != held.through || chain == held.throughChain {
		return nil
	}
	return &ConfigForkError{N: entry.GetN(), LocalChain: held.throughChain, HasLocalChain: true, RemoteChain: chain,
		Entry: bytes.Clone(entryBytes), Reason: "a second entry at a position this reader read past a hold"}
}

// Starts the walk past fork, a hold of this log's or one its restart met, from the log's own state and what was removed
// before. False where the log holds no hold or its walk ended. For the follower.
func (self *ConfigLog) startHeld(fork *ConfigForkError) bool {
	held := self.held.Load()
	if held == nil || held.fork != fork {
		next := &configHeld{fork: fork, through: fork.N, throughChain: fork.RemoteChain}
		if held != nil {
			next.removals, next.state = held.removals, held.state
			if fork.N < held.through {
				next.through, next.throughChain = held.through, held.throughChain
			}
		}
		self.held.Store(next)
		held = next
	}
	if self.walk == nil {
		state := self.state.Load()
		walked := &configStateBuilder{state: configCopyState(state)}
		for _, removal := range held.removals {
			configApplyHeldRemoval(walked, removal)
		}
		// the walk's positions go on in arrays of its own
		walked.state.chains = slices.Clip(walked.state.chains)
		walked.state.ring = slices.Clip(walked.state.ring)
		walked.state.removedThrough = state.n
		self.walk = &configHeldWalk{state: walked.finish(), header: state.Base()}
	}
	return !self.walk.ended
}

// The position the walk past the hold reads on after. For the follower, once startHeld began it.
func (self *ConfigLog) heldPosition() uint64 {
	return self.walk.state.n
}

// Reads one page past the hold and answers the entries that removed somebody, oldest first. A page that starts past the
// walk's next position, as one does past api's retention point, is walked from there: its bases say who is gone. An error
// is a base's rows that api did not serve, which the next follow asks for again, or a ConfigRunError for a second log,
// which ends the walk. For the follower.
func (self *ConfigLog) walkHeld(page *ConfigProjection, rowsSource ConfigRowsSource) ([]*configHeldStep, error) {
	walk := self.walk
	steps := []*configHeldStep{}
	first := walk.state
	defer func() {
		if walk.state != first {
			self.keepWalk(steps)
		}
	}()
	refuse := func(runError *ConfigRunError) ([]*configHeldStep, error) {
		walk.ended = true
		self.log.Errorf("[config]%s the entries past the hold end at %d: %s", self.networkId, runError.N, runError.Reason)
		return steps, runError
	}
	var previousN uint64
	var previousChain [sha256.Size]byte
	for i := range page.entryCount() {
		entry, entryBytes, err := page.entryAt(i)
		if err != nil {
			return steps, err
		}
		chain, runError := self.checkRunEntry(entry, i, previousN, previousChain)
		if runError != nil {
			return refuse(runError)
		}
		n := entry.GetN()
		previousN, previousChain = n, chain
		if n <= walk.state.n {
			if local, ok := walk.state.chainAt(n); ok && local != chain {
				return refuse(&ConfigRunError{N: n, LocalChain: local, HasLocalChain: true, RemoteChain: chain,
					Reason: "a second A_n at a position this reader read"})
			}
			continue
		}
		if walk.state.n+1 < n {
			walk.skipTo(n-1, [sha256.Size]byte(entry.GetPrevChain()))
		} else if !bytes.Equal(entry.GetPrevChain(), walk.state.chain[:]) {
			return refuse(&ConfigRunError{N: walk.state.n, LocalChain: walk.state.chain, HasLocalChain: true,
				RemoteChain: [sha256.Size]byte(entry.GetPrevChain()), Reason: "prev_chain is not this reader's A_{n-1}"})
		}
		if held := self.held.Load(); n == held.through && chain != held.throughChain {
			return refuse(&ConfigRunError{N: n, LocalChain: held.throughChain, HasLocalChain: true, RemoteChain: chain,
				Reason: "a second A_n at the newest position this reader read before"})
		}
		kept := &configKeptEntry{n: n, chain: chain, entry: entry, entryBytes: entryBytes}
		before := walk.state
		if err := self.walkEntry(walk, kept, rowsSource); err != nil {
			return steps, err
		}
		if removals := configHeldRemovals(before, walk.state); len(removals) != 0 {
			steps = append(steps, &configHeldStep{kept: kept, removals: removals})
			self.log.Infof("[config]%s entry %d past the hold removes %d people and devices", self.networkId, n, len(removals))
		}
	}
	return steps, nil
}

// Moves the walk to a position it did not read, where api no longer serves the entries between.
func (self *configHeldWalk) skipTo(n uint64, chain [sha256.Size]byte) {
	state := configCopyState(self.state)
	state.n, state.chain, state.removedThrough = n, chain, n
	state.chains, state.chainsFrom = [][sha256.Size]byte{chain}, n
	self.state = state
}

// Keeps what the walk learned: its position, and the removed with the state that no longer holds them.
func (self *ConfigLog) keepWalk(steps []*configHeldStep) {
	held := *self.held.Load()
	if held.through < self.walk.state.n {
		held.through, held.throughChain = self.walk.state.n, self.walk.state.chain
	}
	if len(steps) != 0 {
		for _, step := range steps {
			held.removals = append(slices.Clip(held.removals), step.removals...)
		}
		held.state = configStateWithout(self.state.Load(), held.removals)
	}
	self.held.Store(&held)
}

// Moves the walk over one entry, taking from its state whom the entry removes.
func (self *ConfigLog) walkEntry(walk *configHeldWalk, kept *configKeptEntry, rowsSource ConfigRowsSource) error {
	next := newConfigStateBuilder(walk.state, kept.n, kept.chain, kept.entry.GetTimeMs())
	next.state.removedThrough = kept.n
	applied := false
	var err error
	switch kept.entry.GetKind() {
	case bridge.AuthEntryKindBase:
		applied, err = self.walkBase(walk, next, kept, rowsSource)
		if err != nil {
			return err
		}
	case bridge.AuthEntryKindStatement:
		applied = self.walkStatement(walk.state, next, kept)
	case bridge.AuthEntryKindTick:
		applied = self.walkTick(walk.state, next, kept)
	}
	if !applied {
		// a rule that failed part way leaves nothing behind
		next = newConfigStateBuilder(walk.state, kept.n, kept.chain, kept.entry.GetTimeMs())
		next.state.removedThrough = kept.n
	}
	walk.state = next.finish()
	return nil
}

// Whether a statement of the type removes a person or a device.
func configRemovesSubject(signedType bridge.SignedType) bool {
	return signedType == bridge.SignedType_SIGNED_MEMBER_REVOKE || signedType == bridge.SignedType_SIGNED_SIDECAR_REVOKE
}

// A statement past the hold: applied where it removes a person or a device, or proposes or completes such a removal, and
// its own rule takes it on what this reader knows.
func (self *ConfigLog) walkStatement(state *ConfigState, next *configStateBuilder, kept *configKeptEntry) bool {
	signed := &bridge.Signed{}
	if proto.Unmarshal(kept.entry.GetBody(), signed) != nil {
		return false
	}
	switch signedType := bridge.SignedType(signed.GetType()); signedType {
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
	default:
		if !configRemovesSubject(signedType) {
			return false
		}
	}
	// no retention point: the bases past the hold that set one were not applied here
	statement, err := self.judgeStatement(state, kept.entry, 0)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[config]%s entry %d past the hold is passed: %v", self.networkId, kept.n, err)
		}
		return false
	}
	acts := statement
	if statement.completes != nil {
		acts = statement.completes
	} else if statement.proposed != nil {
		acts = statement.proposed
	}
	if !configRemovesSubject(acts.signedType) || configApplyStatement(next, statement, false) != nil {
		return false
	}
	next.addRing(kept.n, statement.id)
	kept.statement = statement
	return true
}

// A tick past the hold: the ephemeral devices it reaps among those this reader knows, and the removals it activates.
func (self *ConfigLog) walkTick(state *ConfigState, next *configStateBuilder, kept *configKeptEntry) bool {
	tick := &bridge.ApiTick{}
	if proto.Unmarshal(kept.entry.GetBody(), tick) != nil {
		return false
	}
	known := &bridge.ApiTick{}
	for _, reapedBytes := range tick.GetReapedSidecarIds() {
		if sidecarId, err := IdFromBytes(reapedBytes); err == nil && state.sidecars[sidecarId].GetEphemeral() {
			known.ReapedSidecarIds = append(known.ReapedSidecarIds, reapedBytes)
		}
	}
	activations := []configActivation{}
	for _, proposalId := range tick.GetActivatedProposalIds() {
		statement, err := state.checkActivation(proposalId, kept.n, kept.entry.GetTimeMs(), self.settings.recovery())
		if err != nil || !configRemovesSubject(statement.signedType) {
			continue
		}
		activations = append(activations, configActivation{proposalId: [sha256.Size]byte(proposalId), statement: statement})
	}
	return configApplyTick(next, known, activations) == nil
}

// A base past the hold: what its rows no longer hold goes. False for one this reader can't tell the signer of, or whose
// signature, rows or fold do not hold, which removes nobody. Its head stays unread: this release cannot read it.
func (self *ConfigLog) walkBase(walk *configHeldWalk, next *configStateBuilder, kept *configKeptEntry, rowsSource ConfigRowsSource) (bool, error) {
	signed, header, err := configParseBase(kept.entry)
	if err != nil {
		return false, nil
	}
	signerId, err := configBaseSigner(signed)
	if err != nil || !walk.state.IsConfigWriter(signerId) {
		return false, nil
	}
	rowsBytes, err := rowsSource.Rows(self.networkId, header.GetRowsSha256())
	if err != nil {
		return false, err
	}
	rowsSha256 := sha256.Sum256(rowsBytes)
	if _, err := bridge.VerifyBaseKeylessDigest(kept.entry, walk.state.IdentityKey(signerId), rowsSha256[:], int64(len(rowsBytes)), walk.header); err != nil {
		self.log.Warningf("[config]%s base %d past the hold is passed: %v", self.networkId, kept.n, err)
		return false, nil
	}
	rows := &bridge.ProjectionRows{}
	if proto.Unmarshal(rowsBytes, rows) != nil {
		return false, nil
	}
	admitted, err := self.admittedAt(header.GetFoldedThrough())
	if err != nil {
		self.log.Warningf("[config]%s base %d past the hold removes nobody: %v", self.networkId, kept.n, err)
		return false, nil
	}
	members := map[Id]bool{}
	for _, row := range rows.GetMembers() {
		if memberId, err := IdFromBytes(row.GetMemberId()); err == nil {
			members[memberId] = true
		}
	}
	for _, memberId := range slices.SortedFunc(maps.Keys(walk.state.members), Id.Cmp) {
		// one admitted past the fold is not in the rows yet, the tail admits it
		if members[memberId] || admitted.members[memberId] == nil {
			continue
		}
		revoke := &configStatement{signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE, body: &bridge.MemberRevoke{MemberId: memberId.Bytes()}, n: kept.n}
		if err := configApplyMemberRevoke(next, revoke); err != nil {
			return false, nil
		}
	}
	sidecars := map[Id]*bridge.SidecarRow{}
	for _, row := range rows.GetSidecars() {
		if sidecarId, err := IdFromBytes(row.GetSidecarId()); err == nil {
			sidecars[sidecarId] = row
		}
	}
	for _, sidecarId := range slices.SortedFunc(maps.Keys(walk.state.sidecars), Id.Cmp) {
		row, held := sidecars[sidecarId], next.sidecar(sidecarId)
		if held.GetRevokedAt() != 0 || header.GetFoldedThrough() < held.GetAdmittedAt() {
			continue
		}
		switch {
		case row == nil:
			configApplyHeldRemoval(next, configHeldRemoval{SidecarId: &sidecarId, N: kept.n, Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED})
		case row.GetRevokedAt() != 0:
			configApplyHeldRemoval(next, configHeldRemoval{SidecarId: &sidecarId, N: kept.n, Reason: row.GetRevokeReason()})
		case row.GetParkedAt() != 0:
			configApplyHeldRemoval(next, configHeldRemoval{SidecarId: &sidecarId, N: kept.n, Parked: true})
		}
	}
	walk.header = header
	return true, nil
}

// This log's own state where a base past the hold folds through: its newest one where the fold passes it. An error where
// the log no longer retains the state, which says nothing about who joined since.
func (self *ConfigLog) admittedAt(foldedThrough uint64) (*ConfigState, error) {
	state := self.state.Load()
	if state.n <= foldedThrough {
		return state, nil
	}
	chain, ok := state.chainAt(foldedThrough)
	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrConfigPinNotRetained, foldedThrough)
	}
	return state.StateAt(&bridge.AuthPin{Version: foldedThrough, Chain: chain[:]})
}

// The time api gave an entry past the hold that removed somebody, false for any other position.
func (self *ConfigLog) heldEntryTimeMs(n uint64) (int64, bool) {
	held := self.held.Load()
	if held == nil {
		return 0, false
	}
	for _, removal := range held.removals {
		if removal.N == n {
			return removal.TimeMs, true
		}
	}
	return 0, false
}

// The entry as AddEntryCallback reports it: what it removed, and nothing else it may have done.
func (self *configHeldStep) authorityEntry() *SidecarAuthorityEntry {
	kept := self.kept
	entry := &SidecarAuthorityEntry{Pin: &bridge.AuthPin{Version: kept.n, Chain: bytes.Clone(kept.chain[:])}, TimeMs: kept.entry.GetTimeMs(),
		Kind: kept.entry.GetKind(), Applied: true, PastHold: true, Effects: self.effects()}
	if kept.statement != nil {
		signed := &bridge.Signed{}
		if proto.Unmarshal(kept.entry.GetBody(), signed) == nil {
			entry.Signed = signed
		}
		entry.Signers = append(entry.Signers, kept.statement.signers...)
	}
	return entry
}

// What a step's removals are as statements, for whoever acts on a removal: a statement's own, and for a base's or a tick's
// one for each person and device it took.
func (self *configHeldStep) effects() []*SidecarAuthorityEffect {
	if statement := self.kept.statement; statement != nil {
		if statement.completes != nil {
			statement = statement.completes
		}
		return []*SidecarAuthorityEffect{configAuthorityEffect(statement)}
	}
	return configHeldEffects(self.removals)
}

// Removals as the statements that would make them.
func configHeldEffects(removals []configHeldRemoval) []*SidecarAuthorityEffect {
	effects := []*SidecarAuthorityEffect{}
	for _, removal := range removals {
		var signedType bridge.SignedType
		var body proto.Message
		switch {
		case removal.MemberId != nil:
			signedType, body = bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{MemberId: removal.MemberId.Bytes()}
		case removal.SidecarId != nil:
			signedType, body = bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{SidecarId: removal.SidecarId.Bytes(), Reason: removal.Reason}
		default:
			continue
		}
		bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
		if err != nil {
			continue
		}
		effects = append(effects, &SidecarAuthorityEffect{Type: signedType, Body: bodyBytes})
	}
	return effects
}

// What authlog/ keeps of a hold (configHeld).
type configHeldRecord struct {
	N        uint64 `json:"n"`
	Chain    []byte `json:"chain"`
	Features uint32 `json:"features,omitempty"`
	// whether it was a word of the policy, not a feature
	Word         bool                 `json:"word,omitempty"`
	Reason       []byte               `json:"reason"`
	Through      uint64               `json:"through"`
	ThroughChain []byte               `json:"through_chain"`
	Removals     []*configHeldRemoval `json:"removals,omitempty"`
}

// The hold this log keeps, as the file holds it; nil for none.
func (self *ConfigLog) heldRecord() *configHeldRecord {
	held := self.held.Load()
	if held == nil {
		return nil
	}
	reason := []byte(held.fork.Reason)
	record := &configHeldRecord{N: held.fork.N, Chain: bytes.Clone(held.fork.RemoteChain[:]), Features: uint32(held.fork.UpgradeRequired),
		Word: held.fork.UnknownWord, Reason: reason[:min(len(reason), configRefusedReasonMaxByteCount)],
		Through: held.through, ThroughChain: bytes.Clone(held.throughChain[:])}
	for _, removal := range held.removals {
		record.Removals = append(record.Removals, &removal)
	}
	return record
}

// The hold a record holds, refusing one that is none.
func (self *configHeldRecord) held() (*configHeld, error) {
	if len(self.Chain) != sha256.Size || len(self.ThroughChain) != sha256.Size || self.N == 0 || self.Through < self.N ||
		(self.Features == 0 && !self.Word) {
		return nil, errors.New("not a hold")
	}
	held := &configHeld{
		fork: &ConfigForkError{N: self.N, RemoteChain: [sha256.Size]byte(self.Chain), Reason: string(self.Reason),
			UpgradeRequired: AuthFeature(self.Features), UnknownWord: self.Word},
		through:      self.Through,
		throughChain: [sha256.Size]byte(self.ThroughChain),
	}
	for _, removal := range self.Removals {
		if removal == nil || (removal.MemberId == nil) == (removal.SidecarId == nil) || removal.N == 0 {
			return nil, errors.New("not a removal")
		}
		held.removals = append(held.removals, *removal)
	}
	return held, nil
}
