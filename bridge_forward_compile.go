// The Forwarder's transient compile (BRIDGE-M8-05; DESIGN-DETAILS 4.2.4, 4.2.5's Compile, 12.7): tier 2. It captures
// the newest stored entry, and then
//
//	0 admission  the estimate against the cap and the heap ceiling; refused or deferred raises its alarm and keeps the
//	             state
//	1 judge      a rows-only ConfigLog restored from the store at the base before its newest, its tail re-applied by
//	             that base's tail_verdicts, then the entries after it through ApplyRun, CompileApplyRunCount at a time,
//	             the newest base among them: the code api and the gates judge by, with a BridgeBodyJudge over the
//	             generations the store holds. Its window then reaches back to that previous base, as a long-running
//	             member's does (config_state_at.go), so a GroupForm, a GenRotate or a delivery pinned between the two
//	             bases is judged here as it is there (§10.9's judged rows). Where the store lacks that base's rows or
//	             its tail, where the estimate with its rows is not admitted and the newest base's alone is, or where it
//	             does not restore, the log is restored at the newest base, as a new device's is, judging nothing
//	             pinned before it
//	2 keys       the generations a sealed body names and the store lacks, by DelegationWrap (bridge_forward_keys.go)
//	3 head       the head the base names, from the store or its reader, held to the base: the anchored genesis, the
//	             rows' settings equal to its ServiceSettings, and the rows' has_document equal to whether it holds a
//	             policy. A reader that anchors reads it at the state at the base, the compile having started there:
//	             descent, and each push's signature under an identity key that state admits (QD-814). A read that
//	             lacked a generation's key has the next compile list gkm for it, wanted as the read failed and not at
//	             the retry's interval, but where this compile had asked already. A head that is not the base's is
//	             head_alarm (fork), raised once while the base's retries meet it (bridge_forward.go's conditions). The
//	             Forwarder does not re-compile rows from it: a full reader's check, the app's sidecar role's
//	4 compile    NewAclState and CompileBridgeState for its sidecar, over the bindings it holds
//	5 hand       the sink's SetState with the log run from the base through the captured pin
//	6 release    the compile's record kept, the store trimmed to the base's retention point or the previous base's
//	             tail, whichever is first, and to both bases' rows, so the next compile restores at the previous base,
//	             every reference dropped, and on the mobile classes the memory returned to the OS
//
// An error at any step changes nothing: the sink is called only with a whole state, and a compile refused, deferred or
// failed leaves the state in force and nothing pending (QD-621). A failed or deferred compile is wanted again after
// CompileRetryInterval, doubling to CompileRetryMaxInterval. A generation that arrived in step 2 left its bodies
// unjudged in this compile's judge, and a binding the compile waited for is fetched after it, off its memory: each
// wants one more compile. At most BindingFetchMaxCount are, each compile going on from where the last one's fetch
// stopped, so one that waits for more, api holding none for the first, still comes to them all. A fetch ends at the first
// read that does not reach api, as the rest would wait for their timeouts too. One whose fetch api did not answer, or that
// no fetch has asked for yet, is read between compiles, below.
//
// Between compiles run reads the held bindings again (DESIGN-DETAILS 12.2.4's current row, as a daemon's component does
// in bridge_component.go and bridge_refused_client.go), off any compile's memory, each verified under the identity key
// the held one was, the key a judged state admitted for its sidecar. A binding carries that key and is held to its hash,
// which the state's row names, so none waits for a source of the key itself:
//
//	refresh   BindingRefreshInterval after api last answered for it, a time the store keeps over a restart
//	refused   at once, once the device role refused what a client the peer has replaced would explain (ReadBindingAgain)
//	no answer read again after the wait a failed compile has, CompileRetryInterval doubling to CompileRetryMaxInterval;
//	          so is a peer's first binding, which the last compile waited for and api did not answer its fetch
//	not asked a binding the last compile waited for past the BindingFetchMaxCount of its fetch, at the loop's next turns,
//	          as many a turn, once: api's answer that it holds none leaves it to a refusal or a later compile's fetch
//	changed   wants a compile, whose state has the new client: the same binding again wants none, and one that does not
//	          verify leaves the held one as it is
//
// Their waits are the loop's own, which stop while the device sleeps, so none wakes a phone: one that came due then is
// read at the device's next wake (CheckClock). After a restart the bindings are in the store alone, for want of a judged
// state to verify them under: the first that is to be read again wants one compile, which loads them. So does the start
// itself where the compile's record tells that a binding the state in force lacks had no answer yet; that compile asks
// for it, and a read without an answer waits from there as any does.
//
// The judge holds the rows decoded and the head's files whole for the compile's life, which is what the admission
// estimate counts. Reading both from the sealed store a row at a time is the review phase's storage-backed compile
// (QD-641).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The compiled record's format: a reader refuses a higher one rather than misread it.
const forwarderCompiledFormat = 1

// The newest compile the sink took, as the store keeps it across restarts: what the signer signs by once the sink
// shows its state in force, the next estimate's state term, and D-BRIDGE-16's previous block.
type forwarderCompiled struct {
	Format     int    `json:"format"`
	PinVersion uint64 `json:"pin_version"`
	PinChain   []byte `json:"pin_chain"`
	Digest     []byte `json:"digest"`
	// Every sidecar the state names in a link, ascending.
	LinkTargets []Id `json:"link_targets"`
	// Every link the state has over a share of another network. The shares' signers are in no record: a compile reads
	// them from its head, so after a restart a state with one of these is compiled again first.
	ShareLinks     []BridgeCompiledShareLink `json:"share_links,omitempty"`
	StateByteCount int64                     `json:"state_byte_count"`
	// The block in force, a marshalled BridgeBlock, empty for none.
	Block []byte `json:"block,omitempty"`
	// The Signed record Block came from, which the next compile keeps unjudged from a head carrying it (QD-1205); empty
	// for none, and in a record written before it, so that compile judges the head's record.
	BlockRecord []byte `json:"block_record,omitempty"`
	// The sidecar's forwarding Delegation live at the state, empty for none.
	ForwardDelegationId []byte `json:"forward_delegation_id,omitempty"`
	// The Community paired reach answers used by this compile.
	CommunityPairedDigest []byte `json:"community_paired_digest,omitempty"`
	// The private names' zones used by this compile (BridgeNameZones.digest), empty for none.
	NameZonesDigest []byte `json:"name_zones_digest,omitempty"`
	// Whether the state lacks a binding api has not answered for, which a restart asks for with a compile of its own.
	BindingsUnanswered bool `json:"bindings_unanswered,omitempty"`
}

// The stored compile record, nil for none.
func (self *forwarderRecords) compiled() (*forwarderCompiled, error) {
	data, err := self.read(forwarderCompiledName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	compiled := &forwarderCompiled{}
	if err := json.Unmarshal(data, compiled); err != nil {
		return nil, err
	}
	if compiled.Format != forwarderCompiledFormat {
		return nil, fmt.Errorf("a compile record of format %d", compiled.Format)
	}
	return compiled, nil
}

// How one compile ended.
type forwarderCompileOutcome int

const (
	// The sink took the state, or dropped it for one it already holds at or above.
	forwarderCompileHanded forwarderCompileOutcome = iota + 1
	// Nothing to compile from: no entry stored, or the sink is legacy or forked.
	forwarderCompileIdle
	// The cap refused it: never on this device at this size.
	forwarderCompileRefused
	// The heap ceiling deferred it, or a step failed: wanted again after the retry interval.
	forwarderCompileRetry
)

// Runs one compile and schedules what follows it, from the reading taken before its outcome could be seen: a retry
// waits from the failure, not from the compile's start, and a clock moved by whoever saw the failure counted or the
// state handed cannot date it past the move (wantCompileAt). On run's goroutine.
func (self *Forwarder) compileNow() {
	self.compileWanted = false
	self.compileLastAt = self.clock.Now()
	self.compileOutcomeAt = time.Time{}
	outcome, again := self.compile()
	// an outcome nothing showed, the context's end or nothing to compile, is dated now
	self.markCompileOutcome()
	outcomeAt := self.compileOutcomeAt
	if self.settings.FreeMemoryAfterCompile {
		debug.FreeOSMemory()
	}
	switch outcome {
	case forwarderCompileRetry:
		if self.ctx.Err() != nil {
			return
		}
		if again {
			// what arrived during the compile is compiled at once, and the wait it left is retried from there
			self.wantCompileAt(outcomeAt)
			return
		}
		self.compileWanted = true
		self.compileWantedAt = outcomeAt
		self.compileRetryAt = outcomeAt.Add(self.settings.CompileRetryTimeout(self.compileRetryCount))
		self.compileRetryCount += 1
		return
	case forwarderCompileHanded:
		self.compileRetryCount = 0
		self.compileRetryAt = time.Time{}
	}
	if again {
		self.wantCompileAt(outcomeAt)
	}
}

// Reads the clock for what follows this compile, once, just before its outcome is first shown: its failure counted,
// its admission refused or deferred, state_unverified, or its alarms and the state handed. Alarms a compile raises on
// its way, config_key_waiting or head_alarm, stand for conditions rather than its outcome, and come before it. On run's
// goroutine.
func (self *Forwarder) markCompileOutcome() {
	if self.compileOutcomeAt.IsZero() {
		self.compileOutcomeAt = self.clock.Now()
	}
}

// One compile (the file's comment): its outcome, and whether one more is wanted for what arrived during it.
func (self *Forwarder) compile() (forwarderCompileOutcome, bool) {
	decision := self.readDecision()
	if decision.State == BridgeSinkLegacy || decision.Fork {
		// no anchor to compile for, or a fork the app's sidecar role reported: no compile runs until a witness clears it
		return forwarderCompileIdle, false
	}
	from, through, err := self.records.logRange()
	if err != nil || through == 0 {
		if err != nil {
			self.followWanted = true
		}
		return forwarderCompileIdle, false
	}
	stored, err := self.records.entries(from, through)
	if err != nil {
		return self.compileFailed(through, err), false
	}

	// the newest base among the stored entries and the one before it, and what the admission rule reads of them
	baseIndex, previousIndex := -1, -1
	var baseHeader, previousHeader *bridge.ProjectionHeader
	size := ForwarderCompileSize{}
	for i, entryBytes := range stored {
		size.TailByteCount += int64(len(entryBytes))
		entry := &bridge.AuthEntry{}
		if proto.Unmarshal(entryBytes, entry) != nil || entry.GetKind() != bridge.AuthEntryKindBase {
			continue
		}
		if _, header, err := configParseBase(entry); err == nil {
			previousIndex, previousHeader = baseIndex, baseHeader
			baseIndex, baseHeader = i, header
		}
	}
	if baseHeader != nil {
		size.RowsByteCount = int64(baseHeader.GetRowsByteCount())
		size.HeadByteCount = self.records.headByteCount(baseHeader.GetConfigVersion(), baseHeader.GetConfigHeadSha256())
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.compiled != nil {
			size.StateByteCount = self.compiled.StateByteCount
		}
	}()
	// the judge restores at the previous base where the store holds what that takes and the estimate with its rows is
	// admitted, else at the newest (step 1)
	sizes := []ForwarderCompileSize{size}
	if previousHeader != nil && self.records.restorableAt(from, from+uint64(previousIndex), previousHeader) {
		deep := size
		deep.RowsByteCount += int64(previousHeader.GetRowsByteCount())
		sizes = []ForwarderCompileSize{deep, size}
	} else {
		previousIndex = -1
	}
	chosen, outcome := self.admit(through, sizes...)
	if chosen < 0 {
		return outcome, false
	}
	if chosen != 0 {
		previousIndex = -1
	}
	size = sizes[chosen]

	// 1 judge
	signedGenesis, err := self.records.read(forwarderGenesisName)
	if err != nil {
		// a store with entries and no genesis starts again from the anchor
		if resetErr := self.records.resetLog(); resetErr == nil {
			self.followWanted = true
		}
		return self.compileFailed(through, fmt.Errorf("the stored genesis: %w", err)), false
	}
	held, err := self.loadGenerations()
	if err != nil {
		return self.compileFailed(through, err), false
	}
	repoKeyAt := func(generation uint64) *EvsRepoKey {
		if opened := held[generation]; opened != nil {
			return opened.key
		}
		return nil
	}
	logSettings := DefaultConfigLogSettings()
	if self.settings.ConfigLog != nil {
		copied := *self.settings.ConfigLog
		logSettings = &copied
	}
	if logSettings.Log == nil {
		logSettings.Log = self.log
	}
	// the keys the rows name by hash (§6.9's keys row), kept across its compiles (logSigningKeys), api asked again this
	// compile for any it did not answer the forwarder's own store before
	if logSettings.SigningKeys == nil {
		self.keyFetcher.forget()
	}
	logSettings.SigningKeys = self.logSigningKeys()
	// the head's rows are taken, never checked against a fold (4.2.1): no ReadHead
	logSettings.BridgeBodyJudge = &BridgeBodyJudge{RepoKeyAt: repoKeyAt, Settings: self.settings.Ledger}
	rowsSource := ConfigRowsOnlySource(func(networkId Id, rowsSha256 []byte) ([]byte, error) {
		reader, err := self.records.openRows(rowsSha256)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		return io.ReadAll(reader)
	})
	testHookBarrier("bridge_forward.compile.judge", self.args.NetworkId.String())
	log, anchor, err := self.judge(logSettings, signedGenesis, stored, baseIndex, previousIndex, rowsSource, decision.Pin)
	if err != nil {
		self.markCompileOutcome()
		var runError *ConfigRunError
		if forwarderRefusedBase(err) {
			// the stored log is api's own and stays: api would serve the same base again, perhaps with nothing before it
		} else if errors.Is(err, ErrConfigFork) || errors.Is(err, ErrConfigEntryMalformed) || errors.Is(err, ErrConfigRowsUnavailable) || errors.As(err, &runError) {
			// what the store holds is no log this network's rule table accepts: it starts again from api's retention
			// point, and the posture keeps what it has verified
			if resetErr := self.records.resetLog(); resetErr == nil {
				self.followWanted = true
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.tip = nil
				}()
			}
		}
		self.raiseAlarm(BridgeAlarm{Reason: SidecarBridgeAlarmStateUnverified, N: through, Detail: "the stored log did not judge: the state in force stands"})
		return self.compileFailed(through, err), false
	}
	state := log.State()
	pin := state.Pin()
	if self.ctx.Err() != nil {
		return forwarderCompileRetry, false
	}

	// 2 keys
	headKeysAsked := self.headKeysWanted
	wanted := slices.Clone(self.wantedGenerations)
	for _, statement := range state.Bridge().Statements() {
		if verdict := statement.Approval; verdict != nil && verdict.Kind == BridgeBodyUnopened && !slices.Contains(wanted, verdict.Generation) {
			wanted = append(wanted, verdict.Generation)
		}
	}
	opened, err := self.openGenerations(self.ctx, state, held, wanted)
	if err != nil {
		// gkm unreachable: the generations held still compile, and the retry asks again
		self.log.Warningf("[forward]%s the config's generations did not read at %d: %v", self.args.NetworkId, pin.GetVersion(), err)
	}
	keysWait := err != nil || 0 < len(self.keyWaits)
	if self.ctx.Err() != nil {
		return forwarderCompileRetry, false
	}

	// 3 head
	var head *ConfigHead
	if base := state.Base(); base != nil {
		if head, err = self.compileHead(state, base, anchor); err != nil {
			// a generation only the head names, as each save after a device's removal seals to one, is no failure to wait
			// out: the next compile lists it. One that asked for it already and still lacks it waits as any retry
			return self.compileFailed(through, err), 0 < opened || self.headKeysWanted && !headKeysAsked
		}
		self.signingHead.Store(head)
		if size.HeadByteCount == 0 {
			// a head read for the first time is counted now that its size is known, from what it keeps of each file
			size.HeadByteCount = forwarderHeadByteCount(head)
			if chosen, outcome := self.admit(through, size); chosen < 0 {
				return outcome, false
			}
		}
	}
	if self.ctx.Err() != nil {
		return forwarderCompileRetry, false
	}

	// 4 compile
	if !self.bindingsLoaded {
		self.bindingsLoaded = true
		if err := self.bindings.Load(forwarderBindingStore{ForwarderStore: self.args.Store}, self.args.NetworkId, state.IdentityKeyMatches); err != nil {
			self.log.Warningf("[forward]%s the binding cache did not load: %v", self.args.NetworkId, err)
		}
	}
	var aclLocal *AclLocalPolicy
	if head != nil && head.HasFile(ConfigHeadPolicyPath) {
		if input, err := NewAclCompileInput(head, ConfigCompileRowsOf(state)); errors.Is(err, ErrConfigHeadUnavailable) {
			// a file kept on disk that did not read (owner decision 815) is no policy that fails: the compile is retried
			return self.compileFailed(through, err), 0 < opened
		} else if err != nil {
			self.log.Warningf("[forward]%s the head's local policy did not read, ports stay closed for its rules: %v", self.args.NetworkId, err)
		} else if aclLocal, err = CompileAclLocal(input); errors.Is(err, ErrConfigHeadUnavailable) {
			return self.compileFailed(through, err), 0 < opened
		} else if err != nil {
			self.log.Warningf("[forward]%s the head's local policy did not compile, ports stay closed for its rules: %v", self.args.NetworkId, err)
		}
	}
	view, err := NewBridgeConfigView(state, head, aclLocal, repoKeyAt, self.settings.Ledger)
	if err != nil {
		return self.compileFailed(through, err), 0 < opened
	}
	local := &BridgeCompileLocal{
		SidecarId:        self.args.SidecarId,
		DedicatedHarness: bridgeSupportsDedicatedHarness(self.args.Sink),
		Bindings:         self.bindings.Snapshot(),
		Settings:         self.settings.Compile,
	}
	nameZones := self.NameZones()
	if nameZones != nil {
		local.NameZones, local.PublishedNames = nameZones.Zones, nameZones.PublishedNames
	}
	pairedDigest, err := self.args.Community.compileLocal(local, state)
	if err != nil {
		return self.compileFailed(through, err), 0 < opened
	}
	var previous *forwarderCompiled
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		previous = self.compiled
	}()
	if previous != nil && 0 < len(previous.Block) {
		block := &bridge.BridgeBlock{}
		if proto.Unmarshal(previous.Block, block) == nil {
			local.PreviousBlock, local.PreviousBlockRecord = block, previous.BlockRecord
		}
	}
	testHookBarrier("bridge_forward.compile.state", self.args.NetworkId.String())
	compiled, err := CompileBridgeState(view, local, self.settings.Ledger)
	self.markCompileOutcome()
	if compiled != nil {
		self.raiseCompileAlarms(compiled.Alarms)
	}
	if err != nil {
		return self.compileFailed(through, err), 0 < opened
	}
	stateBytes, err := forwarderMarshal(compiled.State)
	if err != nil {
		return self.compileFailed(through, err), 0 < opened
	}

	// 5 hand: the run from the newest base through the captured pin, or with no base yet from the store's first entry
	run := &BridgeStateLog{Entries: stored[max(baseIndex, 0):], OpenRows: self.records.openRows}
	if self.ctx.Err() != nil {
		return forwarderCompileRetry, false
	}
	testHookBarrier("bridge_forward.compile.hand", self.args.NetworkId.String())
	if err := self.args.Sink.SetState(compiled.State, run); err != nil {
		self.readDecision()
		return self.compileFailed(through, fmt.Errorf("the device role refused the state: %w", err)), 0 < opened
	}
	after := self.readDecision()
	self.noteServedAnchor()

	// 6 release: the record, then what the store no longer needs. A kill before the record leaves a state in force the
	// Forwarder signs for only after its next compile.
	self.keepBindingWaits(state, compiled.Waits)
	record := &forwarderCompiled{
		Format:                forwarderCompiledFormat,
		PinVersion:            pin.GetVersion(),
		PinChain:              bytes.Clone(pin.GetChain()),
		Digest:                compiled.Digest[:],
		LinkTargets:           slices.Clone(compiled.LinkTargets),
		ShareLinks:            slices.Clone(compiled.ShareLinks),
		StateByteCount:        int64(len(stateBytes)),
		CommunityPairedDigest: pairedDigest,
		NameZonesDigest:       nameZones.digest(),
		BindingsUnanswered:    self.bindingWaitUnanswered(),
	}
	if compiled.Block != nil {
		record.Block, _ = forwarderMarshal(compiled.Block)
		record.BlockRecord = bytes.Clone(compiled.BlockRecord)
	}
	if delegationId, _, ok := state.ForwardingKey(self.args.SidecarId); ok {
		record.ForwardDelegationId = delegationId
	}
	// the sink dropped the state when it holds a newer one: the newer one's compile is the record
	taken := after.StatePin.GetVersion() == pin.GetVersion() && bytes.Equal(after.StatePin.GetChain(), pin.GetChain())
	if taken {
		recordBytes, err := json.Marshal(record)
		if err == nil {
			testHookBarrier("bridge_forward.compile.record", self.args.NetworkId.String())
			err = self.records.write(forwarderCompiledName, recordBytes)
		}
		if err != nil {
			self.log.Warningf("[forward]%s the compile's record was not kept: %v", self.args.NetworkId, err)
		}
	}
	self.wantedGenerations = self.wantedGenerations[:0]
	for _, wait := range compiled.Waits {
		if wait.Kind == BridgeCompileWaitGeneration {
			self.wantedGenerations = append(self.wantedGenerations, wait.Generation)
		}
	}
	bindingWants := self.nextBindingWants()
	changedShareIds := []Id{}
	if taken {
		// before the record shows the state in force, by which the signer signs
		changedShareIds = self.shares.setHead(head)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if taken {
			self.compiled = record
		}
		self.waits = slices.Clone(compiled.Waits)
		self.compileCount += 1
	}()
	self.resignShares(changedShareIds)
	self.clearAlarm(SidecarBridgeAlarmStateUnverified)
	self.trimStore(state, baseHeader)

	// what arrived during the compile, off its memory
	log, anchor, state, view, compiled, stored, held = nil, nil, nil, nil, nil, nil, nil
	if self.settings.FreeMemoryAfterCompile {
		debug.FreeOSMemory()
	}
	if taken && self.args.Compiled != nil {
		self.args.Compiled(self.Status())
	}
	again := 0 < opened
	bindingsAt := self.clock.Now()
	// up to the first that does not reach api, as after a restart before the network is up: the rest, each of which would
	// hold the loop, and the app's Witness and SetNameZones with it, for FetchTimeout, are read at the retry
	changed, unanswered := self.fetchBindings(bindingWants, bindingsAt, true)
	if changed {
		again = true
	}
	if 0 < len(unanswered) && !self.bindingsRetryAt.After(bindingsAt) {
		// a wait that already runs is kept, so compiles that follow each other do not put the read off
		self.retryBindingsAfter(bindingsAt)
	}
	self.recordBindingWaits()
	if keysWait {
		// a generation still waits for its wrap: the retry asks late and compiles what it then opens
		return forwarderCompileRetry, again
	}
	return forwarderCompileHanded, again
}

// The admission rule for a compile (DESIGN-DETAILS 4.2.4) of the first of sizes it admits, read against one reading of
// the heap: that size's index, or -1 and the outcome the last size, the least, meets, with its alarm. Either way the
// state in force stands.
func (self *Forwarder) admit(through uint64, sizes ...ForwarderCompileSize) (int, forwarderCompileOutcome) {
	heapInUse := self.heapInUse()
	chosen, size, admission := -1, ForwarderCompileSize{}, ForwarderCompileAdmission(0)
	for index, candidate := range sizes {
		size, admission = candidate, self.settings.CompileAdmission(candidate, heapInUse)
		if admission == ForwarderCompileAdmitted {
			chosen = index
			break
		}
	}
	if admission != ForwarderCompileAdmitted {
		self.markCompileOutcome()
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.admission = admission
		if admission != ForwarderCompileAdmitted {
			self.compileRefused += 1
		}
	}()
	now := self.clock.Now()
	switch admission {
	case ForwarderCompileAdmitted:
		self.deferredSince = time.Time{}
		self.clearAlarm(SidecarBridgeAlarm(ForwarderAlarmCompileOverBudget))
		self.clearAlarm(SidecarBridgeAlarm(ForwarderAlarmCompileDeferred))
		return chosen, 0
	case ForwarderCompileOverBudget:
		self.deferredSince = time.Time{}
		self.raiseAlarm(BridgeAlarm{
			Reason: SidecarBridgeAlarm(ForwarderAlarmCompileOverBudget),
			N:      through,
			Detail: fmt.Sprintf("a compile estimated at %d bytes is past this device's %d: the state in force stands", self.settings.CompileEstimate(size), self.settings.CompileMemoryMaxByteCount),
		})
		return -1, forwarderCompileRefused
	default:
		if self.deferredSince.IsZero() {
			self.deferredSince = now
		}
		if self.settings.CompileDeferredAlarmTimeout <= now.Sub(self.deferredSince) {
			self.raiseAlarm(BridgeAlarm{
				Reason: SidecarBridgeAlarm(ForwarderAlarmCompileDeferred),
				N:      through,
				Detail: fmt.Sprintf("the heap ceiling has deferred a compile for %s: the state in force stands", now.Sub(self.deferredSince)),
			})
		}
		return -1, forwarderCompileRetry
	}
}

// Step 1: the rows-only log at the base before the newest among the stored entries, previousIndex, with every entry
// after it applied in runs, the newest base, baseIndex, among them, so the log's window reaches back to the previous
// base as a long-running member's does; or at the newest base where previousIndex is -1 or the log does not restore
// there, with every entry after it applied. Held to floor, the sink's pin, with the state at the newest base, the
// anchor its head is read at; nil with no base stored, when the log starts at the genesis, which the entries must reach
// back to. The log's history keeps the anchor's state within its window, so holding it costs nothing more.
func (self *Forwarder) judge(settings *ConfigLogSettings, signedGenesis []byte, stored [][]byte, baseIndex int, previousIndex int, rowsSource ConfigRowsSource, floor *bridge.AuthPin) (*ConfigLog, *ConfigState, error) {
	apply := func(log *ConfigLog, entries [][]byte) error {
		for 0 < len(entries) {
			run := entries[:min(len(entries), self.settings.CompileApplyRunCount)]
			if _, err := log.ApplyRun(run, rowsSource); err != nil {
				return err
			}
			entries = entries[len(run):]
		}
		return nil
	}
	var log *ConfigLog
	var anchor *ConfigState
	var err error
	if 0 <= previousIndex && previousIndex < baseIndex {
		// the previous base, then on through the newest, which moves the window's start to the previous base
		retained := &ConfigRetained{SignedGenesis: signedGenesis, Entries: stored[:previousIndex+1]}
		log, err = RestoreConfigLogRowsOnly(settings, retained, rowsSource, nil)
		if err == nil {
			err = apply(log, stored[previousIndex+1:baseIndex+1])
		}
		if err == nil {
			if fork := log.Fork(); fork != nil {
				err = fork
			}
		}
		if forwarderRefusedBase(err) {
			// a start at the refused base would believe what this reader just refused
			return nil, nil, err
		}
		if err != nil {
			// a store whose previous base does not restore is judged from its newest, as a new device judges it
			self.log.Warningf("[forward]%s the log did not restore at its previous base, so the compile judges from its newest: %v", self.args.NetworkId, err)
			log = nil
		} else {
			anchor = log.State()
		}
	}
	switch {
	case log != nil:
	case baseIndex < 0:
		if log, err = NewConfigLogRowsOnly(settings, signedGenesis); err != nil {
			return nil, nil, err
		}
	default:
		retained := &ConfigRetained{SignedGenesis: signedGenesis, Entries: stored[:baseIndex+1]}
		if log, err = RestoreConfigLogRowsOnly(settings, retained, rowsSource, nil); err != nil {
			return nil, nil, err
		}
		anchor = log.State()
	}
	if err := apply(log, stored[baseIndex+1:]); err != nil {
		return nil, nil, err
	}
	if fork := log.Fork(); fork != nil {
		return nil, nil, fork
	}
	if uint64(len(stored)) != 0 && log.Pin().GetVersion() == 0 {
		return nil, nil, fmt.Errorf("%w: the stored entries do not reach back to the genesis and hold no base", ErrConfigEntryMalformed)
	}
	if err := log.checkFloor(floor); err != nil {
		return nil, nil, err
	}
	return log, anchor, nil
}

// Whether err is the log's refusal of a base, not another log.
func forwarderRefusedBase(err error) bool {
	fork := &ConfigForkError{}
	return errors.As(err, &fork) && fork.RefusedBase
}

// Step 3: the head the base names, from the store or its reader, held to the base (the file's comment), and kept. A
// reader that anchors reads it at anchor, the state at the base. A head that cannot be read now is an error the compile
// retries, which lists gkm first where the read lacked a generation's key; one that is not the base's is head_alarm,
// raised once for the base while its retries meet it, and ended once a head of the compile's base holds to it.
func (self *Forwarder) compileHead(state *ConfigState, base *bridge.ProjectionHeader, anchor *ConfigState) (*ConfigHead, error) {
	name := forwarderHeadName(base.GetConfigVersion(), base.GetConfigHeadSha256())
	// another head than the base's: a condition of this base's alone, so one an older base raised has ended
	mismatched := func() {
		self.endHeadConditions(forwarderConditionHead, func(standing string) bool { return standing == name })
		self.raiseHeadAlarm(name, SidecarHeadAlarmFork, state.Pin(), state.Pin())
	}
	var head *ConfigHead
	stored := false
	if data, err := self.records.read(name); err == nil {
		if files, err := forwarderDecodeHead(data); err == nil {
			if head, err = NewConfigHead(files); err == nil {
				stored = true
			}
		}
		if !stored {
			// a record that no longer reads is read again from its reader
			head = nil
			if err := self.args.Store.Remove(name); err != nil {
				return nil, err
			}
		}
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	revision := self.args.Community.replayRevision()
	rejectReplay := func(err error) error {
		if stored || self.args.Community == nil {
			return err
		}
		source := ForwarderCommunityBase{Version: base.GetConfigVersion()}
		if len(base.GetConfigHeadSha256()) != len(source.Chain) {
			return err
		}
		copy(source.Chain[:], base.GetConfigHeadSha256())
		return errors.Join(err, self.args.Community.rejectRecording(source, revision))
	}
	if head == nil {
		if self.args.Heads == nil {
			return nil, fmt.Errorf("%w: no head reader", ErrConfigHeadUnavailable)
		}
		ctx, cancel := context.WithTimeout(self.ctx, self.settings.FetchTimeout)
		defer cancel()
		testHookBarrier("bridge_forward.compile.head", self.args.NetworkId.String())
		var read *ConfigHead
		var err error
		if anchorHeads, ok := self.args.Heads.(ConfigHeadAnchorReader); ok && anchor != nil {
			read, err = anchorHeads.ReadConfigHeadAtAnchor(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256(), anchor)
		} else {
			read, err = self.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		}
		if err != nil {
			if errors.Is(err, ErrGkmKeyMissing) {
				// a push of the head sealed under a generation the store does not hold, one no body named
				self.headKeysWanted = true
			}
			if errors.Is(err, ErrConfigHeadMismatch) {
				// the reader was served a head that is not the one the base names
				mismatched()
			}
			return nil, err
		}
		if read == nil {
			return nil, fmt.Errorf("%w: the reader answered none", ErrConfigHeadUnavailable)
		}
		head = read
	}
	if err := self.checkHead(state, head); err != nil {
		if errors.Is(err, ErrConfigHeadUnavailable) {
			// a file the reader keeps on disk did not read (owner decision 815): no head of another base, so retried
			return nil, rejectReplay(err)
		}
		if stored {
			_ = self.args.Store.Remove(name)
		}
		mismatched()
		return nil, rejectReplay(err)
	}
	self.endHeadConditions(forwarderConditionHead, nil)
	if !stored {
		// the Forwarder's record of the head holds its files whole, as its compile does (4.2.4's estimate), but for its
		// signing keys, which its key store keeps (keepHeadKeys)
		files, err := self.keepHeadKeys(head)
		if err != nil {
			return nil, rejectReplay(err)
		}
		if err := self.records.write(name, forwarderEncodeHead(files)); err != nil {
			return nil, err
		}
		if err := self.records.trimHeads(self.settings.HeadCacheCount); err != nil {
			self.log.Warningf("[forward]%s older heads were not dropped: %v", self.args.NetworkId, err)
		}
		// the compile and the key store's look-ups go on with the head as recorded, its keys in the key store, as a
		// compile of a stored head does: the reader's keys/ files are let go here rather than held through the
		// compile and past it as signingHead
		if head, err = forwarderHeadWithoutKeys(head); err != nil {
			return nil, err
		}
	}
	return head, nil
}

// head without its keys/<hex hash> files, every other file shared with it and read from nothing.
func forwarderHeadWithoutKeys(head *ConfigHead) (*ConfigHead, error) {
	files := make(map[string]*configHeadFile, len(head.files))
	for path, file := range head.files {
		if _, isKey := configHeadSigningKeyHash(path); !isKey {
			files[path] = file
		}
	}
	return newConfigHead(files, head)
}

// The head's files the Forwarder records, read whole, after moving its keys/<hex hash> files one at a time to its key
// store, which keeps them on disk and at most ForwarderSettings.SigningKeys' MemoryKeyCount in memory (D-TEAM-44): a
// 1,984-byte key a device makes the keys most of a team's head, 9.9 MB at 3,000 devices, which no compile holds in
// memory. A key the store holds already is not written again, and a file that is no key of its name is kept nowhere,
// as a look-up refuses it. An error is a read's, ErrConfigHeadUnavailable for a file kept on disk, or the store's.
//
// The keys are made durable together (QD-1837): each record is swapped in whole at its Commit but written through the
// store's batch (ForwarderBatchStore), and one sync of the store follows the last, before the caller commits the head
// record that leaves them out, so the head is never durable before its keys and a head of 1,667 new keys costs one
// drive flush, not 3,334. The sync runs even when every key was held: a recording a kill or a failed sync cut between
// its keys and their sync left keys that read but may not be durable. A power cut there may tear a key's record
// instead, which then does not read; the head's own bytes replace it here, as the head is read again to be recorded.
//
// Each file is read as the head holds it, not copied (fileBytes): the record's encoding and the key store's write copy
// what they keep, and a key the store writes to disk is not put in its memory (keepBatched), so a head of 1,667 keys
// passes through one key at a time rather than settling in memory.
func (self *Forwarder) keepHeadKeys(head *ConfigHead) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, path := range head.Paths() {
		keyHash, isKey := configHeadSigningKeyHash(path)
		if !isKey {
			data, err := head.fileBytes(path)
			if err != nil {
				return nil, err
			}
			files[path] = data
			continue
		}
		held, err := self.signingKeys.holds(keyHash)
		if err == nil && held {
			continue
		}
		if err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[forward]%s a kept signing key did not read and is written again: %v", self.args.NetworkId, err)
		}
		data, err := head.fileBytes(path)
		if err != nil {
			return nil, err
		}
		if !signingKeyHashes(data, keyHash) {
			continue
		}
		if err := self.signingKeys.keepBatched(keyHash, data); err != nil {
			return nil, err
		}
	}
	testHookBarrier("bridge_forward.compile.head_keys", self.args.NetworkId.String())
	if err := forwarderSyncBatch(self.args.Store); err != nil {
		return nil, err
	}
	return files, nil
}

// The bytes of the head a compile holds, its record's files (keepHeadKeys), reading nothing.
func forwarderHeadByteCount(head *ConfigHead) int64 {
	byteCount := int64(0)
	for _, path := range head.Paths() {
		if _, isKey := configHeadSigningKeyHash(path); isKey {
			continue
		}
		size, _ := head.fileSize(path)
		byteCount += size
	}
	return byteCount
}

// Whether head is the one the judged state's base rows came from, as far as a rows-only reader checks (4.2.5's step
// 3): the anchored genesis, the rows' settings equal to its ServiceSettings, and the rows' has_document equal to
// whether it holds a policy.
func (self *Forwarder) checkHead(state *ConfigState, head *ConfigHead) error {
	_, signedGenesis := head.Genesis()
	if chain := bridge.GenesisChain(signedGenesis); !bytes.Equal(chain[:], self.args.Pending.GetGenesisSha256()) {
		return fmt.Errorf("%w: the head holds another genesis than the anchor's", ErrConfigHeadMismatch)
	}
	settings, _, err := head.ServiceSettings()
	if errors.Is(err, ErrConfigHeadUnavailable) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: the head's ServiceSettings: %w", ErrConfigHeadMismatch, err)
	}
	if !proto.Equal(state.Settings(), ConfigProjectionSettings(settings)) {
		return fmt.Errorf("%w: the rows' settings are not the head's", ErrConfigHeadMismatch)
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	if acl.HasDocument() != head.HasFile(ConfigHeadPolicyPath) {
		return fmt.Errorf("%w: the rows' has_document is not the head's", ErrConfigHeadMismatch)
	}
	return nil
}

// Counts a compile that did not finish, and says to try it again.
func (self *Forwarder) compileFailed(through uint64, err error) forwarderCompileOutcome {
	self.markCompileOutcome()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.compileErrors += 1
	}()
	if self.ctx.Err() == nil {
		self.log.Warningf("[forward]%s the compile at %d did not run: %v", self.args.NetworkId, through, err)
	}
	return forwarderCompileRetry
}

// Raises each alarm a compile's state found that the last one did not.
func (self *Forwarder) raiseCompileAlarms(alarms []BridgeAlarm) {
	for _, alarm := range alarms {
		if !slices.Contains(self.raisedCompileAlarms, alarm) {
			self.emitAlarm(alarm)
		}
	}
	for _, raised := range self.raisedCompileAlarms {
		if !slices.ContainsFunc(alarms, func(alarm BridgeAlarm) bool { return alarm.Reason == raised.Reason }) {
			self.clearAlarm(raised.Reason)
		}
	}
	self.raisedCompileAlarms = slices.Clone(alarms)
}

// After a compile the sink took: drops the entries before the judged state's retention point or before the previous
// base's tail, whichever is first, and the rows of every base before the previous one, which later stored bases still
// name theirs; so nothing a later compile restores from, at the newest base or at the one before it (step 1).
func (self *Forwarder) trimStore(state *ConfigState, baseHeader *bridge.ProjectionHeader) {
	if baseHeader == nil || state.Base() == nil {
		return
	}
	point := state.RetentionPoint()
	keptRows := [][]byte{state.Base().GetRowsSha256()}
	if previous := state.previousBase; previous != nil {
		point = min(point, forwarderTailFrom(previous.n, previous.header))
		keptRows = append(keptRows, previous.header.GetRowsSha256())
	}
	if 0 < point {
		if err := self.records.dropEntriesBefore(point); err != nil {
			self.log.Warningf("[forward]%s entries before %d were not dropped: %v", self.args.NetworkId, point, err)
		}
	}
	if err := self.records.keepRows(keptRows); err != nil {
		self.log.Warningf("[forward]%s older rows were not dropped: %v", self.args.NetworkId, err)
	}
}

// A binding to read, with the hash of the identity key a judged state admits for its sidecar, or a share's alias pinned
// for a host of networkId, which the key the binding carries must have (ConfigState.IdentityKeyMatches' rule; D-TEAM-44).
type forwarderBindingWant struct {
	networkId       Id
	sidecarId       Id
	identityKeyHash [bridge.SigningKeyHashSize]byte
}

// The Forwarder's store as the binding cache writes to it: a SidecarStore with no directories, which keeps the cache's
// one file under forwarderBindingsName.
type forwarderBindingStore struct {
	ForwarderStore
}

// Reads the forwarding store's file for name.
func (self forwarderBindingStore) Open(name string) (io.ReadCloser, error) {
	return self.ForwarderStore.Open(forwarderBindingName(name))
}

// Writes the forwarding store's file for name.
func (self forwarderBindingStore) Create(name string) (SidecarStoreWriter, error) {
	return self.ForwarderStore.Create(forwarderBindingName(name))
}

// The forwarding store's own name for the binding cache; any other name as it is.
func forwarderBindingName(name string) string {
	if name == bridgeBindingCacheName {
		return forwarderBindingsName
	}
	return name
}

// None: the binding cache keeps one file.
func (self forwarderBindingStore) Directory(name string, class string) (SidecarStore, error) {
	return nil, fmt.Errorf("%w: a forwarding store has no directories", ErrSidecarStoreName)
}

// A binding a compile waited for and no read has brought, with the hash of the identity key its judged state admits for
// the sidecar, or a share's alias pinned for a host of networkId. The key store finds the key: at 1,984 bytes a peer it
// does not stay in memory between compiles.
type forwarderBindingWait struct {
	networkId       Id
	sidecarId       Id
	identityKeyHash [bridge.SigningKeyHashSize]byte
	// api has not answered for it, no read having asked yet or the last one having got no answer, so it is read with no
	// refusal (readBindingsAgain). An answer that there is none clears it: the peer's first refusal or a later compile's
	// fetch asks again.
	unanswered bool
}

// Keeps every binding a compile waits for, by sidecar_id, in place of the last compile's, whose answers of none stand,
// so a refusal of any of them, or no answer from api yet, has it read with no compile (bindingWant). A network of 1,000
// devices none of whose bindings are held waits for about 1,000, so only the hash of each key is taken. On run's
// goroutine.
func (self *Forwarder) keepBindingWaits(state *ConfigState, waits []BridgeCompileWait) {
	answered := map[Id]bool{}
	for _, wait := range self.bindingWaits {
		answered[wait.sidecarId] = !wait.unanswered
	}
	self.bindingWaits = nil
	if self.args.Binding == nil || self.settings.BindingFetchMaxCount == 0 {
		return
	}
	for _, wait := range waits {
		networkId, identityKeyHash, known := self.args.NetworkId, [bridge.SigningKeyHashSize]byte{}, false
		switch wait.Kind {
		case BridgeCompileWaitBinding:
			identityKeyHash, known = state.IdentityKeyHash(wait.SidecarId)
		case BridgeCompileWaitShareBinding:
			// a share link's host, a sidecar of the sharing network, under the key the alias pinned (QD-077)
			networkId, identityKeyHash, known = wait.NetworkId, bridge.SigningKeyHash([]byte(wait.IdentityPublicKey)), true
		}
		if known {
			self.bindingWaits = append(self.bindingWaits, forwarderBindingWait{
				networkId: networkId, sidecarId: wait.SidecarId, identityKeyHash: identityKeyHash, unanswered: !answered[wait.SidecarId],
			})
		}
	}
	slices.SortFunc(self.bindingWaits, func(a forwarderBindingWait, b forwarderBindingWait) int { return a.sidecarId.Cmp(b.sidecarId) })
}

// The bindings this compile's fetch asks for: BindingFetchMaxCount of those it waits for at most, from the one after the
// last the compile before asked for, round to the first again. On run's goroutine.
func (self *Forwarder) nextBindingWants() []forwarderBindingWant {
	from := max(0, slices.IndexFunc(self.bindingWaits, func(wait forwarderBindingWait) bool { return 0 < wait.sidecarId.Cmp(self.bindingsFetchedId) }))
	wants := []forwarderBindingWant{}
	for i := range min(len(self.bindingWaits), self.settings.BindingFetchMaxCount) {
		wait := self.bindingWaits[(from+i)%len(self.bindingWaits)]
		self.bindingsFetchedId = wait.sidecarId
		wants = append(wants, forwarderBindingWant{networkId: wait.networkId, sidecarId: wait.sidecarId, identityKeyHash: wait.identityKeyHash})
	}
	return wants
}

// Has the compile's record tell a restart whether api has still not answered for a binding the state lacks (start). It is
// written only where that changed, and a write that failed is tried again after the next reads. On run's goroutine.
func (self *Forwarder) recordBindingWaits() {
	unanswered := self.bindingWaitUnanswered()
	record := func() *forwarderCompiled {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.compiled == nil || self.compiled.BindingsUnanswered == unanswered {
			return nil
		}
		record := *self.compiled
		record.BindingsUnanswered = unanswered
		return &record
	}()
	if record == nil {
		return
	}
	recordBytes, err := json.Marshal(record)
	if err == nil {
		err = self.records.write(forwarderCompiledName, recordBytes)
	}
	if err != nil {
		self.log.Warningf("[forward]%s the compile's record was not kept: %v", self.args.NetworkId, err)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.compiled = record
}

// The store a compile's log keeps the keys its entries carry in, and finds them in by hash: the one the ConfigLog
// settings name, else the forwarder's own.
func (self *Forwarder) logSigningKeys() *SigningKeyStore {
	if self.settings.ConfigLog != nil && self.settings.ConfigLog.SigningKeys != nil {
		return self.settings.ConfigLog.SigningKeys
	}
	return self.signingKeys
}

// What a read of sidecarId's binding is verified under, off a compile: the hash of the identity key the last compile
// waited for it with, else of the held binding's, which a judged state admitted. The key itself is looked up nowhere, so
// a peer whose key no source answers for between compiles is read as any other. False for a sidecar the last compile
// neither held a binding of nor waited for. On run's goroutine.
func (self *Forwarder) bindingWant(sidecarId Id) (forwarderBindingWant, bool) {
	index := slices.IndexFunc(self.bindingWaits, func(wait forwarderBindingWait) bool { return wait.sidecarId == sidecarId })
	if index != -1 {
		return forwarderBindingWant{networkId: self.bindingWaits[index].networkId, sidecarId: sidecarId, identityKeyHash: self.bindingWaits[index].identityKeyHash}, true
	}
	if held := self.bindings.Current(sidecarId); held != nil {
		return forwarderBindingWant{networkId: held.NetworkId, sidecarId: sidecarId, identityKeyHash: bridge.SigningKeyHash(held.IdentityPublicKey)}, true
	}
	return forwarderBindingWant{}, false
}

// Takes the peers ReadBindingAgain named since the last turn. One that did not wait already is read at once, whatever
// wait an earlier read without an answer left. On run's goroutine.
func (self *Forwarder) takeRefusedPeers() {
	refusedPeers := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		refusedPeers := self.refusedPeers
		self.refusedPeers = nil
		return refusedPeers
	}()
	for _, sidecarId := range refusedPeers {
		if len(self.bindingsWanted) < self.settings.RefusedClientMaxCount && !slices.Contains(self.bindingsWanted, sidecarId) {
			self.bindingsWanted = append(self.bindingsWanted, sidecarId)
			self.bindingsRetryAt = time.Time{}
		}
	}
}

// Whether the last compile waited for a binding api has not answered for. On run's goroutine.
func (self *Forwarder) bindingWaitUnanswered() bool {
	return slices.ContainsFunc(self.bindingWaits, func(wait forwarderBindingWait) bool { return wait.unanswered })
}

// Has the bindings read again after the wait of a read at now that api did not answer, each such in a row waiting longer.
// On run's goroutine.
func (self *Forwarder) retryBindingsAfter(now time.Time) {
	self.bindingsRetryAt = now.Add(self.settings.CompileRetryTimeout(self.bindingsRetryCount))
	self.bindingsRetryCount += 1
}

// When bindings are next to be read again: a refused peer's and one no read has had an answer for at once, the held ones'
// at the first refresh, and none within the wait after a read api did not answer; zero for never. On run's goroutine.
func (self *Forwarder) bindingsDueAt(now time.Time) time.Time {
	if self.args.Binding == nil || self.settings.BindingFetchMaxCount == 0 || !self.bindingsLoaded && self.bindingsLoadWanted {
		return time.Time{}
	}
	due := self.bindingsRefreshAt
	if 0 < len(self.bindingsWanted) || self.bindingWaitUnanswered() || self.settings.BindingRefreshInterval < due.Sub(now) {
		// or the clock was set back to before the bindings were read, which has each due (BridgeBindingCache.Due)
		due = now
	}
	if due.IsZero() {
		return due
	}
	return laterTime(due, self.bindingsRetryAt)
}

// Reads again the binding of each refused peer that waits, of each the last compile waited for with no answer from api
// yet, and of each held one past its refresh, at most BindingFetchMaxCount of them, the rest at the loop's next turns. A
// binding that changed wants a compile, dated as the next retry is by now, the loop's reading before the first read
// (wantCompileAt). On run's goroutine, outside a compile.
func (self *Forwarder) readBindingsAgain(now time.Time) {
	if !self.bindingsLoaded {
		self.bindingsLoadWanted = true
		self.wantCompileAt(now)
		return
	}
	wants := []forwarderBindingWant{}
	self.bindingsWanted = slices.DeleteFunc(self.bindingsWanted, func(sidecarId Id) bool {
		want, known := self.bindingWant(sidecarId)
		if known {
			wants = append(wants, want)
		}
		return !known
	})
	wanted := func(sidecarId Id) bool {
		return slices.ContainsFunc(wants, func(want forwarderBindingWant) bool { return want.sidecarId == sidecarId })
	}
	for _, wait := range self.bindingWaits {
		if self.settings.BindingFetchMaxCount <= len(wants) {
			break
		}
		if wait.unanswered && !wanted(wait.sidecarId) {
			wants = append(wants, forwarderBindingWant{networkId: wait.networkId, sidecarId: wait.sidecarId, identityKeyHash: wait.identityKeyHash})
		}
	}
	for _, sidecarId := range self.bindings.Due(now, self.settings.BindingRefreshInterval) {
		if self.settings.BindingFetchMaxCount <= len(wants) {
			break
		}
		if wanted(sidecarId) {
			continue
		}
		if want, known := self.bindingWant(sidecarId); known {
			wants = append(wants, want)
		}
	}
	changed, unanswered := self.fetchBindings(wants, now, true)
	if 0 < len(unanswered) {
		self.retryBindingsAfter(now)
	} else {
		self.bindingsRetryAt, self.bindingsRetryCount = time.Time{}, 0
	}
	self.recordBindingWaits()
	if changed {
		self.wantCompileAt(now)
	}
}

// Whether err, a binding's read, is api's answer that it holds none for the sidecar or one that does not verify. Any other
// error is no answer.
func forwarderBindingRefused(err error) bool {
	var refusal *SidecarApiError
	return errors.Is(err, ErrSidecarBindingInvalid) || errors.As(err, &refusal) && refusal.Status == http.StatusNotFound
}

// Fetches bindings, those a compile waited for or those read again, each verified under the identity key it carries, which
// must have the hash a judged state admitted, and keeps them as answered at now, with when the next is due. Whether
// anything a compile reads changed, which wants one more, and the sidecars whose read api left unanswered. With
// untilUnreached the reads end at the first that did not reach api, since each of the rest could hold the loop for
// FetchTimeout too. Off the compile's memory, on run's goroutine.
func (self *Forwarder) fetchBindings(wants []forwarderBindingWant, now time.Time, untilUnreached bool) (changed bool, unanswered []Id) {
	changed = self.bindings.Expire(now)
	read := false
	if self.args.Binding != nil {
		wants = wants[:min(len(wants), self.settings.BindingFetchMaxCount)]
		for i, want := range wants {
			if self.ctx.Err() != nil {
				break
			}
			binding, err := func() (*BridgeBinding, error) {
				ctx, cancel := context.WithTimeout(self.ctx, self.settings.FetchTimeout)
				defer cancel()
				signedBinding, err := self.args.Binding(ctx, want.sidecarId)
				if err != nil {
					return nil, err
				}
				return verifyBridgeBinding(signedBinding, want.networkId, want.sidecarId, func(_ Id, identityPublicKey []byte) bool {
					return bridge.SigningKeyHash(identityPublicKey) == want.identityKeyHash
				})
			}()
			if err != nil && self.log.V(1).Enabled() {
				self.log.Infof("[forward]%s no binding for %s: %v", self.args.NetworkId, want.sidecarId, err)
			}
			if err != nil && !forwarderBindingRefused(err) {
				unanswered = append(unanswered, want.sidecarId)
				var refusal *SidecarApiError
				// a reply that is not the route's reached api too: one peer's odd record keeps no other's binding back
				unreached := untilUnreached && !errors.As(err, &refusal) && !errors.Is(err, ErrSidecarApiReply)
				left := wants[i : i+1]
				if unreached {
					// the rest, asked for nothing, have no answer either
					left = wants[i:]
				}
				for j := range self.bindingWaits {
					if slices.ContainsFunc(left, func(want forwarderBindingWant) bool { return want.sidecarId == self.bindingWaits[j].sidecarId }) {
						self.bindingWaits[j].unanswered = true
					}
				}
				if unreached {
					break
				}
				continue
			}
			read = true
			self.bindingsWanted = slices.DeleteFunc(self.bindingsWanted, func(sidecarId Id) bool { return sidecarId == want.sidecarId })
			if err != nil {
				self.bindings.Answered(want.sidecarId, now)
				for i := range self.bindingWaits {
					if self.bindingWaits[i].sidecarId == want.sidecarId {
						self.bindingWaits[i].unanswered = false
					}
				}
				continue
			}
			self.bindingWaits = slices.DeleteFunc(self.bindingWaits, func(wait forwarderBindingWait) bool { return wait.sidecarId == want.sidecarId })
			changed = self.bindings.Record(binding, now) || changed
		}
	}
	self.bindingsRefreshAt = self.bindings.RefreshAt(self.settings.BindingRefreshInterval)
	if read || changed {
		if err := self.bindings.Save(forwarderBindingStore{ForwarderStore: self.args.Store}); err != nil {
			self.log.Warningf("[forward]%s the binding cache was not kept: %v", self.args.NetworkId, err)
		}
	}
	return changed, unanswered
}
