// A full reader that starts at a base takes its rows without having seen the log they stand for. The base's config head
// holds every entry of that log up to the fold as a record, so the reader applies those records from Genesis on, in the
// one walk that already checks their chain (checkConfigAnchorRecords), and holds the base's rows to what they give
// (DESIGN §7.9's check row; owner decision 1174). Without it one device that may write config heads, together with an
// api that doesn't refuse its base, could show a new device any roles it likes.
//
// The replay judges as ConfigLog.Apply does, with the same rules. A record holds no access policy and no settings, so:
//
//	- a base inside the records shows its signer, its signature, its fold and its tail verdicts, but not its rows;
//	- a statement whose rule reads one of the two is judged by the base being checked where it matters
//	  (config_unrecorded.go, config_records_evidence.go), and noted where that decided against it (ConfigBaseDecided);
//	- the statements of a grant and of a bridge aren't judged (configRecordsJudge). Their rows need the policy, and the
//	  head's own compile gives them where it is run, at the reader's next base;
//	- nor is when a repo last lost a holder, which the policy has a part in;
//	- who signed the head's own settings is asked at every base, until one finds it well signed (judgeHeadRecords).
//
// It keeps what one position needs: the state, the chain since the retention point, the states since the last base, and
// the signing keys of the devices that stand. One that is stopped goes on at the next start (config_records_saved.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many entries pass between two looks at the context and two reports of progress.
const configRecordsReplayStep = 64

// How many entries lie between two kept states, beside each base's.
const configRecordsCheckpointInterval = 1024

// One entry of a replay as a later base's tail verdicts are held to it.
type configReplayedEntry struct {
	n      uint64
	timeMs int64
	bits   uint8
	// whether the log alone gives bits
	decided bool
}

// The base a reader starts at, for the replay that ends there.
type configRecordsReplayArgs struct {
	Base   *configKeptEntry
	Header *bridge.ProjectionHeader
	// Who signed it, and the hash of the key its own rows give for that device.
	SignerId        Id
	SignerKeySha256 [bridge.SigningKeyHashSize]byte
	// Its rows, as received and as the state they give at its fold.
	Rows   *bridge.ProjectionRows
	Folded *ConfigState
	// Its tail's.
	Verdicts []uint8
}

// One replay, up to the base a reader starts at. For the goroutine that runs the start.
type configRecordsReplay struct {
	// Judges, and never applies: its own state and entries stay those of the Genesis.
	log *ConfigLog
	// what the entries so far give, and what built it, whose maps the next entry changes in place; nil where a kept state
	// shares them
	state *ConfigState
	built *configStateBuilder
	// shared by every state here
	unrecorded *configUnrecorded
	signerKeys *SigningKeyStore

	*configRecordsReplayArgs
	// the reader's own entries, which hold the base's tail
	entryAt func(n uint64) *configKeptEntry

	// the entries a next base's tail may reach back to, and the newest AdminSet's position
	entries    []configReplayedEntry
	adminSetAt uint64
	// the entries among the last 4,096 whose statement isn't judged, by position
	unjudged map[uint64][sha256.Size]byte
	// proposals taken as open without the base's word for it
	doubtedProposals map[[sha256.Size]byte]bool
	// repos taken as created without it
	doubtedRepos map[Id]bool
	// whether the entry at hand took one of them back
	tookBack bool
	decided  []*ConfigBaseDecided
	// what the head holds under a signature of its own, nil before holdHead
	headRecords []*configReplayHeadRecord

	ctx      context.Context
	progress func(done uint64, total uint64)
	// keeps this replay for a later start, nil for none, the entry after which it last did, and the fewest until the next
	save      func(saved *configReplaySaved) error
	savedAt   uint64
	saveEvery uint64
	// the kept replay whose records pass, nil once they have
	passed *configReplayPassed
}

// The replay that log's start at args.Base runs.
func newConfigRecordsReplay(log *ConfigLog, args *configRecordsReplayArgs) *configRecordsReplay {
	settings := *log.settings
	keys := newConfigSigningKeyStore(nil)
	settings.SigningKeys = keys
	// the bodies of bridge statements belong to types it doesn't judge
	settings.BridgeBodyJudge = nil
	// few statements ask for the state at a pin, and each kept one holds maps of its own
	settings.StateAtCheckpointInterval = configRecordsCheckpointInterval
	unrecorded := &configUnrecorded{base: args.Folded, doubted: map[configIndexerKey]bool{}, devices: map[Id][]Id{}}
	genesisState := log.State()
	judge := newConfigLog(&settings, genesisState.genesis, genesisState.genesisChain, nil)
	state := configCopyState(judge.State())
	state.unrecorded = unrecorded
	judge.history.reset(state, nil)
	return &configRecordsReplay{
		configRecordsReplayArgs: args,
		log:                     judge,
		state:                   state,
		unrecorded:              unrecorded,
		signerKeys:              keys,
		entryAt:                 log.keptEntry,
		unjudged:                map[uint64][sha256.Size]byte{},
		doubtedProposals:        map[[sha256.Size]byte]bool{},
		doubtedRepos:            map[Id]bool{},
		ctx:                     context.Background(),
	}
}

// The refusal of the base at n that signerId signed, nil where its signature was not reached. It names the base the
// reader starts at, whose rows stand on the refused one, so a start that meets it stops there (startFork).
func (self *configRecordsReplay) refuse(n uint64, signerId *Id, format string, a ...any) error {
	reason := fmt.Sprintf(format, a...)
	if n != self.Base.n {
		reason = fmt.Sprintf("base %d before it: %s", n, reason)
	}
	return &ConfigForkError{N: self.Base.n, RemoteChain: self.Base.chain, Entry: bytes.Clone(self.Base.entryBytes),
		Reason: "base: the head's records: " + reason, RefusedBase: true, BaseSignerId: signerId}
}

// A record that the head holds beside the log's, the network's settings or its rules for old versions, under a signature
// of its own. A reader that follows the log asks who signed it at the base whose head first holds it, and never again
// (CheckConfigBase). The log doesn't say which base that is, so a replay asks at each until one takes it.
type configReplayHeadRecord struct {
	path       string
	signedType bridge.SignedType
	signed     *bridge.Signed
	sha256     []byte
	// who signs it
	allow configRecordSigns
	taken bool
}

// Takes up the records whose signers the replay is to judge, once and before its first entry.
func (self *configRecordsReplay) holdHead(head *ConfigHead) error {
	if self.headRecords != nil {
		return nil
	}
	held := []*configReplayHeadRecord{}
	for _, record := range []*configReplayHeadRecord{
		{path: ConfigHeadServiceSettingsPath, signedType: bridge.SignedType_SIGNED_SERVICE_SETTINGS, allow: configAdminSigns},
		{path: ConfigHeadVersioningRulesPath, signedType: bridge.SignedType_SIGNED_VERSIONING_RULES, allow: configPolicySigns},
	} {
		signed, _, err := head.signedRecord(record.path, record.signedType)
		if err != nil {
			return err
		}
		if signed != nil {
			record.signed, record.sha256 = signed, head.recordSha256(record.path)
			held = append(held, record)
		}
	}
	self.headRecords = held
	return nil
}

// Asks at the base after the state here whether each record not taken yet is signed by a device that may sign it there.
func (self *configRecordsReplay) judgeHeadRecords() {
	for _, record := range self.headRecords {
		if !record.taken {
			record.taken = configHeadRecordSignedBy(self.state, record.signed, record.signedType, record.allow) == nil
		}
	}
}

// Applies one record of the head, each in its turn. The walk has checked its position.
func (self *configRecordsReplay) apply(record *protocol.ConfigRecord) error {
	if self.passed != nil {
		return self.pass(record)
	}
	return self.applyEntry(record.GetKind(), record.GetTimeMs(), record.GetBody())
}

// After the head's last record: holds the base's rows to the state here, applies the base's tail, and judges its signer
// and its number of signatures where a reader present there does.
func (self *configRecordsReplay) finish() error {
	foldedThrough := self.Header.GetFoldedThrough()
	if self.state.n != foldedThrough {
		return fmt.Errorf("%w: the replay stands at %d, the base folds through %d", ErrConfigHeadMismatch, self.state.n, foldedThrough)
	}
	if err := self.checkRows(); err != nil {
		return self.refuse(self.Base.n, self.knownSigner(), "%v", err)
	}
	for n := foldedThrough + 1; n < self.Base.n; n += 1 {
		kept := self.entryAt(n)
		if kept == nil {
			return fmt.Errorf("%w: the tail's entry %d is not kept", ErrConfigHeadMismatch, n)
		}
		if err := self.applyEntry(kept.entry.GetKind(), kept.entry.GetTimeMs(), kept.entry.GetBody()); err != nil {
			return err
		}
	}
	if err := self.checkBase(self.Base.n, self.Header, self.SignerId, nil); err != nil {
		return err
	}
	for _, record := range self.headRecords {
		if !record.taken {
			return self.refuse(self.Base.n, self.knownSigner(), "%s: at no base could its signer sign it", record.path)
		}
	}
	return nil
}

// The device that signed the base, where the key its own rows give for that device is the log's; nil otherwise, since
// forged rows can name another device's key.
func (self *configRecordsReplay) knownSigner() *Id {
	held := self.state.sidecars[self.SignerId].GetIdentityKeySha256()
	if len(held) == 0 && bytes.Equal(self.state.genesis.GetOwnerSidecarId(), self.SignerId.Bytes()) {
		// the Genesis names its owner's key, before base 1 and where the row holds none (ConfigState.IdentityKey)
		keyHash := bridge.SigningKeyHash(self.state.genesis.GetOwnerIdentityPublicKey())
		held = keyHash[:]
	}
	if !bytes.Equal(held, self.SignerKeySha256[:]) {
		return nil
	}
	return &self.SignerId
}

// Reports that the entry at n is next, and stops the replay where its context ended.
func (self *configRecordsReplay) step(n uint64) error {
	if n%configRecordsReplayStep != 0 {
		return nil
	}
	if err := self.ctx.Err(); err != nil {
		// withheld, so nothing is held against the base and the next follow goes on
		return fmt.Errorf("%w: the replay of the head's records stopped at %d: %w", ErrConfigHeadUnavailable, n, err)
	}
	if self.progress != nil {
		self.progress(n, self.Base.n)
	}
	return nil
}

// One entry at the next position.
func (self *configRecordsReplay) applyEntry(kind uint32, timeMs int64, body []byte) error {
	n := self.state.n + 1
	if err := self.step(n); err != nil {
		return err
	}
	prevChain := self.state.chain
	chain, err := bridge.AuthChainDigest(n, prevChain[:], kind, timeMs, body)
	if err != nil {
		return fmt.Errorf("%w: the record at %d: %w", ErrConfigHeadMismatch, n, err)
	}
	entry := &bridge.AuthEntry{NetworkId: self.log.networkId.Bytes(), N: n, PrevChain: prevChain[:], Kind: kind, TimeMs: timeMs, Body: body}
	// the entry a rebuilt state needs, without the signed bytes
	kept := &configKeptEntry{n: n, chain: chain, entry: &bridge.AuthEntry{N: n, Kind: kind, TimeMs: timeMs}, verdictHeld: true}
	kept.verdict.Kind = kind
	next := newConfigStateBuilder(self.state, n, chain, timeMs)
	if self.built != nil {
		next.takeMaps(self.built)
	}
	outcome := configReplayedEntry{n: n, timeMs: timeMs, decided: true}
	switch kind {
	case bridge.AuthEntryKindBase:
		if err := self.applyBase(next, entry); err != nil {
			return err
		}
	case bridge.AuthEntryKindStatement:
		next, err = self.applyStatement(next, entry, kept, &outcome)
	case bridge.AuthEntryKindTick:
		next, err = self.applyTick(next, entry, kept, &outcome)
	default:
		return fmt.Errorf("%w: the record at %d of kind %d", ErrConfigHeadMismatch, n, kind)
	}
	if err != nil {
		return err
	}
	self.entries = append(self.entries, outcome)
	self.state, self.built = next.finish(), next
	if kept.statement != nil {
		if admit, ok := configEffective(kept.statement).body.(*protocol.SidecarAdmit); ok {
			self.unrecorded.addDevice(self.state, configIdOrZero(admit.GetSidecarId()))
		}
	}
	if kind == bridge.AuthEntryKindBase {
		self.log.history.reset(self.state, kept)
	} else {
		self.log.history.push(self.state, kept)
	}
	if self.tookBack {
		// the kept creation taken back would apply again in a rebuild that starts below
		self.log.history.keepTip()
	}
	if self.tookBack || self.log.history.checkpoint(self.state, kept) {
		self.tookBack, self.built = false, nil
	}
	if kind == bridge.AuthEntryKindBase && self.save != nil && self.saveEvery <= n-self.savedAt {
		self.savedAt = n
		// a save that fails costs the next start time and this one nothing
		if saved, err := self.saved(); err == nil {
			_ = self.save(saved)
		}
	}
	return nil
}

// What an entry of the base's own tail came to there, false for an entry its rows fold.
func (self *configRecordsReplay) tailBits(n uint64) (uint8, bool) {
	foldedThrough := self.Header.GetFoldedThrough()
	if n <= foldedThrough || uint64(len(self.Verdicts)) < n-foldedThrough {
		return 0, false
	}
	return self.Verdicts[n-foldedThrough-1], true
}

// A statement's effect on next, or none, and what it came to.
func (self *configRecordsReplay) applyStatement(next *configStateBuilder, entry *bridge.AuthEntry, kept *configKeptEntry, outcome *configReplayedEntry) (*configStateBuilder, error) {
	refused := func(err error, halfway bool) (*configStateBuilder, error) {
		kept.verdict.Refusal = err
		outcome.bits = configTailRefused
		return self.withoutEffect(kept, halfway)
	}
	if signedType, id := configEntryStatementId(entry); !configRecordsJudge(signedType) {
		self.unjudged[entry.GetN()] = id
		outcome.decided = false
		kept.verdict.Refusal = errConfigRecordNotJudged
		return next, nil
	}
	statement, decided, err := self.judge(entry)
	if err != nil && self.takesBackRepo(next, statement) {
		statement, decided, err = self.judge(entry)
	}
	outcome.decided = decided
	if err != nil {
		return refused(err, false)
	}
	waiting := self.state.waitingCodes()
	if err := configApplyStatement(next, statement, false); err != nil {
		return refused(err, true)
	}
	configCloseWaitingCodes(next, waiting)
	next.addRing(kept.n, statement.id)
	outcome.bits = configTailEffect
	effective := statement
	if statement.completes != nil {
		kept.verdict.CompletedProposalId = configCompletedProposalId(statement)
		outcome.bits, effective = configTailCompleted, statement.completes
	}
	if effective.signedType == bridge.SignedType_SIGNED_ADMIN_SET {
		self.adminSetAt = kept.n
	}
	// A rebuilt state applies the statement again, and reads only whether it carried a Signed of its own.
	statement.signed = &bridge.Signed{}
	self.shareKey(statement)
	self.shareKey(statement.completes)
	kept.statement = statement
	return next, nil
}

// Lets go of a statement's two copies of the signing key it brings, which signerKeys holds: they are most of what an
// entry takes, and the entries since the last base are kept.
func (self *configRecordsReplay) shareKey(statement *configStatement) {
	if statement == nil {
		return
	}
	key := (*[]byte)(nil)
	switch body := statement.body.(type) {
	case *protocol.SidecarAdmit:
		key = &body.IdentityPublicKey
	case *protocol.Delegation:
		key = &body.Pubkey
	default:
		return
	}
	if held := self.signerKeys.inMemory(bridge.SigningKeyHash(*key)); held != nil {
		*key, statement.bodyBytes = held, nil
	}
}

var errConfigRecordNotJudged = errors.New("not judged by a replay of the head's records")

// The statement as it takes effect here, or why it doesn't, and whether the log alone decides that.
func (self *configRecordsReplay) judge(entry *bridge.AuthEntry) (*configStatement, bool, error) {
	self.unrecorded.answer, self.unrecorded.asked = configUnrecordedLets, false
	statement, err := self.log.judgeStatement(self.state, entry, self.state.RetentionPoint())
	if err != nil {
		// refused with every answer that could let it through
		return statement, true, err
	}
	asked := self.unrecorded.asked
	doubted := false
	if cosign, ok := statement.body.(*protocol.AuthorityCosign); ok {
		// a proposal the base never said it holds: neither does the log decide its cosign
		doubted = self.doubtedProposals[[sha256.Size]byte(cosign.GetProposalId())]
	}
	if !doubted && (!asked || self.judgesWith(statement, configUnrecordedRefuses)) {
		return statement, true, nil
	}
	self.unrecorded.rested = true
	took := self.evidence(statement)
	if took == configEvidenceRefused {
		self.note(statement, false)
		return statement, false, fmt.Errorf("%w: base %d's rows hold nothing of it", ErrConfigRefused, self.Base.n)
	}
	if took == configEvidenceNone {
		self.doubt(statement)
	} else if asked && configStatementGives(statement) && !self.judgesWith(statement, configUnrecordedAsBase) {
		self.note(statement, true)
	}
	self.adoptSigner(statement)
	return statement, false, nil
}

// Whether the type's rule takes the statement here with that answer to what isn't recorded.
func (self *configRecordsReplay) judgesWith(statement *configStatement, answer configUnrecordedAnswer) bool {
	self.unrecorded.answer = answer
	again := &configStatement{
		signedType: statement.signedType,
		purpose:    statement.purpose,
		body:       statement.body,
		bodyBytes:  statement.bodyBytes,
		header:     statement.header,
		id:         statement.id,
		signers:    statement.signers,
		n:          statement.n,
		timeMs:     statement.timeMs,
		signed:     statement.signed,
	}
	return configCheckStatement(self.state, again) == nil
}

// The builder of an entry with no effect. One whose effect failed halfway may have written into this state's maps, so the
// state is built again from the kept one below it.
func (self *configRecordsReplay) withoutEffect(kept *configKeptEntry, halfway bool) (*configStateBuilder, error) {
	if halfway {
		state, err := self.log.history.rebuild(self.log.history.view.Load(), self.state.n)
		if err != nil {
			return nil, fmt.Errorf("%w: the replay's state at %d: %w", ErrConfigHeadUnavailable, self.state.n, err)
		}
		self.state, self.built = state, nil
	}
	next := newConfigStateBuilder(self.state, kept.n, kept.chain, kept.entry.GetTimeMs())
	if self.built != nil {
		next.takeMaps(self.built)
	}
	return next, nil
}

// A tick's effect on next, or none.
func (self *configRecordsReplay) applyTick(next *configStateBuilder, entry *bridge.AuthEntry, kept *configKeptEntry, outcome *configReplayedEntry) (*configStateBuilder, error) {
	refused := func(err error, halfway bool) (*configStateBuilder, error) {
		kept.verdict.Refusal = err
		outcome.bits = configTailRefused
		return self.withoutEffect(kept, halfway)
	}
	tick := &bridge.ApiTick{}
	if err := proto.Unmarshal(entry.GetBody(), tick); err != nil {
		return refused(err, false)
	}
	self.unrecorded.answer = configUnrecordedLets
	activations, err := configCheckTick(self.state, tick, kept.n, entry.GetTimeMs(), self.log.settings.recovery())
	if err != nil {
		return refused(err, false)
	}
	waiting := self.state.waitingCodes()
	if err := configApplyTick(next, tick, activations); err != nil {
		return refused(err, true)
	}
	configCloseWaitingCodes(next, waiting)
	for _, activation := range activations {
		if activation.statement.signedType == bridge.SignedType_SIGNED_ADMIN_SET {
			self.adminSetAt = kept.n
		}
	}
	outcome.bits = configTailEffect
	kept.tick, kept.activations = tick, activations
	return next, nil
}

// A base inside the records: what its header says is judged, and its rows, which no record holds, are the state here.
func (self *configRecordsReplay) applyBase(next *configStateBuilder, entry *bridge.AuthEntry) error {
	n := entry.GetN()
	signed, header, err := configParseBase(entry)
	if err != nil {
		return self.refuse(n, nil, "%v", err)
	}
	signerId, err := configBaseSigner(signed)
	if err != nil {
		return self.refuse(n, nil, "%v", err)
	}
	if err := self.checkBase(n, header, signerId, entry); err != nil {
		return err
	}

	previous := next.state.base
	foldedThrough := header.GetFoldedThrough()
	if previous == nil {
		// base 1's rows come from the Genesis (foldRows)
		rows := configGenesisCompileRows(self.state.genesis, self.state.genesisChain)
		if err := configLoadRowsWithAcl(next.state, &bridge.ProjectionRows{Members: rows.Members, Sidecars: rows.Sidecars}, &protocol.AclRows{}); err != nil {
			return self.refuse(n, &signerId, "%v", err)
		}
		for sidecarId := range next.state.sidecars {
			self.unrecorded.addDevice(next.state, sidecarId)
		}
	}
	next.state.previousBase = previous
	next.state.base = &configBase{n: n, chain: next.state.chain, timeMs: entry.GetTimeMs(), header: header}
	if self.adminSetAt <= foldedThrough {
		next.state.threshold = header.GetThreshold()
	}
	self.dropAtBase(next, previous, foldedThrough)
	self.log.retainPins(next.state, next.state.RetentionPoint())
	return nil
}

// Holds a base at n that signerId signed to what a reader present there holds it to, but for its rows: the signer writes
// config heads here, its fold and tail verdicts are this log's, and it leaves the number of signatures as it is. entry is
// nil for the base the reader starts at, whose signature the start has verified already under the key its rows name.
func (self *configRecordsReplay) checkBase(n uint64, header *bridge.ProjectionHeader, signerId Id, entry *bridge.AuthEntry) error {
	var previousHeader *bridge.ProjectionHeader
	if self.state.base != nil {
		previousHeader = self.state.base.header
	}
	// its signature first, so that a refusal names the device that signed and no other
	if entry != nil {
		if _, err := bridge.VerifyBaseKeylessDigest(entry, self.state.IdentityKey(signerId), header.GetRowsSha256(), int64(header.GetRowsByteCount()), previousHeader); err != nil {
			return self.refuse(n, nil, "%v", err)
		}
	} else if self.knownSigner() == nil {
		return self.refuse(n, nil, "its signature is under another key than device %s's", signerId)
	}
	if !self.state.IsConfigWriter(signerId) {
		return self.refuse(n, &signerId, "its signer writes no config heads at %d", n-1)
	}
	if err := self.checkTail(n, header); err != nil {
		return self.refuse(n, &signerId, "%v", err)
	}
	if err := configCheckHeaderFeaturesKept(previousHeader, header); err != nil {
		return self.refuse(n, &signerId, "%v", err)
	}
	// an AdminSet in the tail counts again after the base, so its header has to give the number of the newest before
	if self.adminSetAt <= header.GetFoldedThrough() {
		after := configCopyState(self.state)
		after.threshold = header.GetThreshold()
		if err := configCheckBaseThreshold(self.state, after); err != nil {
			return self.refuse(n, &signerId, "%v", err)
		}
	}
	self.judgeHeadRecords()
	return nil
}

// checkBaseTail's rules, against what the entries came to here.
func (self *configRecordsReplay) checkTail(n uint64, header *bridge.ProjectionHeader) error {
	foldedThrough := header.GetFoldedThrough()
	if n <= foldedThrough {
		return fmt.Errorf("folded_through %d", foldedThrough)
	}
	if previous := self.state.base; previous != nil {
		if previousFoldedThrough := previous.header.GetFoldedThrough(); foldedThrough != previousFoldedThrough && foldedThrough < previous.n {
			return fmt.Errorf("folded_through %d is neither the previous base's %d nor at or past that base at %d", foldedThrough, previousFoldedThrough, previous.n)
		}
	}
	tailCount := n - 1 - foldedThrough
	if configTailMax < tailCount || uint64(len(self.entries)) < tailCount {
		return fmt.Errorf("%d entries unfolded, past %d", tailCount, configTailMax)
	}
	verdicts, err := configDecodeTailVerdicts(header.GetTailVerdicts(), tailCount)
	if err != nil {
		return err
	}
	for i, entry := range self.entries[uint64(len(self.entries))-tailCount:] {
		if entry.decided && entry.bits != verdicts[i] {
			return fmt.Errorf("tail_verdicts carries %d at %d, which came to %d", verdicts[i], entry.n, entry.bits)
		}
	}
	return nil
}

// What leaves at a base that folds through foldedThrough: proposals that closed or ran out by its fold, forwarding
// Delegations its retention point passes (foldRows), access rows no base keeps (configFoldedAclRows), what no later
// base's tail can reach, and the keys of devices and Delegations that sign nothing more.
func (self *configRecordsReplay) dropAtBase(next *configStateBuilder, previous *configBase, foldedThrough uint64) {
	timeMs := int64(0)
	if i := len(self.entries) - int(self.state.n-foldedThrough) - 1; 0 <= i && i < len(self.entries) {
		timeMs = self.entries[i].timeMs
	}
	next.dropProposals(func(proposal *configProposal) bool {
		return proposal.closedAt != 0 && proposal.closedAt <= foldedThrough || proposal.row.GetNotAfterMs() < timeMs
	})
	point := configRetentionPointAt(previous, foldedThrough)
	next.dropDelegations(func(row *bridge.DelegationRow) bool { return configForwardingRowLeaves(row, point) })
	if next.state.aclRows != nil {
		next.setAclRows(configFoldedAclRows(next.state.aclRows, point, timeMs))
	}

	keep := map[[bridge.SigningKeyHashSize]byte]bool{}
	for _, row := range next.state.sidecars {
		if row.GetRevokedAt() == 0 && len(row.GetIdentityKeySha256()) == bridge.SigningKeyHashSize {
			keep[[bridge.SigningKeyHashSize]byte(row.GetIdentityKeySha256())] = true
		}
	}
	for _, row := range next.state.delegations {
		if row.GetEndedAt() == 0 && len(row.GetPubkeySha256()) == bridge.SigningKeyHashSize {
			keep[[bridge.SigningKeyHashSize]byte(row.GetPubkeySha256())] = true
		}
	}
	self.signerKeys.retain(keep)

	if reach := configTailMax + 1; reach < len(self.entries) {
		self.entries = slices.Clone(self.entries[len(self.entries)-reach:])
	}
	for n := range self.unjudged {
		if configStatementWindow < next.state.n-n {
			delete(self.unjudged, n)
		}
	}
}
