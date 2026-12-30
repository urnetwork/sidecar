// §7.9's base row as DESIGN-DETAILS 5.2 settles it: a config writer's signed ProjectionHeader that replaces the rows.
// A base chains on, names rows by hash and a config head no older than the previous base's, folds no less, and is
// signed by a config writer at S(my.n). Its folded_through is the previous base's or at least that base's position,
// it leaves at most 4,096 entries unfolded, and its tail_verdicts carries the verdict of every entry among
// folded_through+1..n-1, which must equal this reader's wherever it holds one. Its rows replace the state's, then the
// tail re-applies by those verdicts, judging nothing (Reapply), so a later authority change never undoes an earlier
// revocation while effects that depend on rows follow the new rows, and a reader that started later reaches the same
// state as one that judged each entry at its own position. Its shrunk_repo_ids must be exactly the repos whose key
// holders its own change shrinks at its time, which this reader computes from S(n-1) and the state the base gives
// (QD-746, config_coverage.go).
//
// A base that fails any of this is a fork, never a refusal: the rows it names would be every later entry's state.
//
// The config head is the one part this file cannot read: a full reader opens it through ConfigRowsSource.CheckHead,
// given the records this log says the head must hold, BASE entries included (question
// details-5-base-records-in-folds, built on its recommendation), and the log-derived rows it compiles with.
//
// Single-writer, as ConfigLog's Apply is. Nothing here creates, derives or unwraps a key, so nothing calls
// testHookSecret.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DESIGN-DETAILS 5.2.3's tail cap, a protocol constant beside the replay row's 4,096: a base leaves at most this many
// entries unfolded, so every verifier's re-application, the header's bitmap and {acl_}e's needs stay bounded.
const configTailMax = 4096

// One tail entry's verdict as a base's tail_verdicts carries it, two bits (DESIGN-DETAILS 5.2.2).
const (
	// refused at its position, or a BASE
	configTailRefused = uint8(0)
	// took effect
	configTailEffect = uint8(1)
	// took effect and completed a proposal: an AuthorityProposal at k = 1 or the k-th AuthorityCosign only
	configTailCompleted = uint8(2)
	// never valid
	configTailNever = uint8(3)
)

// The rows source cannot read the base's config head now (evs unavailable, the head not fetched): withheld, never a
// fork, so the log stays where it is and its caller reads again later (§7.9's retain row).
var ErrConfigHeadUnavailable = errors.New("config head unavailable")

// One entry a config head holds as a record (plan-TEAM-config-head-format #1's ConfigRecord): the log's entries in
// (the previous base's folded_through, folded_through], in position order, BASE entries included as kind 1 with the
// Signed ProjectionHeader as body (DESIGN-DETAILS 5.2.3; question details-5-base-records-in-folds), so a head holds every
// entry's body and a reader recomputes A_1..A_ft from the genesis through the head alone.
type ConfigFoldRecord struct {
	// A statement's or a base's id (its signed bytes' hash); empty for a tick.
	Id []byte
	// The carrying entry's position and time.
	N      uint64
	TimeMs int64
	// AuthEntry.kind, 1, 2 or 3.
	Kind uint32
	// AuthEntry.body, verbatim.
	Body []byte
}

// What a full reader's check of one base's config head is given (§7.9's base row; DESIGN-DETAILS 5.2.4's ApplyBase and
// StartAtBase).
type ConfigHeadCheck struct {
	// The state the base lands on, S(n-1), for a reader standing there: it judges the signer of each record the head
	// holds alone, a ServiceSettings or VersioningRules, that its own base's head did not hold byte for byte (QD-1207),
	// and its base is the one the head must descend from. Nil for a reader starting at this base, a new device or one
	// restarting after it fell behind, which checks the anchor instead (GenesisChain, FoldedFrom, FirstPrevChain,
	// Floor).
	Previous *ConfigState
	// The base's header, verified.
	Header *bridge.ProjectionHeader
	// With Previous, the device that signed the base, whose member's role says what of the head may differ from the head
	// before it (config_base_changes.go).
	SignerId Id
	// With Previous, exactly the records in (the previous base's folded_through, folded_through]; without, the
	// entries this reader holds in [FoldedFrom, folded_through]. FoldedKnown false checks only the chain.
	Folded      []ConfigFoldRecord
	FoldedKnown bool
	// The rows, verbatim, whose hash the header names: SHA-256(compile(head, CompileRows)) must equal it.
	Rows []byte
	// L(folded_through), the log-derived rows the head compiles with (DESIGN-DETAILS 5.2.2's compile): base 1's from
	// the Genesis, the previous base's rows when the fold did not move, else this reader's state at folded_through.
	// Nil without Previous, which checks no compile.
	CompileRows *ConfigCompileRows
	// A_0, which the head's genesis must hash to.
	GenesisChain [sha256.Size]byte
	// Without Previous: the first position this reader holds, and that entry's prev_chain, A_{FoldedFrom-1}, which the
	// chain recomputed from the genesis through the head's records must reach; and a pin this reader held before,
	// below FoldedFrom, nil for none, which that chain must pass through (DESIGN-DETAILS 5.5's far-behind reader).
	FoldedFrom     uint64
	FirstPrevChain [sha256.Size]byte
	Floor          *bridge.AuthPin
	// Without Previous: the genesis this reader trusts and the admissions of the base's own rows, under which a
	// ConfigHeadAnchorReader judges the signers of the head's pushes (QD-814), since this reader holds no state at
	// their pins. Nil leaves each push to the reader's judgment at its own pin, which withholds an anchor's head.
	Anchor ConfigHeadAnchor
	// Without Previous: S(n-1) as this reader rebuilt it, at which it judges the head's BridgeBlock as one a head first
	// holds, since it cannot tell a carried record from a new one (QD-1205); a block whose signer no longer stands there
	// is then held by none here. Nil holds none.
	AnchorState *ConfigState
	// With Previous: the bridge ledger's check of the head (CheckBridgeLedgerFold, DESIGN-DETAILS 12.2.3), which
	// CheckConfigBase calls, an error being ErrConfigHeadMismatch's fork, or ErrConfigHeadUnavailable's wait. Nil
	// checks no ledger: a reader with no BridgeBodyJudge.
	BridgeFoldCheck func(head *ConfigHead) error
	// With Previous: the head of the base before, which a base that renews a share's signer is compared with
	// (config_share_renewal.go). Nil, or an error, withholds such a base as ErrConfigHeadUnavailable does; no other base
	// asks.
	PreviousHead func() (*ConfigHead, error)

	// A_b, the digest of the base itself, for what a client remembers of a head it checked: a second base may name the
	// same head beside other rows.
	baseChain [sha256.Size]byte
	// Without Previous, for a reader that opens the head: applies the head's records from the Genesis on and holds the
	// base's rows to what they give (config_records_replay.go). Nil checks the chain alone.
	records *configRecordsReplay
}

// What the head check found.
type ConfigHeadFacts struct {
	// Set only by the full head check after matching replayed records and their recompiled rows (not a checkpoint).
	recompiledProjection bool
	recoveryBodies       map[Id]*configRecoveryBody
	// The ServiceSettings record the head holds, nil for none, so the defaults hold (§7.9's ServiceSettings).
	Settings *protocol.ServiceSettings
	// The VersioningRules record the head holds, nil for none, so the platform rule holds (§7.9, §11.7).
	VersioningRules *protocol.VersioningRules
	// SHA-256 of the head's Signed ServiceSettings and VersioningRules, verbatim, nil for none: what the state the
	// base gives holds beside the records, so the next base's check knows a record it carries (QD-1207)
	settingsRecordSha256        []byte
	versioningRulesRecordSha256 []byte
	// SHA-256 over the head's policy files (ConfigHead.policySha256) and over the bridge's that an admin alone changes
	// (bridgeAdminSha256), which the next base's head is compared with (config_base_changes.go)
	policySha256      []byte
	bridgeAdminSha256 []byte
	// SHA-256 of the Signed BridgeBlock readers hold from this base on (configBridgeBlockRecordHeld), nil for none: what
	// the state the base gives holds, which a block's refusal never forks (D-BRIDGE-16; QD-1205)
	bridgeBlockRecordSha256 []byte
	// what a start took from the base's rows, for the people who may act on it (ConfigBaseDecided)
	decided []*ConfigBaseDecided
}

// Where a ConfigLog takes a base's rows and its config head's check from. A full reader's source opens the config
// head (TEAM-M2-08, TEAM-M2-10); api and the gates hold no config key and verify rows only (TEAM-M2-11).
type ConfigRowsSource interface {
	// The ProjectionRows bytes a base names, verbatim (projrows/<network_id>/<rows_sha256>/_). ConfigLog checks
	// their hash and size itself.
	Rows(networkId Id, rowsSha256 []byte) ([]byte, error)
	// Checks the base's config head: it is the previous base's head or a descendant, it chains to genesis through
	// config writers, it holds exactly check.Folded, each by id with its carrying position, and it compiles to
	// check.Rows (CheckConfigBase). ErrConfigHeadUnavailable when the head cannot be read now, which withholds the
	// base; any other error makes the base a fork.
	CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error)
}

// Refuses every base for want of a config head reader: a source to pass where none exists yet, so a log fails closed.
type ConfigNoRowsSource struct{}

// None.
func (self ConfigNoRowsSource) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	return nil, errors.New("no rows source")
}

// None.
func (self ConfigNoRowsSource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	return nil, errors.New("no config head reader")
}

// A base's fork, with its digest as the remote side.
func (self *ConfigLog) baseFork(kept *configKeptEntry, format string, a ...any) error {
	return self.stopAtFork(&ConfigForkError{
		N: kept.n, RemoteChain: kept.chain, Entry: bytes.Clone(kept.entryBytes), Reason: "base: " + fmt.Sprintf(format, a...),
		RefusedBase: true, BaseSignerId: kept.baseSignerId,
	})
}

// A base entry at state, as §7.9's base row and DESIGN-DETAILS 5.2.4's ApplyBase say. Returns the next state, a fork,
// or, with nothing changed, ErrConfigHeadUnavailable or ErrConfigSignerKeyWaits.
func (self *ConfigLog) applyBase(state *ConfigState, kept *configKeptEntry, rowsSource ConfigRowsSource) (*ConfigState, error) {
	if rowsSource == nil {
		rowsSource = ConfigNoRowsSource{}
	}
	signed, header, err := configParseBase(kept.entry)
	if err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	kept.verdict.SignedType = bridge.SignedType_SIGNED_PROJECTION_HEADER
	kept.verdict.StatementId = bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, signed.GetBody())

	signerId, err := configBaseSigner(signed)
	if err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	if !state.IsConfigWriter(signerId) {
		return nil, self.baseFork(kept, "the signer is no config writer at %d", state.n)
	}
	indexed, err := self.readIndexedProjection(rowsSource, header)
	if err != nil {
		return nil, self.baseFork(kept, "rows: %v", err)
	}
	var rows []byte
	var rowsDigest [sha256.Size]byte
	var rowsByteCount int64
	if indexed == nil {
		rows, err = rowsSource.Rows(self.networkId, header.GetRowsSha256())
		if err != nil {
			return nil, self.baseFork(kept, "rows: %v", err)
		}
		rowsDigest, rowsByteCount = sha256.Sum256(rows), int64(len(rows))
	} else {
		rowsDigest, rowsByteCount = indexed.digest, indexed.byteCount
	}
	var previousHeader *bridge.ProjectionHeader
	if state.base != nil {
		previousHeader = state.base.header
	}
	signerKey, err := state.findIdentityKey(signerId)
	if err != nil {
		return nil, fmt.Errorf("base %d: %w: %w", kept.n, ErrConfigSignerKeyWaits, err)
	}
	if _, err := bridge.VerifyBaseKeylessDigest(kept.entry, signerKey, rowsDigest[:], rowsByteCount, previousHeader); err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	kept.baseSignerId = &signerId
	// a feature this release lacks holds the log here, and one the rows clear withholds the base (§16.6), before the
	// head's compile, which a release lacking the feature cannot match
	if indexed == nil {
		err = self.checkBaseAuthFeatures(state, kept, header, rows)
	} else {
		err = self.checkBaseFeatures(state, kept, header, AuthFeature(indexed.rows.GetSettings().GetAuthFeatures()))
	}
	if err != nil {
		return nil, err
	}
	bits, err := self.checkBaseTail(state.base, header, kept.n)
	if err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}

	facts := &ConfigHeadFacts{}
	if self.rowsOnly {
		var acl *protocol.AclRows
		if indexed != nil {
			rows, acl = indexed.logRows, indexed.acl
		}
		if err := self.checkBaseLogPart(state, signerId, header, rows, acl); err != nil {
			return nil, self.baseFork(kept, "%v", err)
		}
	} else {
		from := uint64(1)
		if state.base != nil {
			from = state.base.header.GetFoldedThrough() + 1
		}
		folded, foldedKnown := self.keptForFold(from, header.GetFoldedThrough())
		if !foldedKnown {
			return nil, self.baseFork(kept, "the records it folds are not all kept")
		}
		compileRows, err := self.foldRows(state, header)
		if err != nil {
			return nil, self.baseFork(kept, "the rows at folded_through %d: %v", header.GetFoldedThrough(), err)
		}
		facts, err = checkConfigLogHead(rowsSource, folded, nil, &ConfigHeadCheck{
			Previous:        state,
			Header:          header,
			SignerId:        signerId,
			FoldedKnown:     true,
			Rows:            rows,
			CompileRows:     compileRows,
			GenesisChain:    state.genesisChain,
			BridgeFoldCheck: self.bridgeFoldCheck(state, header),
			baseChain:       kept.chain,
		})
		if errors.Is(err, ErrConfigHeadUnavailable) {
			return nil, err
		}
		if err != nil {
			// the head's compile compares the rows whole; where the log's own part is what was forged, the stop says so
			if partErr := configCheckLogPart(rows, compileRows); partErr != nil {
				return nil, self.baseFork(kept, "%v", partErr)
			}
			if errors.Is(err, ErrAclPolicyUnknownWord) {
				return nil, self.holdAtWord(kept)
			}
			return nil, self.baseFork(kept, "config head: %v", err)
		}
		if facts == nil {
			facts = &ConfigHeadFacts{}
		}
		// This reader already authenticated every effective binding through folded_through, even when its
		// head reader only supplies settings. The unfolded tail is applied below.
		facts.recoveryBodies = compileRows.recoveryBodies
		if err := CheckServiceSettings(facts.Settings); err != nil {
			return nil, self.baseFork(kept, "config head: service_settings: %v", err)
		}
	}

	var next *configStateBuilder
	var rowsMessage *bridge.ProjectionRows
	if indexed == nil {
		next, rowsMessage, err = self.stateFromBase(state, kept, header, rows)
	} else {
		rowsMessage = indexed.rows
		next, err = self.stateFromProjection(state, kept, header, indexed.rows, indexed.acl)
	}
	if err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	if err := self.holdHeadFacts(next.state, rowsMessage, facts); err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	if err := self.reapplyTail(next, header.GetFoldedThrough(), kept.n, bits, true); err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	if err := configCheckBaseThreshold(state, next.state); err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	// the base's own shrinks, which this reader present at n-1 computes again and holds the base to (QD-746)
	if err := configApplyBaseShrinks(state, next, header); err != nil {
		return nil, self.baseFork(kept, "%v", err)
	}
	next.state.authReplayVerified = state.authReplayVerified && facts.recompiledProjection
	result := next.finish()
	// A sealed restart or private sealed page supplies a fresh allocation.
	// Other sources can retain and reuse their Rows or CheckHead bytes.
	_, private := rowsSource.(*configClientStoredLog)
	if page, ok := rowsSource.(configPrefetchedRowsSource); ok {
		private = page.private
	}
	self.retainBase(result, rowsDigest, rows, private)
	if indexed != nil {
		self.indexedAcl = indexed.acl
	}
	return result, nil
}

// A base entry's Signed and its header, of the one type a base carries.
func configParseBase(entry *bridge.AuthEntry) (*bridge.Signed, *bridge.ProjectionHeader, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return nil, nil, err
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_PROJECTION_HEADER {
		return nil, nil, fmt.Errorf("a base of type %d", signed.GetType())
	}
	message, err := ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, signed.GetBody())
	if err != nil {
		return nil, nil, err
	}
	return signed, message.(*bridge.ProjectionHeader), nil
}

// The sidecar a base's Signed names: an identity key's form of signer_id, never a recovery key or a Delegation.
func configBaseSigner(signed *bridge.Signed) (Id, error) {
	if len(signed.GetKeyId()) != 0 {
		return Id{}, errors.New("a base signed by other than an identity key")
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return Id{}, fmt.Errorf("signer_id of %d bytes", len(signed.GetSignerId()))
	}
	return signerId, nil
}

// The Signed of the base this state stands on and the sidecar it names, false where the log no longer keeps the entry.
func (self *ConfigState) baseSigned() (*bridge.Signed, Id, bool) {
	if self.base == nil || self.history == nil {
		return nil, Id{}, false
	}
	n := self.base.n
	view := self.history.view.Load()
	if view == nil || n < view.from || view.from+uint64(len(view.entries)) <= n {
		return nil, Id{}, false
	}
	kept := view.entries[n-view.from]
	if kept == nil || kept.n != n || kept.chain != self.base.chain || kept.entry.GetKind() != bridge.AuthEntryKindBase {
		return nil, Id{}, false
	}
	signed, _, err := configParseBase(kept.entry)
	if err != nil {
		return nil, Id{}, false
	}
	signerId, err := configBaseSigner(signed)
	return signed, signerId, err == nil
}

// A consecutive range of already retained entries for a synchronous
// check under the log's apply lock. No record body is copied here.
func (self *ConfigLog) keptForFold(from, through uint64) ([]*configKeptEntry, bool) {
	if through < from {
		return []*configKeptEntry{}, true
	}
	if self.keptEntry(from) == nil || self.keptEntry(through) == nil {
		return nil, false
	}
	end := through - self.keptFrom + 1
	kept := self.kept[from-self.keptFrom : end : end]
	if slices.Contains(kept, nil) {
		return nil, false
	}
	return kept, true
}

// The records a head holds for this log's entries in [from, through], in position order, BASE entries included; false
// when this log does not keep them all.
func (self *ConfigLog) foldedRecords(from uint64, through uint64) ([]ConfigFoldRecord, bool) {
	kept, known := self.keptForFold(from, through)
	return copyConfigFoldRecords(kept), known
}

// Writers and outside head checkers receive independently owned records.
func copyConfigFoldRecords(kept []*configKeptEntry) []ConfigFoldRecord {
	if kept == nil {
		return nil
	}
	records := make([]ConfigFoldRecord, len(kept))
	for i, entry := range kept {
		records[i] = configFoldRecordOf(entry)
	}
	return records
}

// The record a head holds for a kept entry.
func configFoldRecordOf(kept *configKeptEntry) ConfigFoldRecord {
	record := kept.foldRecord()
	record.Id = bytes.Clone(record.Id)
	record.Body = bytes.Clone(record.Body)
	return record
}

// A view valid only during verification. Neither byte slice may escape.
func (self *configKeptEntry) foldRecord() ConfigFoldRecord {
	kind := self.entry.GetKind()
	record := ConfigFoldRecord{N: self.n, TimeMs: self.entry.GetTimeMs(), Kind: kind, Body: self.entry.GetBody()}
	if kind == bridge.AuthEntryKindStatement || kind == bridge.AuthEntryKindBase {
		record.Id = self.verdict.StatementId[:]
	}
	return record
}

// Only the client's private page and restart readers compare retained
// records directly. The two wrappers forward CheckHead unchanged. Keep
// the public source contract, including owned records, for every other reader.
func checkConfigLogHead(source ConfigRowsSource, kept []*configKeptEntry, anchorRows *bridge.ProjectionRows, check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	input := configHeadVerification{ConfigHeadCheck: check, kept: kept, anchorRows: anchorRows}
	for reader := source; ; {
		switch typed := reader.(type) {
		case configPrefetchedRowsSource:
			reader = typed.next
		case configRetainedRowsSource:
			reader = typed.next
		case *configClientRowsSource:
			return typed.checkHead(input)
		case *configClientStoredLog:
			return typed.checkHead(input)
		default:
			check.Folded = copyConfigFoldRecords(kept)
			return source.CheckHead(check)
		}
	}
}

// L(folded_through), the log-derived rows a new base's head compiles with (DESIGN-DETAILS 5.2.2): base 1's from the
// Genesis, which the log before it holds nothing of; the previous base's rows when the fold did not move; else this
// reader's state at folded_through, which StateAt serves from the previous base on (the ft rule keeps it there).
// state is S(n-1), whose newest base is the new base's previous one, as a writer's tip state is.
//
// Then the base compile's rules of its own, each at the new base's retention point, min(the previous base,
// folded_through + 1): each superseded or ended forwarding Delegation's row whose supersession or end the point passes
// by 4,096 leaves (QD-648), and so does each removed repo admin's row whose removal lies before the point (QD-743,
// aclRowsKeptAt). The writer folds through this and every full reader checks its compile through it, so every reader
// drops a row at the same base, and a rows-only reader or a new device takes the rows that already dropped it.
func (self *ConfigLog) foldRows(state *ConfigState, header *bridge.ProjectionHeader) (*ConfigCompileRows, error) {
	if state.base == nil {
		return configGenesisCompileRows(state.genesis, state.genesisChain), nil
	}
	rows, folded, err := self.foldSource(state, header.GetFoldedThrough())
	if err != nil {
		return nil, err
	}
	var compileRows *ConfigCompileRows
	if folded != nil {
		compileRows = ConfigCompileRowsOf(folded)
	} else {
		if compileRows, err = configCompileRowsFromRows(rows); err != nil {
			return nil, err
		}
		compileRows.recoveryBodies = state.base.recoveryBodies
	}
	retentionPoint := configRetentionPointAt(state.base, header.GetFoldedThrough())
	compileRows.Delegations = configKeptDelegationRows(compileRows.Delegations, retentionPoint)
	compileRows.AclStatements = aclRowsKeptAt(compileRows.AclStatements, retentionPoint)
	return compileRows, nil
}

// foldRows for a reader that opens no head (checkBaseLogPart), and the time of the newest record the fold holds, 0 where
// the fold did not move and so its base before dropped already what that time ends. The acl statements can be most of a
// base, so they are the log's own and not a copy: the caller must not change them.
func (self *ConfigLog) foldLogRows(state *ConfigState, header *bridge.ProjectionHeader) (*ConfigCompileRows, int64, error) {
	if state.base == nil {
		return configGenesisCompileRows(state.genesis, state.genesisChain), 0, nil
	}
	rows, folded, err := self.foldSource(state, header.GetFoldedThrough())
	if err != nil {
		return nil, 0, err
	}
	var acl *protocol.AclRows
	headTimeMs := int64(0)
	switch {
	case folded != nil:
		rows, acl, headTimeMs = folded.logRows(), folded.aclRows, folded.timeMs
	case self.indexedReplay:
		acl = self.indexedAcl
	default:
		if acl, err = configRowsAcl(rows); err != nil {
			return nil, 0, err
		}
	}
	retentionPoint := configRetentionPointAt(state.base, header.GetFoldedThrough())
	compileRows := configCompileLogRows(rows)
	compileRows.Delegations = configKeptDelegationRows(compileRows.Delegations, retentionPoint)
	compileRows.AclStatements = aclRowsKeptAt(acl, retentionPoint)
	return compileRows, headTimeMs, nil
}

// What a base after state's newest one folds through foldedThrough: that base's own rows where the fold did not move,
// else this reader's state there. The other is nil.
func (self *ConfigLog) foldSource(state *ConfigState, foldedThrough uint64) (*bridge.ProjectionRows, *ConfigState, error) {
	if foldedThrough == state.base.header.GetFoldedThrough() {
		rowsBytes, found := self.baseRows[[sha256.Size]byte(state.base.header.GetRowsSha256())]
		if self.indexedReplay {
			rowsBytes, found = self.indexedLogRows, self.indexedLogRows != nil
		}
		if !found {
			return nil, nil, errors.New("the previous base's rows are not kept")
		}
		rows := &bridge.ProjectionRows{}
		if err := proto.Unmarshal(rowsBytes, rows); err != nil {
			return nil, nil, err
		}
		return rows, nil, nil
	}
	chain, ok := state.chainAt(foldedThrough)
	if !ok {
		return nil, nil, fmt.Errorf("A_%d is not kept", foldedThrough)
	}
	folded, err := state.StateAt(&bridge.AuthPin{Version: foldedThrough, Chain: chain[:]})
	return nil, folded, err
}

// The state a base's rows give, before the tail re-applies and before the head's facts are held: its rows replace
// previous's, its pins move on, and its proposals and replay ring are the rows', which the tail advances
// (DESIGN-DETAILS 5.2.3). Returns the builder and the rows as parsed.
func (self *ConfigLog) stateFromBase(previous *ConfigState, kept *configKeptEntry, header *bridge.ProjectionHeader, rowsBytes []byte) (*configStateBuilder, *bridge.ProjectionRows, error) {
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(rowsBytes, rows); err != nil {
		return nil, nil, fmt.Errorf("rows: %w", err)
	}
	next, err := self.stateFromProjection(previous, kept, header, rows, nil)
	if err != nil {
		return nil, nil, err
	}
	return next, rows, nil
}

// Builds the state at a base from its decoded rows before applying the tail.
func (self *ConfigLog) stateFromProjection(previous *ConfigState, kept *configKeptEntry, header *bridge.ProjectionHeader, rows *bridge.ProjectionRows, acl *protocol.AclRows) (*configStateBuilder, error) {
	next := newConfigStateBuilder(previous, kept.n, kept.chain, kept.entry.GetTimeMs())
	state := next.state
	// Loading even signed projection rows is not independently replaying them. Only applyBase can extend that proof.
	state.authReplayVerified = false
	if err := configLoadRowsWithAcl(state, rows, acl); err != nil {
		return nil, err
	}
	foldedThrough := header.GetFoldedThrough()
	for i, ringEntry := range state.ring {
		if foldedThrough < ringEntry.n || configStatementWindow <= foldedThrough-ringEntry.n {
			return nil, fmt.Errorf("rows: ring[%d] at %d is outside the 4,096 entries through %d", i, ringEntry.n, foldedThrough)
		}
	}
	state.previousBase = previous.base
	state.base = &configBase{n: kept.n, chain: kept.chain, timeMs: kept.entry.GetTimeMs(), header: header}
	state.threshold = header.GetThreshold()
	state.settings = configRowsSettingsOrDefault(rows.GetSettings())
	if aclListenersRepoStands(state.aclRows.GetRepos()) && !state.AuthFeatureOn(AuthFeatureListeners) {
		return nil, fmt.Errorf("rows: %w: listeners repo", ErrAuthFeatureOff)
	}
	if len(state.roleRights)+len(state.roleFollows) != 0 && !state.AuthFeatureOn(AuthFeatureTeamRoles) {
		return nil, fmt.Errorf("rows: %w: role_rights", ErrAuthFeatureOff)
	}
	state.headSettings, state.headSettingsKnown, state.headVersioningRules = nil, false, nil
	state.headSettingsRecordSha256, state.headVersioningRulesRecordSha256, state.bridgeBlockRecordSha256 = nil, nil, nil
	state.headPolicySha256, state.headBridgeAdminSha256 = nil, nil
	next.membersOwned, next.sidecarsOwned, next.delegationsOwned, next.keysOwned, next.proposalsOwned = true, true, true, true, true
	next.indexersOwned = true
	next.tagClaimsOwned = true
	next.roleRightsOwned = state.roleRights != nil
	next.roleFollowsOwned = state.roleFollows != nil
	// The builder owns each new index and every row it contains. Empty
	// indexes have no changed row to count toward the shrink check.
	next.membersCopied.all = len(state.members) != 0
	next.sidecarsCopied.all = len(state.sidecars) != 0
	next.delegationsCopied.all = len(state.delegations) != 0
	next.keysCopied.all = len(state.keys) != 0
	// rows whose acl part does not build are no state; the state's own acl part builds later, on first use, once the
	// tail has re-applied
	if _, err := NewAclState(state.aclRows, state); err != nil {
		return nil, err
	}
	return next, nil
}

// Holds what a full reader's head check found on the state a base's rows give: the head's ServiceSettings, to which
// the rows' settings must compile (DESIGN-DETAILS 5.2.3), and its VersioningRules, each beside its Signed bytes' hash,
// which the next base's check reads to know a record its head carries (QD-1207), and the BridgeBlock readers hold
// (QD-1205). A rows-only reader opens no head, so its head-only settings are unknown and it holds no record.
func (self *ConfigLog) holdHeadFacts(state *ConfigState, rows *bridge.ProjectionRows, facts *ConfigHeadFacts) error {
	if self.rowsOnly {
		state.headSettings, state.headSettingsKnown, state.headVersioningRules = nil, false, nil
		state.headSettingsRecordSha256, state.headVersioningRulesRecordSha256, state.bridgeBlockRecordSha256 = nil, nil, nil
		state.headPolicySha256, state.headBridgeAdminSha256 = nil, nil
		return nil
	}
	if facts == nil {
		facts = &ConfigHeadFacts{}
	}
	if !configRowsSettingsMatch(rows.GetSettings(), facts.Settings) {
		return errors.New("rows: settings are not the config head's")
	}
	state.recoveryBodies = facts.recoveryBodies
	state.base.recoveryBodies = facts.recoveryBodies
	state.headSettings, state.headSettingsKnown, state.headVersioningRules = facts.Settings, true, facts.VersioningRules
	state.headSettingsRecordSha256 = bytes.Clone(facts.settingsRecordSha256)
	state.headVersioningRulesRecordSha256 = bytes.Clone(facts.versioningRulesRecordSha256)
	state.bridgeBlockRecordSha256 = bytes.Clone(facts.bridgeBlockRecordSha256)
	state.headPolicySha256, state.headBridgeAdminSha256 = bytes.Clone(facts.policySha256), bytes.Clone(facts.bridgeAdminSha256)
	return nil
}

// Indexes a base's rows into state, refusing rows a reader cannot hold: a malformed or repeated id, an admission
// naming neither a member nor tags or both, a bad identity key, acl bytes that do not build, or a ring out of order.
func configLoadRows(state *ConfigState, rows *bridge.ProjectionRows) error {
	return configLoadRowsWithAcl(state, rows, nil)
}

// Builds the state's indexes from the projection, decoding its acl when the caller has not supplied one.
func configLoadRowsWithAcl(state *ConfigState, rows *bridge.ProjectionRows, acl *protocol.AclRows) error {
	for i, scope := range rows.GetTeamScopes() {
		if err := configCheckTeamScope(scope); err != nil {
			return err
		}
		if i > 0 && rows.TeamScopes[i-1].GetLabel() >= scope.GetLabel() {
			return fmt.Errorf("%w: team_scopes labels repeat or are out of order", ErrConfigRowsMalformed)
		}
	}
	state.teamScopes = rows.GetTeamScopes()
	// rows hold no bridge statement, only BridgeRows' egress modes and approved routes' ids in their acl part (QD-764):
	// the fold starts empty at a base and the base's tail re-applies (bridge_statement.go)
	state.bridge = nil
	state.members = make(map[Id]*bridge.MemberRow, len(rows.GetMembers()))
	for i, member := range rows.GetMembers() {
		memberId, err := IdFromBytes(member.GetMemberId())
		if err != nil {
			return fmt.Errorf("rows: members[%d].member_id", i)
		}
		if state.members[memberId] != nil {
			return fmt.Errorf("rows: members[%d] repeats a member", i)
		}
		state.members[memberId] = member
	}
	state.sidecars = make(map[Id]*bridge.SidecarRow, len(rows.GetSidecars()))
	for i, sidecar := range rows.GetSidecars() {
		sidecarId, err := IdFromBytes(sidecar.GetSidecarId())
		if err != nil {
			return fmt.Errorf("rows: sidecars[%d].sidecar_id", i)
		}
		if state.sidecars[sidecarId] != nil {
			return fmt.Errorf("rows: sidecars[%d] repeats a sidecar", i)
		}
		_, untagged := configRowMember(sidecar)
		if untagged == (0 < len(sidecar.GetTagIds())) {
			return fmt.Errorf("rows: sidecars[%d] names neither a member nor tags, or both", i)
		}
		for _, tagId := range sidecar.GetTagIds() {
			if len(tagId) != len(Id{}) {
				return fmt.Errorf("rows: sidecars[%d].tag_ids", i)
			}
		}
		// the row holds the key's hash (D-TEAM-44); the key is the Genesis's or the store's (ConfigState.IdentityKey)
		identityKeySha256 := sidecar.GetIdentityKeySha256()
		genesisDevice := bytes.Equal(sidecar.GetSidecarId(), state.genesis.GetOwnerSidecarId())
		if len(identityKeySha256) != bridge.SigningKeyHashSize && !(len(identityKeySha256) == 0 && genesisDevice) {
			return fmt.Errorf("rows: sidecars[%d].identity_key_sha256", i)
		}
		if !configIdentityRowAlgValid(sidecar, genesisDevice) {
			return fmt.Errorf("rows: sidecars[%d].identity_alg", i)
		}
		state.sidecars[sidecarId] = sidecar
	}
	state.delegations = make(map[string]*bridge.DelegationRow, len(rows.GetDelegations()))
	for i, delegation := range rows.GetDelegations() {
		if len(delegation.GetDelegationId()) != configDelegationIdByteCount {
			return fmt.Errorf("rows: delegations[%d].delegation_id", i)
		}
		if state.delegations[string(delegation.GetDelegationId())] != nil {
			return fmt.Errorf("rows: delegations[%d] repeats a Delegation", i)
		}
		state.delegations[string(delegation.GetDelegationId())] = delegation
	}
	state.keys = make(map[string]*bridge.KeyRow, len(rows.GetRegisteredKeys()))
	for i, key := range rows.GetRegisteredKeys() {
		if len(key.GetKeyId()) == 0 {
			return fmt.Errorf("rows: registered_keys[%d].key_id", i)
		}
		if state.keys[string(key.GetKeyId())] != nil {
			return fmt.Errorf("rows: registered_keys[%d] repeats a key", i)
		}
		state.keys[string(key.GetKeyId())] = key
	}
	if acl == nil {
		acl = &protocol.AclRows{}
		if err := proto.Unmarshal(rows.GetAcl(), acl); err != nil {
			return fmt.Errorf("rows: acl: %w", err)
		}
	}
	state.aclRows = acl
	state.retainGrantActions()
	if err := configCheckRowsSettings(rows.GetSettings()); err != nil {
		return err
	}
	state.proposals = make(map[[sha256.Size]byte]*configProposal, len(rows.GetProposals()))
	for i, row := range rows.GetProposals() {
		if len(row.GetProposalId()) != sha256.Size {
			return fmt.Errorf("rows: proposals[%d].proposal_id", i)
		}
		proposalId := [sha256.Size]byte(row.GetProposalId())
		if state.proposals[proposalId] != nil {
			return fmt.Errorf("rows: proposals[%d] repeats a proposal", i)
		}
		// the rows' own features, since this state's base and settings are still the previous base's here
		statement, err := state.proposalRowStatement(row, AuthFeature(rows.GetSettings().GetAuthFeatures()))
		if err != nil {
			return fmt.Errorf("rows: proposals[%d]: %w", i, err)
		}
		state.proposals[proposalId] = &configProposal{id: proposalId, row: row, statement: statement}
	}
	state.ring = make([]configRingEntry, 0, len(rows.GetRing()))
	for i, row := range rows.GetRing() {
		if len(row.GetStatementId()) != configRetainedIdSize {
			return fmt.Errorf("rows: ring[%d].statement_id of %d bytes", i, len(row.GetStatementId()))
		}
		if 0 < i && row.GetN() <= rows.GetRing()[i-1].GetN() {
			return fmt.Errorf("rows: ring[%d] out of position order", i)
		}
		state.ring = append(state.ring, configRingEntry{n: row.GetN(), id: [configRetainedIdSize]byte(row.GetStatementId())})
	}
	state.indexers = make(map[configIndexerKey]*bridge.IndexerRow, len(rows.GetIndexers()))
	for i, row := range rows.GetIndexers() {
		scope := protocol.IndexerScope(row.GetScope())
		switch scope {
		case protocol.IndexerScope_INDEXER_SCOPE_NETWORK, protocol.IndexerScope_INDEXER_SCOPE_MEMBER:
		case protocol.IndexerScope_INDEXER_SCOPE_HOSTED:
			// where the storage comes from (config_indexer.go's file header): nothing but its device
			if _, err := IdFromBytes(row.GetSigner()); row.GetStore() || len(row.GetEnclaveId()) != 0 ||
				len(row.GetSealedServices()) != 0 || row.GetAt() == 0 || err != nil {
				return fmt.Errorf("rows: indexers[%d]: a hosted designation out of form", i)
			}
		default:
			return fmt.Errorf("rows: indexers[%d].scope %d", i, row.GetScope())
		}
		if row.GetStore() {
			if _, err := IdFromBytes(row.GetSigner()); scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || len(row.GetEnclaveId()) != 0 || row.GetAt() == 0 || err != nil {
				return fmt.Errorf("rows: indexers[%d]: store requires network scope, signer and position", i)
			}
		}
		if !configIndexerRowMailFits(row) {
			return fmt.Errorf("rows: indexers[%d] gives mail to no enclave", i)
		}
		key := configIndexerKey{scope: scope}
		if len(row.GetEnclaveId()) != 0 {
			// an enclave's designation (DESIGN-COMPUTE §11.10): network scope, no sidecar
			enclaveId, err := IdFromBytes(row.GetEnclaveId())
			if err != nil || len(row.GetSidecarId()) != 0 || scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
				return fmt.Errorf("rows: indexers[%d] names an enclave out of form", i)
			}
			key.enclaveId = enclaveId
		} else {
			sidecarId, err := IdFromBytes(row.GetSidecarId())
			if err != nil {
				return fmt.Errorf("rows: indexers[%d].sidecar_id", i)
			}
			key.sidecarId = sidecarId
		}
		if state.indexers[key] != nil {
			return fmt.Errorf("rows: indexers[%d] repeats a designation", i)
		}
		state.indexers[key] = row
	}
	state.tagClaims = make(map[Id]*bridge.TagClaimRow, len(rows.GetTagClaims()))
	for i, row := range rows.GetTagClaims() {
		tagId, err := IdFromBytes(row.GetTagId())
		if err != nil || state.tagClaims[tagId] != nil {
			return fmt.Errorf("rows: tag_claims[%d] names no tag, or one twice", i)
		}
		if _, err := IdFromBytes(row.GetMemberId()); (err == nil) == row.GetAdmins() {
			return fmt.Errorf("rows: tag_claims[%d] is claimed by a member or by the admins, not both or neither", i)
		}
		state.tagClaims[tagId] = row
	}
	if err := configLoadRoleRights(state, rows.GetRoleRights()); err != nil {
		return err
	}
	if err := configLoadRoleFollows(state, rows.GetRoleFollows()); err != nil {
		return err
	}
	return configLoadHostedMerges(state, rows.GetHostedMerges())
}

// tail_verdicts' bytes for the verdicts of the entries folded_through+1.. in order: entry folded_through+1+j at bits 2j
// and 2j+1 of byte j/4, bit 0 the byte's least significant, padding bits 0, empty for no entry (DESIGN-DETAILS 5.2.2).
func configEncodeTailVerdicts(verdicts []uint8) []byte {
	if len(verdicts) == 0 {
		return nil
	}
	data := make([]byte, (2*len(verdicts)+7)/8)
	for j, verdict := range verdicts {
		data[j/4] |= (verdict & 3) << (2 * (j % 4))
	}
	return data
}

// The count verdicts tail_verdicts carries, refusing a length other than ceil(2*count/8) bytes, a padding bit set, or
// a 3 (DESIGN-DETAILS 5.2.2).
func configDecodeTailVerdicts(data []byte, count uint64) ([]uint8, error) {
	if uint64(len(data)) != (2*count+7)/8 {
		return nil, fmt.Errorf("tail_verdicts of %d bytes for %d entries", len(data), count)
	}
	verdicts := make([]uint8, count)
	for j := uint64(0); j < count; j += 1 {
		verdict := (data[j/4] >> (2 * (j % 4))) & 3
		if verdict == configTailNever {
			return nil, fmt.Errorf("tail_verdicts carries a 3 for its entry %d", j)
		}
		verdicts[j] = verdict
	}
	if used := count % 4; used != 0 && data[len(data)-1]&(byte(0xff)<<(2*used)) != 0 {
		return nil, errors.New("tail_verdicts sets a padding bit")
	}
	return verdicts, nil
}

// Whether a statement entry is an AuthorityProposal or an AuthorityCosign, the only entries a 2 may name.
func configEntryProposes(entry *bridge.AuthEntry) bool {
	if entry.GetKind() != bridge.AuthEntryKindStatement {
		return false
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return false
	}
	switch bridge.SignedType(signed.GetType()) {
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
		return true
	}
	return false
}

// DESIGN-DETAILS 5.2.3's rules for a base at n after previous, nil for none: folded_through is the previous base's or
// at least that base's position; at most 4,096 entries stay unfolded; and tail_verdicts covers exactly the tail, a 0
// at each BASE, a 2 only on an AuthorityProposal or AuthorityCosign, and this reader's own verdict wherever it holds
// one. Returns the tail's verdicts, entry folded_through+1+j at j.
func (self *ConfigLog) checkBaseTail(previous *configBase, header *bridge.ProjectionHeader, n uint64) ([]uint8, error) {
	foldedThrough := header.GetFoldedThrough()
	if n <= foldedThrough {
		return nil, fmt.Errorf("folded_through %d at position %d", foldedThrough, n)
	}
	if previous != nil {
		previousFoldedThrough := previous.header.GetFoldedThrough()
		if foldedThrough != previousFoldedThrough && foldedThrough < previous.n {
			return nil, fmt.Errorf("folded_through %d is neither the previous base's %d nor at or past that base at %d",
				foldedThrough, previousFoldedThrough, previous.n)
		}
	}
	tailCount := n - 1 - foldedThrough
	if configTailMax < tailCount {
		return nil, fmt.Errorf("%d entries unfolded, past %d", tailCount, configTailMax)
	}
	verdicts, err := configDecodeTailVerdicts(header.GetTailVerdicts(), tailCount)
	if err != nil {
		return nil, err
	}
	for k := foldedThrough + 1; k < n; k += 1 {
		verdict := verdicts[k-foldedThrough-1]
		kept := self.keptEntry(k)
		switch {
		case kept == nil:
			return nil, fmt.Errorf("the tail's entry %d is not kept", k)
		case kept.entry.GetKind() == bridge.AuthEntryKindBase && verdict != configTailRefused:
			return nil, fmt.Errorf("tail_verdicts carries %d for the base at %d", verdict, k)
		case verdict == configTailCompleted && !configEntryProposes(kept.entry):
			return nil, fmt.Errorf("tail_verdicts carries a completion at %d, which is no proposal or cosign", k)
		case kept.verdictHeld && verdict != kept.verdict.tailBits():
			return nil, fmt.Errorf("tail_verdicts carries %d at %d, where this reader's verdict is %d", verdict, k, kept.verdict.tailBits())
		}
	}
	return verdicts, nil
}

// DESIGN-DETAILS 5.2.4's Reapply over the tail folded_through+1..n-1 on next, by verdicts: each entry with a 1 or a 2
// applies its effect again on the state being built, a 0 nothing, and a BASE only its own shrinks as its
// shrunk_repo_ids carry them (QD-746), and nothing is judged, no signature, no header, no signer's standing, no type
// rule. What an effect derives from state, a row's signer, an acl statement's fold inputs, a proposal's kind, is
// recomputed on the state being rebuilt, which every verifier holds alike; the verdict and the completion come from
// verdicts alone. Each entry's effect lands at its own position. take records the verdicts on entries this reader held
// none for, as a new device takes its first base's; a dry run, api's CheckBase, records nothing. An error is a tail
// entry carried as taking effect that is no statement or tick this log reads, or a BASE that does not parse: the base
// lied, a fork.
func (self *ConfigLog) reapplyTail(next *configStateBuilder, foldedThrough uint64, n uint64, verdicts []uint8, take bool) error {
	state := next.state
	baseN, baseChain, baseTimeMs := state.n, state.chain, state.timeMs
	defer func() {
		state.n, state.chain, state.timeMs = baseN, baseChain, baseTimeMs
	}()
	for k := foldedThrough + 1; k < n; k += 1 {
		kept := self.keptEntry(k)
		if kept == nil {
			return fmt.Errorf("the tail's entry %d is not kept", k)
		}
		verdict := verdicts[k-foldedThrough-1]
		taken := take && !kept.verdictHeld
		if taken {
			kept.verdictHeld = true
			// the refusal of a spend this reader could not judge ends here
			kept.verdict.Refusal = nil
			if verdict == configTailRefused && kept.entry.GetKind() != bridge.AuthEntryKindBase {
				kept.verdict.Refusal = fmt.Errorf("%w: at its own position, as base %d's tail_verdicts carry", ErrConfigRefused, n)
			}
		}
		if kept.entry.GetKind() == bridge.AuthEntryKindBase {
			// its rows are superseded, but its own shrinks happened at its position: they land there again, so a base
			// that keeps a fold below it lowers no repo's holders_shrunk_at (QD-746)
			state.n, state.chain, state.timeMs = k, kept.chain, kept.entry.GetTimeMs()
			if err := configReapplyBaseShrinks(next, kept); err != nil {
				return err
			}
			continue
		}
		if verdict == configTailRefused {
			continue
		}
		if len(kept.entry.GetPrevChain()) != sha256.Size {
			return fmt.Errorf("the tail's entry %d has no prev_chain", k)
		}
		// what the effect derives is judged on the state rebuilt through k-1, and the effect lands at k
		state.n, state.chain, state.timeMs = k-1, [sha256.Size]byte(kept.entry.GetPrevChain()), kept.entry.GetTimeMs()
		view := next.snapshot()
		state.n, state.chain = k, kept.chain
		switch kept.entry.GetKind() {
		case bridge.AuthEntryKindStatement:
			statement, err := self.reapplyStatement(next, view, kept, verdict)
			if err != nil {
				return err
			}
			if taken {
				// as an entry this reader judged keeps it, for what is read back from the entries: an answer delivered to
				// a requester, an activation's approvals, a denial the bridges hold
				kept.statement = statement
				kept.verdict.SignedType, kept.verdict.StatementId = statement.signedType, statement.id
				if verdict == configTailCompleted {
					kept.verdict.CompletedProposalId = configCompletedProposalId(statement)
				}
			}
		case bridge.AuthEntryKindTick:
			tick, activations, err := self.reapplyTick(next, view, kept)
			if err != nil {
				return err
			}
			if taken {
				kept.tick, kept.activations = tick, activations
			}
		default:
			return fmt.Errorf("the tail's entry %d of kind %d took effect", k, kept.entry.GetKind())
		}
	}
	return nil
}

// One tail statement's re-application by its verdict (DESIGN-DETAILS 5.2.4's Reapply): an AuthorityProposal at 2
// applies its statement with the proposer as signer, at 1 opens its row with the kind it takes on the rebuilt state;
// an AuthorityCosign at 2 applies its proposal's statement with the row's signers and the cosigner and closes the row,
// at 1 adds the cosigner; anything else applies as its type's apply says. An effect the rebuilt rows no longer allow
// ends at this base, logged, and the statement still joins the replay ring.
func (self *ConfigLog) reapplyStatement(next *configStateBuilder, view *ConfigState, kept *configKeptEntry, verdict uint8) (*configStatement, error) {
	statement, err := configParseStatementUnverified(kept.entry)
	if err != nil {
		return nil, fmt.Errorf("the tail's entry %d took effect and is no statement this log reads: %w", kept.n, err)
	}
	waiting := view.waitingCodes()
	var effectErr error
	switch body := statement.body.(type) {
	case *protocol.AuthorityProposal:
		proposed, err := configProposedStatement(body, statement.signers, statement.n, statement.timeMs)
		if err != nil {
			effectErr = err
			break
		}
		if verdict == configTailCompleted {
			configDeriveStatement(view, proposed)
			statement.completes = proposed
		} else {
			statement.proposed = proposed
			statement.proposalKind = configReapplyProposalKind(view, statement.signers[0], proposed)
		}
		effectErr = configApplyProposal(next, statement)
	case *protocol.AuthorityCosign:
		if len(body.GetProposalId()) != sha256.Size {
			effectErr = fmt.Errorf("%w: a proposal_id of %d bytes", ErrConfigRule, len(body.GetProposalId()))
			break
		}
		proposal := next.proposal([sha256.Size]byte(body.GetProposalId()))
		if proposal == nil || proposal.closedAt != 0 {
			effectErr = fmt.Errorf("%w: the proposal is not open on the rebuilt rows", ErrConfigRule)
			break
		}
		proposed := *proposal.statement
		proposed.signers = append(slices.Clone(proposal.statement.signers), statement.signers[0])
		proposed.n, proposed.timeMs = statement.n, statement.timeMs
		if verdict == configTailCompleted {
			configDeriveStatement(view, &proposed)
			statement.completes = &proposed
		} else {
			statement.proposed = &proposed
		}
		effectErr = configApplyCosign(next, statement)
	default:
		configDeriveStatement(view, statement)
		effectErr = configApplyStatement(next, statement, true)
	}
	if effectErr != nil {
		self.log.Infof("[config]%s entry %d's effect ends at the base: %v", self.networkId, kept.n, effectErr)
	}
	configCloseWaitingCodes(next, waiting)
	configAdvanceShrinks(view, next, configEntryEffects(statement, nil))
	next.addRing(statement.n, statement.id)
	return statement, nil
}

// One tail tick's re-application (DESIGN-DETAILS 5.2.4's Reapply): each reaped admission revoked at the tick, then
// each activated proposal open on the rebuilt state closed and its statement applied there with the row's signers,
// the window not judged again. An activation of a proposal the rebuilt rows do not hold open ends at this base.
func (self *ConfigLog) reapplyTick(next *configStateBuilder, view *ConfigState, kept *configKeptEntry) (*bridge.ApiTick, []configActivation, error) {
	tick := &bridge.ApiTick{}
	if err := proto.Unmarshal(kept.entry.GetBody(), tick); err != nil {
		return nil, nil, fmt.Errorf("the tail's tick %d took effect and does not parse: %w", kept.n, err)
	}
	activations := []configActivation{}
	for _, proposalId := range tick.GetActivatedProposalIds() {
		if len(proposalId) != sha256.Size {
			continue
		}
		proposal := next.proposal([sha256.Size]byte(proposalId))
		if proposal == nil || proposal.closedAt != 0 {
			self.log.Infof("[config]%s tick %d's activation ends at the base: no open proposal", self.networkId, kept.n)
			continue
		}
		statement := *proposal.statement
		statement.n, statement.timeMs, statement.activated = kept.n, kept.entry.GetTimeMs(), true
		configDeriveStatement(view, &statement)
		activations = append(activations, configActivation{proposalId: [sha256.Size]byte(proposalId), statement: &statement})
	}
	waiting := view.waitingCodes()
	if err := configApplyTick(next, tick, activations); err != nil {
		self.log.Infof("[config]%s tick %d's effect ends at the base: %v", self.networkId, kept.n, err)
	}
	configCloseWaitingCodes(next, waiting)
	configAdvanceShrinks(view, next, configEntryEffects(nil, activations))
	return tick, activations, nil
}

// A statement entry as its body says, its signers read from Signed's signer_id and key_id with no signature checked
// (§6.9's Signers): what Reapply applies, since the verdict that it took effect is the base's.
func configParseStatementUnverified(entry *bridge.AuthEntry) (*configStatement, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return nil, err
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return nil, fmt.Errorf("type %d", signed.GetType())
	}
	message, err := ParseConfigStatement(purpose, signedType, signed.GetBody())
	if err != nil {
		return nil, err
	}
	headerMessage, ok := message.(configHeaderMessage)
	if !ok || headerMessage.GetHeader() == nil {
		return nil, fmt.Errorf("%s carries no StatementHeader", signedType)
	}
	signer, err := configSignerOf(signed)
	if err != nil {
		return nil, err
	}
	return &configStatement{
		signedType: signedType,
		purpose:    purpose,
		body:       message,
		bodyBytes:  signed.GetBody(),
		header:     headerMessage.GetHeader(),
		id:         bridge.SignedBytesSha256(purpose, signedType, signed.GetBody()),
		signers:    []ConfigSigner{signer},
		n:          entry.GetN(),
		timeMs:     entry.GetTimeMs(),
		signed:     signed,
	}, nil
}

// The signer Signed names by its ids' lengths alone, no key looked up and no signature checked (§6.9's Signers): a
// sidecar's identity key, a member's recovery key by the hash key_id carries, or a Delegation's key.
func configSignerOf(signed *bridge.Signed) (ConfigSigner, error) {
	signerIdSize, keyIdSize := len(signed.GetSignerId()), len(signed.GetKeyId())
	switch {
	case signerIdSize == len(Id{}) && keyIdSize == 0:
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: Id(signed.GetSignerId())}, nil
	case signerIdSize == len(Id{}) && keyIdSize == bridge.SigningKeyHashSize:
		return ConfigSigner{Kind: ConfigSignerRecovery, MemberId: Id(signed.GetSignerId()), RecoveryKeySha256: bytes.Clone(signed.GetKeyId())}, nil
	case signerIdSize == configDelegationIdByteCount && keyIdSize == sha256.Size:
		return ConfigSigner{Kind: ConfigSignerDelegation, DelegationId: bytes.Clone(signed.GetSignerId())}, nil
	}
	return ConfigSigner{}, fmt.Errorf("signer_id of %d bytes and key_id of %d", signerIdSize, keyIdSize)
}

// Recomputes on view, the state rebuilt through the entry before, what a statement's apply reads that its check
// derives. The check's own verdict counts for nothing here, the base's does. A row's signer keeps its rule: its type's
// check finds it on the rebuilt state, and where that check refuses there it falls back to the statement's first
// signer. An acl statement runs no check (QD-954): it takes the verdict its body and signers give
// (configAclBodyVerdict), and ACL's ReapplyStatement derives every other fold input on the rows it folds into, so a
// head change that would make ACL's check refuse on the rebuilt rows changes no fold but through those rows.
func configDeriveStatement(view *ConfigState, statement *configStatement) {
	statement.rowSigner, statement.aclVerdict = ConfigSigner{}, nil
	if statement.signedType>>8 == 0x11 {
		statement.aclVerdict = configAclBodyVerdict(statement)
	} else {
		_ = configCheckStatement(view, statement)
	}
	if statement.rowSigner.Kind == 0 && 0 < len(statement.signers) {
		statement.rowSigner = statement.signers[0]
	}
}

// An acl statement's verdict as its body and signers give it, which a re-application passes ACL's ReapplyStatement in
// place of a check (DESIGN-DETAILS 5.7's acl_statement.go line): the signer the rows keep, its first signer's
// sidecar_id as ACL's check keeps it, and an OwnerConfirm's target (ACL's aclBodyVerdict). ReapplyStatement reads
// nothing else of it and derives the rest.
func configAclBodyVerdict(statement *configStatement) *AclStatementVerdict {
	return aclBodyVerdict(configAclStatement(statement))
}

// The kind an AuthorityProposal that took effect and stayed open takes on the rebuilt state (DESIGN-DETAILS 5.2.3: fixed
// when it takes effect, from the signer's kind and the member's AdminSet standing): an agents' enclave's admission is
// the enclave kind, from the statement alone (configEnclaveProposal, QD-1533); a device's other proposals are k of n; a
// recovery key's is k of n for an AdminSet member and one who holds a right (config_rights.go, whose statement closes
// the recoveries it would change), and otherwise recovery-scoped, since outside those a key's proposal took effect only
// with self_admit off. No kind reads self_admit once fixed, so a base whose own head changes
// the setting changes no kind in its tail (QD-1034 took out the restored kinds, which read it).
func configReapplyProposalKind(view *ConfigState, proposer ConfigSigner, proposed *configStatement) bridge.ProposalKind {
	if configEnclaveProposal(proposed) {
		return bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE
	}
	if proposer.Kind != ConfigSignerRecovery {
		return bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY
	}
	if kind, err := view.recoveryProposalKind(proposer, proposed); err == nil {
		return kind
	}
	if view.memberProtected(proposer.MemberId) {
		return bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY
	}
	return bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED
}
