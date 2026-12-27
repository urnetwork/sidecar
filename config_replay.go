// §7.9's retention row for a reader that did not walk the log from genesis: a new device, one restarting from what it
// kept, or one that fell behind the retention point (DESIGN-DETAILS 5.2.4's StartAtBase). It starts at the newest base
// b it holds: checks the fold rule against the base before it and the tail cap, and verifies b's signature under a
// config writer at S(b-1) as it rebuilds that state, b's rows with b's tail re-applied by b's verdicts, or the genesis
// state when no base precedes b (QD-1192); for a full reader, checks b's config head as its anchor (the head's genesis
// is the log's, its records equal every held entry through folded_through, and the chain recomputed from the genesis
// through the head's records, bases included, reaches the first held entry, the head's pushes judged by descent under
// the identity keys that rebuilt state admits, QD-814 and QD-1192); then loads b's rows and re-applies the tail
// folded_through+1..b-1 by b's tail_verdicts, judging nothing, taking every verdict there from the base, and applies
// b+1 on as a long-running reader does. So a new device reaches a long-running reader's S(b) without judging a tail it
// could only judge on b's head (questions team-m2-02-new-device-tail-verdicts and the replay ring's, which
// DESIGN-DETAILS 5.1 answers).
//
// A long-running reader judges b's signer at S(b-1), and b's rows alone are S(folded_through)'s: a writer keeps the
// fold below its own admission when it publishes a policy-only base, as a personal network's second owner device does
// saving an ACL document, and a writer revoked after the fold point is still standing in them. So the signer is judged
// on the rows with the tail re-applied, which takes every base a long-running reader takes and refuses the ones it
// forks on, a base by a sidecar those rows never admitted among them (TestE2eControlPlaneConcurrencyColdGate's
// finding; config_replay_base_signer_test.go). The tail then re-applies twice at a start on a base that keeps one: once
// to judge the signer, before the head's facts are held, and once to build S(b), after.
//
// A new device holds no verdict for the entries b's rows fold: it keeps their bytes for the head check and the next
// base's fold, and its replay ring is b's rows' plus the tail's. A rows-only reader keeps the signing keys those entries
// carry too, which b's rows name by hash and nothing else gives a gate (keepEntrySigningKey).
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A rows source that serves what a ConfigRetained kept before asking the next source, whose head check it always
// uses.
type configRetainedRowsSource struct {
	rows map[[sha256.Size]byte][]byte
	next ConfigRowsSource
	// A sealed restart or private follower page opens each value in a fresh allocation
	// and keeps all check callbacks inside the follower.
	privateRestart bool
}

// External retained values may be reused once replay returns. A sealed
// source instead gives the log the allocation it just read from scratch.
func (self configRetainedRowsSource) ownBytes(raw []byte) []byte {
	if self.privateRestart {
		return raw
	}
	return bytes.Clone(raw)
}

// The kept rows, else the next source's.
func (self configRetainedRowsSource) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	rows, kept, err := self.rawRows(networkId, rowsSha256)
	if kept {
		rows = bytes.Clone(rows)
	}
	return rows, err
}

// The borrowed rows and whether they came from the retained map.
func (self configRetainedRowsSource) rawRows(networkId Id, rowsSha256 []byte) ([]byte, bool, error) {
	if len(rowsSha256) == sha256.Size {
		if rows, found := self.rows[[sha256.Size]byte(rowsSha256)]; found {
			return rows, true, nil
		}
	}
	rows, err := self.next.Rows(networkId, rowsSha256)
	return rows, false, err
}

// The next source's check.
func (self configRetainedRowsSource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	return self.next.CheckHead(check)
}

// A log from what a device kept, as §7.9's new device starts: at the newest base among retained.Entries, then every
// entry after it. rowsSource serves rows retained does not hold and checks the base's config head. An error when the
// kept entries do not chain or hold no base, or when the base fails its checks.
func RestoreConfigLog(settings *ConfigLogSettings, retained *ConfigRetained, rowsSource ConfigRowsSource) (*ConfigLog, error) {
	return restoreConfigLogAbove(settings, retained, rowsSource, nil)
}

// RestoreConfigLog held to floor, a pin this reader held before, nil for none (DESIGN-DETAILS 5.5's far-behind
// reader): a log ending below it is ErrConfigBelowPin; a run holding another A_n at its position is ErrConfigRunRefused;
// and a floor before what the run holds is checked by the base's head, the chain recomputed through its records, so a
// restart is never a silent move onto another chain.
func restoreConfigLogAbove(settings *ConfigLogSettings, retained *ConfigRetained, rowsSource ConfigRowsSource, floor *bridge.AuthPin) (*ConfigLog, error) {
	self, err := NewConfigLog(settings, retained.SignedGenesis)
	if err != nil {
		return nil, err
	}
	if err := self.restore(retained, rowsSource, floor); err != nil {
		return nil, err
	}
	if err := self.checkFloor(floor); err != nil {
		return nil, err
	}
	return self, nil
}

// Whether this log stands at or above floor and holds floor's A_n where it holds a digest there. Nil floor passes.
func (self *ConfigLog) checkFloor(floor *bridge.AuthPin) error {
	if floor == nil {
		return nil
	}
	state := self.state.Load()
	if state.n < floor.GetVersion() {
		return fmt.Errorf("%w: %d below %d", ErrConfigBelowPin, state.n, floor.GetVersion())
	}
	if chain, ok := state.chainAt(floor.GetVersion()); ok && !bytes.Equal(chain[:], floor.GetChain()) {
		runError := &ConfigRunError{N: floor.GetVersion(), RemoteChain: chain, Reason: "a second A_n at the reader's own pin"}
		if len(floor.GetChain()) == sha256.Size {
			runError.LocalChain, runError.HasLocalChain = [sha256.Size]byte(floor.GetChain()), true
		}
		self.log.Errorf("[config]%s restart refused at %d: %s", self.networkId, floor.GetVersion(), runError.Reason)
		return runError
	}
	return nil
}

// Starts a log at S(0) at the newest base among retained.Entries and applies every entry after it, as
// RestoreConfigLog says, a full reader's or a rows-only one's. floor, nil for none, is a pin this reader held before,
// which a full reader's anchor checks where the entries no longer reach it.
func (self *ConfigLog) restore(retained *ConfigRetained, rowsSource ConfigRowsSource, floor *bridge.AuthPin) error {
	if rowsSource == nil {
		rowsSource = ConfigNoRowsSource{}
	}
	source := configRetainedRowsSource{rows: retained.Rows, next: rowsSource}
	return self.restoreEntries(len(retained.Entries), func(i int) (*bridge.AuthEntry, []byte, error) {
		body := retained.Entries[i]
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(body, entry); err != nil {
			return nil, nil, fmt.Errorf("%w: kept entry %d: %w", ErrConfigEntryMalformed, i, err)
		}
		return entry, body, nil
	}, source, floor)
}

// Restores the newest base and tail from immutable entries indexed by position.
// The caller keeps the source open through replay. Each read may open just one entry.
func (self *ConfigLog) restoreEntries(count int, entryAt configReplayEntryLookup, source configRetainedRowsSource, floor *bridge.AuthPin) error {
	if count == 0 {
		return nil
	}
	chains := make([][sha256.Size]byte, count)
	previousBaseIndex, baseIndex := -1, -1
	var precedingN uint64
	for i := range count {
		entry, _, err := entryAt(i)
		if err != nil {
			return err
		}
		if !bytes.Equal(entry.GetNetworkId(), self.networkId.Bytes()) {
			return fmt.Errorf("%w: kept entry %d is another network's", ErrConfigEntryMalformed, i)
		}
		if len(entry.GetPrevChain()) != sha256.Size {
			return fmt.Errorf("%w: kept entry %d has no prev_chain", ErrConfigEntryMalformed, i)
		}
		if 0 < i && (entry.GetN() != precedingN+1 || !bytes.Equal(entry.GetPrevChain(), chains[i-1][:])) {
			return fmt.Errorf("%w: kept entry %d does not chain onto the one before", ErrConfigFork, entry.GetN())
		}
		chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			return fmt.Errorf("%w: kept entry %d: %w", ErrConfigEntryMalformed, i, err)
		}
		chains[i], precedingN = chain, entry.GetN()
		if entry.GetKind() == bridge.AuthEntryKindBase {
			previousBaseIndex, baseIndex = baseIndex, i
		}
	}
	if baseIndex < 0 {
		return fmt.Errorf("%w: the kept entries hold no base", ErrConfigEntryMalformed)
	}
	if err := self.startAtBase(entryAt, chains, previousBaseIndex, baseIndex, source, floor); err != nil {
		return err
	}
	for i := baseIndex + 1; i < count; i += 1 {
		entry, body, err := entryAt(i)
		if err != nil {
			return err
		}
		if _, err := self.applyEntry(entry, source.ownBytes(body), source); err != nil {
			return err
		}
	}
	return nil
}

// Reads a retained entry by index and returns its verbatim bytes when available.
type configReplayEntryLookup func(int) (*bridge.AuthEntry, []byte, error)

// Builds S(b) for the base at baseIndex (DESIGN-DETAILS 5.2.4's StartAtBase): its checks and, for a full reader, its
// anchor; its rows; the kept entries before it chained to its prev_chain; the tail among folded_through+1..b-1
// re-applied by its tail_verdicts; and b's own shrinks as its shrunk_repo_ids name them (QD-746). Publishes S(b).
func (self *ConfigLog) startAtBase(entryAt configReplayEntryLookup, chains [][sha256.Size]byte, previousBaseIndex, baseIndex int, rowsSource configRetainedRowsSource, floor *bridge.AuthPin) error {
	first, firstBytes, err := entryAt(0)
	if err != nil {
		return err
	}
	genesisState := self.state.Load()
	if first.GetN() == 1 && !bytes.Equal(first.GetPrevChain(), genesisState.chain[:]) {
		return fmt.Errorf("%w: entry 1 does not chain onto the genesis", ErrConfigFork)
	}
	baseEntry, baseBytes := first, firstBytes
	if baseIndex != 0 {
		baseEntry, baseBytes, err = entryAt(baseIndex)
		if err != nil {
			return err
		}
	}
	baseN := baseEntry.GetN()
	signed, header, err := configParseBase(baseEntry)
	if err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}
	signerId, err := configBaseSigner(signed)
	if err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}
	foldedThrough := header.GetFoldedThrough()
	// S(b) is b's rows with its tail re-applied, so entries that start after the tail's first position would give a
	// state missing what the tail did, a revocation among it: refused, never built short
	if tailFrom := foldedThrough + 1; tailFrom < baseN && tailFrom < first.GetN() {
		return fmt.Errorf("%w: the kept entries start at %d, after base %d's tail from %d", ErrConfigEntryMalformed,
			first.GetN(), baseN, tailFrom)
	}
	lookupRowsSha256 := header.GetRowsSha256()
	hasRowsSha256 := len(lookupRowsSha256) == sha256.Size
	var expectedRowsSha256 [sha256.Size]byte
	if hasRowsSha256 {
		// A source can reuse its lookup buffer. Keep the parsed header and the expected digest separate from it.
		expectedRowsSha256 = [sha256.Size]byte(lookupRowsSha256)
		lookup := expectedRowsSha256
		lookupRowsSha256 = lookup[:]
	}
	indexed, err := self.readIndexedProjection(rowsSource, header)
	if err != nil {
		return fmt.Errorf("%w: base %d's rows: %w", ErrConfigFork, baseN, err)
	}
	var rowsBytes []byte
	if indexed == nil {
		rowsBytes, _, err = rowsSource.rawRows(self.networkId, lookupRowsSha256)
		if errors.Is(err, errConfigPageRowsRead) {
			// Only the follower's local index or content read failed. Retry
			// the page without attributing an anchor refusal to the holder.
			return fmt.Errorf("base %d's rows: %w", baseN, err)
		}
		if err != nil {
			return fmt.Errorf("%w: base %d's rows: %w", ErrConfigFork, baseN, err)
		}
	}

	// the base the kept entries hold before b, whose header bounds b's versions and fold and names the retention point
	var previousBase *configBase
	if previousBaseIndex >= 0 {
		previousEntry := first
		if previousBaseIndex != 0 {
			previousEntry, _, err = entryAt(previousBaseIndex)
			if err != nil {
				return err
			}
		}
		_, previousHeader, err := configParseBase(previousEntry)
		if err != nil {
			return fmt.Errorf("%w: base %d: %w", ErrConfigFork, previousEntry.GetN(), err)
		}
		previousBase = &configBase{n: previousEntry.GetN(), chain: chains[previousBaseIndex], timeMs: previousEntry.GetTimeMs(), header: previousHeader}
	}

	rowsByteCount := int64(len(rowsBytes))
	if indexed != nil {
		rowsByteCount = indexed.byteCount
	}
	if configRowsMaxByteCount < rowsByteCount {
		return fmt.Errorf("%w: base %d: %w: rows of %d bytes exceed the %d-byte limit", ErrConfigFork,
			baseN, bridge.ErrBaseRefused, rowsByteCount, configRowsMaxByteCount)
	}
	if uint32(rowsByteCount) != header.GetRowsByteCount() {
		return fmt.Errorf("%w: base %d: %w: rows of %d bytes do not match rows_byte_count %d", ErrConfigFork,
			baseN, bridge.ErrBaseRefused, rowsByteCount, header.GetRowsByteCount())
	}
	// Resumed local rows may be shared with their caller.
	if indexed == nil {
		rowsBytes = rowsSource.ownBytes(rowsBytes)
	}
	rowsSha256 := sha256.Sum256(rowsBytes)
	if indexed != nil {
		rowsSha256 = indexed.digest
	}
	if !hasRowsSha256 || rowsSha256 != expectedRowsSha256 {
		return fmt.Errorf("%w: base %d: %w: rows do not hash to rows_sha256", ErrConfigFork, baseN, bridge.ErrBaseRefused)
	}

	// what b lands on, as far as a reader that starts here knows it: S(0)'s genesis with b's rows
	start := &configKeptEntry{n: baseN, chain: chains[baseIndex], entry: baseEntry, entryBytes: rowsSource.ownBytes(baseBytes), verdictHeld: true}
	// a feature this release lacks holds a reader that starts at b, before anything of b is built (§16.6's hold)
	if indexed == nil {
		err = self.checkBaseAuthFeatures(genesisState, start, header, rowsBytes)
	} else {
		err = self.checkBaseFeatures(genesisState, start, header, AuthFeature(indexed.rows.GetSettings().GetAuthFeatures()))
	}
	if err != nil {
		return err
	}
	start.verdict = ConfigVerdict{
		Pin:         &bridge.AuthPin{Version: baseN, Chain: bytes.Clone(chains[baseIndex][:])},
		Kind:        bridge.AuthEntryKindBase,
		SignedType:  bridge.SignedType_SIGNED_PROJECTION_HEADER,
		StatementId: bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, signed.GetBody()),
	}
	var next *configStateBuilder
	var rows *bridge.ProjectionRows
	if indexed == nil {
		next, rows, err = self.stateFromBase(genesisState, start, header, rowsBytes)
	} else {
		rows = indexed.rows
		next, err = self.stateFromProjection(genesisState, start, header, indexed.rows, indexed.acl)
	}
	if err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}
	state := next.state
	state.previousBase = previousBase
	var previousHeader *bridge.ProjectionHeader
	if previousBase != nil {
		previousHeader = previousBase.header
		if err := configCheckHeaderFeaturesKept(previousHeader, header); err != nil {
			return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
		}
	}

	// the kept entries before b, which the tail's re-application and the next base's fold read; those b's rows fold
	// carry no verdict this reader holds
	self.setKept(nil, first.GetN())
	var precedingTimeMs int64
	for i := 0; i < baseIndex; i += 1 {
		entry, body := first, firstBytes
		if i != 0 {
			entry, body, err = entryAt(i)
			if err != nil {
				return err
			}
		}
		precedingTimeMs = entry.GetTimeMs()
		kept := &configKeptEntry{n: entry.GetN(), chain: chains[i], entry: entry, entryBytes: rowsSource.ownBytes(body)}
		kept.verdict = ConfigVerdict{Pin: &bridge.AuthPin{Version: kept.n, Chain: bytes.Clone(chains[i][:])}, Kind: entry.GetKind()}
		switch entry.GetKind() {
		case bridge.AuthEntryKindBase:
			keptSigned, _, err := configParseBase(entry)
			if err != nil {
				return fmt.Errorf("%w: base %d: %w", ErrConfigFork, kept.n, err)
			}
			kept.verdict.SignedType = bridge.SignedType_SIGNED_PROJECTION_HEADER
			kept.verdict.StatementId = bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, keptSigned.GetBody())
			kept.verdictHeld = true
		case bridge.AuthEntryKindStatement:
			kept.verdict.SignedType, kept.verdict.StatementId = configEntryStatementId(entry)
			if self.rowsOnly {
				state.keepEntrySigningKey(entry)
			}
		}
		self.keep(kept)
	}
	verdicts, err := self.checkBaseTail(previousBase, header, baseN)
	if err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}
	// b's rows alone, before the tail applies on next: what the records of its head are held to
	foldedState := configFoldedState(next)

	// b's signer, judged where a reader present at b-1 judges it (applyBase; QD-1192): a config writer at S(b-1), whose
	// identity key there verifies b's signature. b's rows alone are S(folded_through)'s, and a writer may keep the fold
	// below its own admission, as a policy-only base does, so the tail is what admits it; and the tail is what revokes a
	// writer those rows still name standing, which a reader present at b-1 forks on
	baseChains := chains[:baseIndex+1]
	rebuilt, err := self.stateBeforeBase(start, header, next, first, precedingTimeMs, baseChains, verdicts)
	if err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}
	signerJudge := rebuilt
	if previousBase == nil && first.GetN() == 1 {
		// no base precedes b, so S(b-1) stands on none and the genesis owner's device is its one config writer (§7.9's
		// bootstrap), whatever b's rows name
		signerJudge = genesisState
	}
	if !signerJudge.IsConfigWriter(signerId) {
		return fmt.Errorf("%w: base %d's signer is no config writer at %d, b's rows with its tail re-applied", ErrConfigFork, baseN, baseN-1)
	}
	signerKey, err := signerJudge.findIdentityKey(signerId)
	if err != nil {
		return fmt.Errorf("base %d: %w: %w", baseN, ErrConfigSignerKeyWaits, err)
	}
	if _, err := bridge.VerifyBaseKeylessDigest(baseEntry, signerKey, rowsSha256[:], rowsByteCount, previousHeader); err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}

	facts := &ConfigHeadFacts{}
	if !self.rowsOnly {
		folded, _ := self.keptForFold(first.GetN(), foldedThrough)
		facts, err = checkConfigLogHead(rowsSource, folded, rows, &ConfigHeadCheck{
			Header:         header,
			FoldedKnown:    true,
			Rows:           rowsBytes,
			GenesisChain:   genesisState.genesisChain,
			FoldedFrom:     first.GetN(),
			FirstPrevChain: [sha256.Size]byte(first.GetPrevChain()),
			Floor:          floor,
			// S(b-1) as rebuilt, whose identity keys judge the head's pushes (QD-814, QD-1192): those of b's rows and of
			// the sidecars b's tail admits, b's own signer among them where it pushed the head b names; the head reader
			// reads only the genesis and those keys
			Anchor: rebuilt,
			// and at which this reader judges the head's bridge block as one a head first holds (QD-1205)
			AnchorState: rebuilt,
			baseChain:   start.chain,
			records: newConfigRecordsReplay(self, &configRecordsReplayArgs{
				Base: start, Header: header, SignerId: signerId, SignerKeySha256: bridge.SigningKeyHash(signerKey),
				Rows: rows, Folded: foldedState, Verdicts: verdicts,
			}),
		})
		if errors.Is(err, ErrConfigHeadUnavailable) {
			return err
		}
		if errors.Is(err, ErrAclPolicyUnknownWord) {
			return self.holdAtWord(start)
		}
		if err != nil {
			return fmt.Errorf("%w: base %d's config head: %w", ErrConfigFork, baseN, err)
		}
		if facts == nil {
			facts = &ConfigHeadFacts{}
		}
		if err := CheckServiceSettings(facts.Settings); err != nil {
			return fmt.Errorf("%w: base %d's config head: service_settings: %w", ErrConfigFork, baseN, err)
		}
	}
	if err := self.holdHeadFacts(state, rows, facts); err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}

	state.chainsFrom, state.chains = configStartChains(first, baseChains)
	if err := self.reapplyTail(next, foldedThrough, baseN, verdicts, true); err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}

	// the state at b itself, with S(b)'s pin and chains, and b's own shrinks as its header carries them, since this
	// reader holds no S(b-1) to compute them from (QD-746)
	state.n, state.chain, state.timeMs = baseN, chains[baseIndex], baseEntry.GetTimeMs()
	if err := configApplyBaseShrinks(nil, next, header); err != nil {
		return fmt.Errorf("%w: base %d: %w", ErrConfigFork, baseN, err)
	}
	result := next.finish()
	self.keep(start)
	// An outside full reader can keep its CheckHead argument. The
	// internal checks never exposed the owned bytes to their callers.
	_, privatePage := rowsSource.next.(*configClientRowsSource)
	if indexed != nil {
		rowsBytes = indexed.logRows
	}
	self.retainBase(result, rowsSha256, rowsBytes, self.rowsOnly || rowsSource.privateRestart || privatePage)
	if indexed != nil {
		self.indexedAcl = indexed.acl
	}
	testHookBarrier("config.restore", self.networkId.String())
	// StateAt's window starts here: no state before b was built
	self.history.reset(result, start)
	self.storeState(result)
	return nil
}

// S(b-1) as a reader that starts at the base b rebuilds it: b's rows with b's tail folded_through+1..b-1 re-applied
// by verdicts, as S(b) is built but for b's head facts and b's own shrinks, neither of which moves a member, a sidecar
// or an identity key, with b-1's pin and, where this reader keeps entry b-1, its time. The tail re-applies on a builder
// of its own from b's rows, a dry run that takes no verdict, as api's CheckBase runs one, so next and the kept entries
// stay as they were and S(b) is built afterward exactly as before. With no tail, b's rows are that state, a snapshot of
// next. Never published: it judges b's signer and anchors b's head, then goes.
func (self *ConfigLog) stateBeforeBase(start *configKeptEntry, header *bridge.ProjectionHeader, next *configStateBuilder,
	first *bridge.AuthEntry, precedingTimeMs int64, chains [][sha256.Size]byte, verdicts []uint8) (*ConfigState, error) {
	baseN := start.n
	foldedThrough := header.GetFoldedThrough()
	rebuilt := next.snapshot()
	if foldedThrough+1 < baseN {
		// Both dry and final passes start from this immutable snapshot.
		// Keep head facts and appends private to each pass. Map and row
		// writes go through the same copy-on-write builder as live replay.
		base := *rebuilt.base
		rebuilt.base = &base
		rebuilt.ring = rebuilt.ring[:len(rebuilt.ring):len(rebuilt.ring)]
		rebuilt.chains = nil
		dry := newConfigStateBuilder(rebuilt, baseN, start.chain, start.entry.GetTimeMs())
		dry.state.chainsFrom, dry.state.chains = configStartChains(first, chains)
		if err := self.reapplyTail(dry, foldedThrough, baseN, verdicts, false); err != nil {
			return nil, err
		}
		rebuilt = dry.finish()
	}
	rebuilt.n, rebuilt.chain = baseN-1, [sha256.Size]byte(start.entry.GetPrevChain())
	if first.GetN() < baseN {
		rebuilt.timeMs = precedingTimeMs
	}
	return rebuilt, nil
}

// A_k from the first kept entry's prev_chain through the base, which the tail and the entries after b
// read, S(b) keeping them from its retention point, and the position the first of them is at.
func configStartChains(first *bridge.AuthEntry, chains [][sha256.Size]byte) (uint64, [][sha256.Size]byte) {
	return first.GetN() - 1, append([][sha256.Size]byte{[sha256.Size]byte(first.GetPrevChain())}, chains...)
}

// Keeps the signing key that a statement kept from before the base names: an admission's or a Delegation's, or one
// proposed. The base's rows hold only its hash, and this reader applies no entry those rows fold, so a gate, which
// opens no config head and asks api for no key, has it from here alone: without it a sidecar the rows admit has no
// key, and each check under it fails. A key is only ever found by a hash the rows hold (signingKey), so one of a
// statement refused at its position is never read.
func (self *ConfigState) keepEntrySigningKey(entry *bridge.AuthEntry) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return
	}
	signedType, body := bridge.SignedType(signed.GetType()), signed.GetBody()
	if signedType == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		proposal := &protocol.AuthorityProposal{}
		if err := proto.Unmarshal(body, proposal); err != nil {
			return
		}
		signedType, body = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	}
	var publicKey []byte
	switch signedType {
	case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
		admit := &protocol.SidecarAdmit{}
		if err := proto.Unmarshal(body, admit); err != nil {
			return
		}
		publicKey = admit.GetIdentityPublicKey()
	case bridge.SignedType_SIGNED_DELEGATION:
		delegation := &protocol.Delegation{}
		if err := proto.Unmarshal(body, delegation); err != nil {
			return
		}
		publicKey = delegation.GetPubkey()
	}
	if len(publicKey) != 0 {
		self.keepSigningKey(publicKey)
	}
}

// A kept statement's type and id as its Signed gives them, zero when it does not parse as a config statement.
func configEntryStatementId(entry *bridge.AuthEntry) (bridge.SignedType, [sha256.Size]byte) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
		return bridge.SignedType_SIGNED_TYPE_NONE, [sha256.Size]byte{}
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return bridge.SignedType_SIGNED_TYPE_NONE, [sha256.Size]byte{}
	}
	return signedType, bridge.SignedBytesSha256(purpose, signedType, signed.GetBody())
}
