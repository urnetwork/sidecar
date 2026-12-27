// How far a start's replay of a head's records came (config_records_replay.go), kept in authlog/ so that a start that
// was stopped goes on there: a phone's app is stopped whenever its person leaves it, and a long log would never get
// through (DESIGN §7.9's check row; owner decision 1174).
//
// It is kept right after a base inside the records, where a replay needs the least of what came before. The rows and
// what each of the newest entries came to are kept; what a record says itself is read again, and the chain of the records
// up to there has to come to the one kept. Once a start has ended, with or without a refusal, nothing of it stays.

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// authlog/'s file of it.
	configReplaySavedFileName = "replay"
	// Raised with each change of its form or of a rule a replay judges by, so that no release goes on with what another
	// one judged.
	configReplaySavedVersion = 2
	// The file's bounds: its first line, and the rows a base may hold.
	configReplaySavedHeadMaxByteCount = 1024 * 1024
	configReplaySavedRowsMaxByteCount = 16 * 1024 * 1024
	// In configReplaySaved.Outcomes, beside an entry's tail bits: the log alone gives them.
	configReplaySavedDecided = 1 << 7
)

// The file doesn't hold a replay of this release, or the records it is held to are another log's.
var errConfigReplaySaved = errors.New("config client: the replay kept is not of these records")

// A replay right after the base at N inside the records. The file is this in JSON on a line, then the rows, then the
// signing keys the rows name.
type configReplaySaved struct {
	Version int `json:"version"`
	// The features this release judges by.
	AuthFeatures uint32 `json:"auth_features"`
	// The base the start was to end at, and whether an outcome so far rests on what that base says, which no start at
	// another base may go on with.
	BaseChain []byte `json:"base_chain"`
	Rested    bool   `json:"rested,omitempty"`

	N             uint64                `json:"n"`
	Chain         []byte                `json:"chain"`
	PreviousBaseN uint64                `json:"previous_base_n,omitempty"`
	ChainsFrom    uint64                `json:"chains_from,omitempty"`
	BasePins      []*configSavedBasePin `json:"base_pins,omitempty"`
	Threshold     uint32                `json:"threshold,omitempty"`
	AdminSetAt    uint64                `json:"admin_set_at,omitempty"`
	// What each of the newest entries came to, through N.
	Outcomes         []byte                        `json:"outcomes,omitempty"`
	DoubtedProposals [][]byte                      `json:"doubted_proposals,omitempty"`
	DoubtedEnclaves  []*configSavedEnclave         `json:"doubted_enclaves,omitempty"`
	DoubtedRepos     []Id                          `json:"doubted_repos,omitempty"`
	Decided          []*ConfigBaseDecided          `json:"decided,omitempty"`
	Recovery         []*configClientRecoveryRecord `json:"recovery,omitempty"`
	// The head's own signed records, and which of them a base so far took.
	HeadRecords []*configSavedHeadRecord `json:"head_records,omitempty"`

	RowsByteCount int `json:"rows_byte_count"`
	KeyCount      int `json:"key_count,omitempty"`

	rows []byte
	keys [][]byte
}

// The saved form of a base's position, chain value and time.
type configSavedBasePin struct {
	N      uint64 `json:"n"`
	Chain  []byte `json:"chain"`
	TimeMs int64  `json:"time_ms"`
}

// An enclave's designation taken without the base's word for it.
type configSavedEnclave struct {
	Scope     uint32 `json:"scope"`
	EnclaveId Id     `json:"enclave_id"`
}

// The hash of a record that the head holds beside the log's, and whether a base took its signer.
type configSavedHeadRecord struct {
	Sha256 []byte `json:"sha256"`
	Taken  bool   `json:"taken,omitempty"`
}

// What the records up to a kept replay's position give again.
type configReplayPassed struct {
	saved        *configReplaySaved
	n            uint64
	chain        [sha256.Size]byte
	chains       [][sha256.Size]byte
	previousBase *configBase
}

// This replay as it stands right after a base inside the records.
func (self *configRecordsReplay) saved() (*configReplaySaved, error) {
	state := self.state
	saved := &configReplaySaved{
		Version:      configReplaySavedVersion,
		AuthFeatures: uint32(self.log.authFeatures),
		BaseChain:    bytes.Clone(self.Base.chain[:]),
		Rested:       self.unrecorded.rested,
		N:            state.n,
		Chain:        bytes.Clone(state.chain[:]),
		ChainsFrom:   state.chainsFrom,
		Threshold:    state.threshold,
		AdminSetAt:   self.adminSetAt,
		Decided:      self.decided,
		keys:         self.signerKeys.held(),
	}
	if state.previousBase != nil {
		saved.PreviousBaseN = state.previousBase.n
	}
	for _, basePin := range state.basePins {
		saved.BasePins = append(saved.BasePins, &configSavedBasePin{N: basePin.n, Chain: bytes.Clone(basePin.chain[:]), TimeMs: basePin.timeMs})
	}
	for _, entry := range self.entries {
		outcome := entry.bits
		if entry.decided {
			outcome |= configReplaySavedDecided
		}
		saved.Outcomes = append(saved.Outcomes, outcome)
	}
	for _, record := range self.headRecords {
		saved.HeadRecords = append(saved.HeadRecords, &configSavedHeadRecord{Sha256: bytes.Clone(record.sha256), Taken: record.taken})
	}
	for id := range self.doubtedProposals {
		saved.DoubtedProposals = append(saved.DoubtedProposals, bytes.Clone(id[:]))
	}
	for repoId := range self.doubtedRepos {
		saved.DoubtedRepos = append(saved.DoubtedRepos, repoId)
	}
	for key := range self.unrecorded.doubted {
		saved.DoubtedEnclaves = append(saved.DoubtedEnclaves, &configSavedEnclave{Scope: uint32(key.scope), EnclaveId: key.enclaveId})
	}
	for memberId, body := range state.recoveryBodies {
		saved.Recovery = append(saved.Recovery, &configClientRecoveryRecord{MemberId: memberId, At: body.at, Type: body.kind, Body: body.body})
	}

	// the state's own rows, not copies, in no order: a state indexes them again
	rows := &bridge.ProjectionRows{
		Proposals: state.openProposalRows(),
		Ring:      state.ringRows(),
		TagClaims: state.tagClaimRows(),
		// a load asks no feature of them, since a replay does not know when one turned on (config_rights.go)
		RoleRights:   state.RoleRights(),
		RoleFollows:  state.RoleFollows(),
		HostedMerges: state.hostedMergeRows(),
		// an enclave's proposal has a row only where the feature is on (proposalRowStatement)
		Settings: &bridge.ProjectionSettings{AuthFeatures: uint32(AuthFeatureEnclaves)},
	}
	for _, row := range state.members {
		rows.Members = append(rows.Members, row)
	}
	for _, row := range state.sidecars {
		rows.Sidecars = append(rows.Sidecars, row)
	}
	for _, row := range state.delegations {
		rows.Delegations = append(rows.Delegations, row)
	}
	for _, row := range state.keys {
		rows.RegisteredKeys = append(rows.RegisteredKeys, row)
	}
	for _, row := range state.indexers {
		rows.Indexers = append(rows.Indexers, row)
	}
	var err error
	if rows.Acl, err = proto.Marshal(state.aclRows); err != nil {
		return nil, err
	}
	if saved.rows, err = proto.Marshal(rows); err != nil {
		return nil, err
	}
	saved.RowsByteCount, saved.KeyCount = len(saved.rows), len(saved.keys)
	return saved, nil
}

// Goes on from saved instead of the Genesis, where this start may: false for one of another release, one that rests on
// another base, one past what this head folds, and one beside other signed records than this head's.
func (self *configRecordsReplay) goOn(saved *configReplaySaved) bool {
	sameBase := bytes.Equal(saved.BaseChain, self.Base.chain[:])
	if saved.Version != configReplaySavedVersion || saved.AuthFeatures != uint32(self.log.authFeatures) ||
		saved.Rested && !sameBase || saved.N == 0 || self.Header.GetFoldedThrough() < saved.N || saved.N < uint64(len(saved.Outcomes)) {
		return false
	}
	if !slices.EqualFunc(self.headRecords, saved.HeadRecords, func(record *configReplayHeadRecord, kept *configSavedHeadRecord) bool {
		return kept != nil && bytes.Equal(record.sha256, kept.Sha256)
	}) {
		return false
	}
	for i, record := range self.headRecords {
		record.taken = saved.HeadRecords[i].Taken
	}
	self.passed = &configReplayPassed{saved: saved, chain: self.state.genesisChain}
	if saved.ChainsFrom == 0 {
		self.passed.chains = append(self.passed.chains, self.state.genesisChain)
	}
	return true
}

// Passes one record that the kept replay had applied already.
func (self *configRecordsReplay) pass(record *protocol.ConfigRecord) error {
	passed, saved := self.passed, self.passed.saved
	n := passed.n + 1
	if err := self.step(n); err != nil {
		return err
	}
	chain, err := bridge.AuthChainDigest(n, passed.chain[:], record.GetKind(), record.GetTimeMs(), record.GetBody())
	if err != nil {
		return fmt.Errorf("%w: the record at %d: %w", ErrConfigHeadMismatch, n, err)
	}
	passed.n, passed.chain = n, chain
	if saved.ChainsFrom <= n {
		passed.chains = append(passed.chains, chain)
	}
	entry := &bridge.AuthEntry{NetworkId: self.log.networkId.Bytes(), N: n, Kind: record.GetKind(), TimeMs: record.GetTimeMs(), Body: record.GetBody()}
	if first := saved.N - uint64(len(saved.Outcomes)); first < n {
		outcome := saved.Outcomes[n-first-1]
		self.entries = append(self.entries, configReplayedEntry{
			n: n, timeMs: record.GetTimeMs(), bits: outcome &^ configReplaySavedDecided, decided: outcome&configReplaySavedDecided != 0,
		})
	}
	if record.GetKind() == bridge.AuthEntryKindStatement && saved.N-n <= configStatementWindow {
		if signedType, id := configEntryStatementId(entry); !configRecordsJudge(signedType) {
			self.unjudged[n] = id
		}
	}
	if n != saved.PreviousBaseN && n != saved.N {
		return nil
	}
	var base *configBase
	if record.GetKind() == bridge.AuthEntryKindBase {
		if _, header, err := configParseBase(entry); err == nil {
			base = &configBase{n: n, chain: chain, timeMs: record.GetTimeMs(), header: header}
		}
	}
	if base == nil || n == saved.N && !bytes.Equal(chain[:], saved.Chain) {
		return fmt.Errorf("%w: %w: at %d", ErrConfigHeadUnavailable, errConfigReplaySaved, n)
	}
	if n < saved.N {
		passed.previousBase = base
		return nil
	}
	if err := self.take(base); err != nil {
		return fmt.Errorf("%w: %w: %w", ErrConfigHeadUnavailable, errConfigReplaySaved, err)
	}
	self.passed = nil
	return nil
}

// Stands where the kept replay stood, at base.
func (self *configRecordsReplay) take(base *configBase) error {
	passed, saved := self.passed, self.passed.saved
	for _, publicKey := range saved.keys {
		if _, err := self.signerKeys.Keep(publicKey); err != nil {
			return err
		}
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(saved.rows, rows); err != nil {
		return err
	}
	state := configCopyState(self.state)
	state.n, state.chain, state.timeMs = base.n, base.chain, base.timeMs
	if err := configLoadRowsWithAcl(state, rows, nil); err != nil {
		return err
	}
	state.base, state.previousBase, state.threshold = base, passed.previousBase, saved.Threshold
	state.chains, state.chainsFrom = passed.chains, saved.ChainsFrom
	state.basePins = nil
	for _, basePin := range saved.BasePins {
		if basePin == nil || len(basePin.Chain) != sha256.Size {
			return errors.New("a base's pin")
		}
		state.basePins = append(state.basePins, configBasePin{n: basePin.N, chain: [sha256.Size]byte(basePin.Chain), timeMs: basePin.TimeMs})
	}
	state.recoveryBodies = map[Id]*configRecoveryBody{}
	for _, body := range saved.Recovery {
		if body == nil {
			return errors.New("a recovery binding")
		}
		state.recoveryBodies[body.MemberId] = &configRecoveryBody{at: body.At, kind: body.Type, body: body.Body}
	}

	self.adminSetAt, self.savedAt = saved.AdminSetAt, saved.N
	self.decided = slices.DeleteFunc(saved.Decided, func(decided *ConfigBaseDecided) bool { return decided == nil })
	self.unrecorded.rested = saved.Rested
	for _, id := range saved.DoubtedProposals {
		if len(id) != sha256.Size {
			return errors.New("a proposal's id")
		}
		self.doubtedProposals[[sha256.Size]byte(id)] = true
	}
	for _, repoId := range saved.DoubtedRepos {
		self.doubtedRepos[repoId] = true
	}
	for _, enclave := range saved.DoubtedEnclaves {
		if enclave == nil {
			return errors.New("an enclave's designation")
		}
		self.unrecorded.doubted[configIndexerKey{scope: protocol.IndexerScope(enclave.Scope), enclaveId: enclave.EnclaveId}] = true
	}
	for sidecarId := range state.sidecars {
		self.unrecorded.addDevice(state, sidecarId)
	}
	kept := &configKeptEntry{n: base.n, chain: base.chain, verdictHeld: true,
		entry: &bridge.AuthEntry{N: base.n, Kind: bridge.AuthEntryKindBase, TimeMs: base.timeMs}}
	kept.verdict.Kind = bridge.AuthEntryKindBase
	// the history holds this state, so the next entry copies its maps
	self.state, self.built = state, nil
	self.log.history.reset(state, kept)
	return nil
}

// Writes the JSON head line, then the rows and the keys.
func (self *configReplaySaved) writeTo(writer io.Writer) error {
	head, err := json.Marshal(self)
	if err != nil {
		return err
	}
	for _, part := range append([][]byte{append(head, '\n'), self.rows}, self.keys...) {
		if _, err := writer.Write(part); err != nil {
			return err
		}
	}
	return nil
}

// Reads back a saved replay, refusing a first line over the size limit.
func readConfigReplaySaved(reader io.Reader) (*configReplaySaved, error) {
	buffered := bufio.NewReader(reader)
	head := []byte{}
	for {
		part, err := buffered.ReadSlice('\n')
		head = append(head, part...)
		if configReplaySavedHeadMaxByteCount < len(head) {
			return nil, fmt.Errorf("%w: a first line of more than %d bytes", errConfigReplaySaved, configReplaySavedHeadMaxByteCount)
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	saved := &configReplaySaved{}
	if err := json.Unmarshal(head, saved); err != nil {
		return nil, fmt.Errorf("%w: %w", errConfigReplaySaved, err)
	}
	if saved.RowsByteCount < 0 || configReplaySavedRowsMaxByteCount < saved.RowsByteCount || saved.KeyCount < 0 {
		return nil, fmt.Errorf("%w: rows of %d bytes, %d keys", errConfigReplaySaved, saved.RowsByteCount, saved.KeyCount)
	}
	saved.rows = make([]byte, saved.RowsByteCount)
	if _, err := io.ReadFull(buffered, saved.rows); err != nil {
		return nil, err
	}
	for range saved.KeyCount {
		publicKey := make([]byte, bridge.SigningPublicKeySize)
		if _, err := io.ReadFull(buffered, publicKey); err != nil {
			return nil, err
		}
		saved.keys = append(saved.keys, publicKey)
	}
	// a sealed file has authenticated its last part only at its end
	if _, err := buffered.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: more than it names", errConfigReplaySaved)
	}
	return saved, nil
}

// Lets a start's replay go on from the one kept, and keeps how far it comes. A store that fails costs the next start
// time and this one nothing.
func (self *ConfigClient) keepReplay(replay *configRecordsReplay) {
	store := self.args.Store
	if store == nil {
		return
	}
	replay.saveEvery = self.settings.ReplaySaveEntryCount
	replay.save = func(saved *configReplaySaved) error {
		writer, err := store.Create(configReplaySavedFileName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if err := saved.writeTo(writer); err != nil {
			return err
		}
		return writer.Commit()
	}
	reader, err := store.Open(configReplaySavedFileName)
	if err != nil {
		return
	}
	defer reader.Close()
	if saved, err := readConfigReplaySaved(reader); err != nil || !replay.goOn(saved) {
		self.dropReplay()
	}
}

// Removes the saved replay, if there is a store.
func (self *ConfigClient) dropReplay() {
	if store := self.args.Store; store != nil {
		_ = store.Remove(configReplaySavedFileName)
	}
}
