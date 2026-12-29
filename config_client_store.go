// What a ConfigClient keeps across restarts, in §5.9's authlog/ (§7.9's retain row): one sealed file per network holding
// the Signed Genesis, the newest pin this device held, the entries it keeps verbatim, and the config heads it verified.
//
//	every sidecar   its pin and its newest entries' verbatim bytes up to 64 KiB, a base as its header, which every
//	                entry is, so it serves HeadCheckProof (PROTO-M2-03) and a restart reads the rest from api, never
//	                landing below the pin. Beside them the rows of its newest bases, within the same bytes: where they
//	                fit and the entries reach back to the newest base, a restart with its store away, as a phone's
//	                whose holder sleeps, stands as the full tail's does, and reads what it cached (D-EVS-76)
//	full tail       a member device on §18.4's desktop and CLI hosts, and any device of a store it joined
//	                (ConfigClientSettings.RetainFullTail): every entry from the retention point and the rows of the
//	                current and previous bases, from which a restart stands again with no read, its newest base's head
//	                taken as verified before; and any device while it is stopped at a base it refused, with that refusal
//	                (config_client_refused.go), or held at one that it cannot read, with the people and devices removed
//	                since (config_held.go)
//
// The file is the device's own, sealed by its store; a restart refuses a lower n wherever it reads one, the persisted
// pin included. A file that does not decode keeps nothing, and the first follow reads from api with no floor but what
// it can check.
//
// Beside the entries it holds the whole keys their signers signed with, which the rows name by hash (§6.9's keys row;
// D-TEAM-44): a restart judges those entries again, maybe with its store away, and the statements that admitted the
// signers may lie below them.
//
// The file names the authorization features the release that wrote it implemented (§16.6). A restart whose restored log
// holds a base turning on one it did not, a faulty build's, re-derives: the log is rebuilt from the newest base it keeps,
// every kept entry after it judged again under this release's rules, and nothing acts on it until the network's next
// base confirms it (ConfigLog's re-derivation's wait). A file from before the field names none.
//
// It names the hold the log stood at too, the base and what that release could not read of it (§16.6's hold). The kept
// log ends below that base, so without it a restart, as an unlocked keychain's, would stand and seal on the old state
// until its first follow read the base again. A restart answers the hold from the start, one of the update that reads the
// base too, until its log stood where the held one had read to (ConfigLog.keptHold).
//
// A joining device (QD-817) keeps its rows-only log here until a base is confirmed, so its pin holds across a restart
// as any pin it held does. A restart that still holds no generation of the config repo restores it rows-only, as the
// rows-only pass it was; one whose keychain took a generation meanwhile restores the entries as a full reader, every
// head judged, or, where that fails, its first full pass reads from api held to the kept pin. A rows-only log verified
// no head, so the file never names one as verified for it.
//
// Every leg. For the client's follower, under its followLock, but for restoreFromStore at construction.

package sidecar

import (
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

// authlog/'s file and its format.
const (
	configClientFileName        = "configlog"
	configClientDocumentVersion = 1
	// two bases' rows of 4 MiB each and two fold spans of entries, base64 in JSON, with room
	configClientDocumentMaxByteCount = 32 * 1024 * 1024
)

// How many starts whose rules nobody has looked at a device keeps, the newest, and how much of what one start's rules
// allow more, as JSON. GainCount counts what doesn't fit.
const configRulesTakenMaxCount = 8
const configRulesTakenMaxByteCount = 64 * 1024

// The file does not decode as this format, or is another network's or genesis's.
var errConfigClientDocument = errors.New("config client: authlog file does not decode")

// authlog/'s file.
type configClientDocument struct {
	Version       int                       `json:"version"`
	NetworkId     Id                        `json:"network_id"`
	SignedGenesis []byte                    `json:"signed_genesis"`
	Pin           *sidecarConfigPinReply    `json:"pin,omitempty"`
	Entries       [][]byte                  `json:"entries"`
	Rows          [][]byte                  `json:"rows,omitempty"`
	SigningKeys   [][]byte                  `json:"signing_keys,omitempty"`
	VerifiedHeads []*configClientHeadRecord `json:"verified_heads,omitempty"`
	// the authorization features the release that wrote the file implemented (§16.6's update row)
	AuthFeatures uint32 `json:"auth_features,omitempty"`
	// the records this device's writer left out of its heads (config_records_in_force.go)
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
	// what this device's starts took from a base's rows (config_records_evidence.go)
	Decided []*ConfigBaseDecided `json:"decided,omitempty"`
	// the access rules this device's starts took as they found them (config_rules_taken.go)
	RulesTaken []byte `json:"rules_taken,omitempty"`

	// the base this device refused and stopped at (config_client_refused.go)
	RefusedBase *configRefusedBase `json:"refused_base,omitempty"`
	// the base this release could not read, and who was removed past it (config_held.go)
	Held *configHeldRecord `json:"held,omitempty"`

	// A save borrows the log's entry slice under followLock.
	kept []*configKeptEntry
}

// A config head this device verified: its hash, version and the ServiceSettings and VersioningRules it held,
// deterministically encoded, each beside its Signed bytes' hash (QD-1207).
type configClientHeadRecord struct {
	ConfigHeadSha256 []byte                        `json:"config_head_sha256"`
	ConfigVersion    uint64                        `json:"config_version"`
	Settings         []byte                        `json:"settings,omitempty"`
	VersioningRules  []byte                        `json:"versioning_rules,omitempty"`
	RecoveryKnown    bool                          `json:"recovery_known,omitempty"`
	Recovery         []*configClientRecoveryRecord `json:"recovery,omitempty"`
	// SHA-256 of the head's Signed ServiceSettings and VersioningRules, each empty for a head holding none
	SettingsRecordSha256        []byte `json:"settings_record_sha256,omitempty"`
	VersioningRulesRecordSha256 []byte `json:"versioning_rules_record_sha256,omitempty"`
	// the two hashes were kept, as every head this build verifies keeps them: a record without stands for no anchor,
	// whose head is read again, since a state it anchored would judge again a record its next base carries
	RecordsKnown bool `json:"records_known,omitempty"`
	// the digest of the base the head was checked at: a record without stands for no anchor either
	BaseChain []byte `json:"base_chain,omitempty"`
	// SHA-256 of the BridgeBlock record this device held from that base on, empty for none (QD-1205): a record without
	// it anchors a state holding no block record, as a reader starting there holds where it refuses the head's
	BridgeBlockRecordSha256 []byte `json:"bridge_block_record_sha256,omitempty"`
	// SHA-256 over the head's policy files (ConfigHead.policySha256) and over the bridge's that an admin alone changes
	// (bridgeAdminSha256), which the next base's head is compared with: a record without them stands for no anchor, and
	// its head is read again
	PolicySha256      []byte `json:"policy_sha256,omitempty"`
	BridgeAdminSha256 []byte `json:"bridge_admin_sha256,omitempty"`

	// The borrowed immutable bindings of a verified head on save.
	recoveryBodies map[Id]*configRecoveryBody
}

// Persists a member's recovery binding statement and its effective log position with the verified head.
type configClientRecoveryRecord struct {
	MemberId Id                `json:"member_id"`
	At       uint64            `json:"at"`
	Type     bridge.SignedType `json:"type"`
	Body     []byte            `json:"body"`
}

// The rows of the current base and then of the previous one, as many of the two as fit in maxByteCount, oldest first.
func (self *ConfigLog) newestBaseRowBytes(maxByteCount int) [][]byte {
	state := self.State()
	kept := [][]byte{}
	for _, base := range []*configBase{state.base, state.previousBase} {
		if base == nil || len(base.header.GetRowsSha256()) != sha256.Size {
			break
		}
		rows, held := self.baseRows[[sha256.Size]byte(base.header.GetRowsSha256())]
		if !held || maxByteCount < len(rows) {
			break
		}
		maxByteCount -= len(rows)
		kept = append(kept, rows)
	}
	slices.Reverse(kept)
	return kept
}

// Writes what the log keeps now to authlog/, a joining device's rows-only log while no log is confirmed. No store keeps
// nothing.
func (self *ConfigClient) save(before *ConfigState, sourceSelection uint64) error {
	store := self.args.Store
	log := self.configLog.Load()
	if log != nil && log.beforeReversal() {
		// a restart from here would act on a state the reversal undoes: it stands before the activation still
		return errConfigReversalAhead
	}
	if log == nil {
		log = self.unconfirmed.Load()
	} else if self.args.keepJoinFloor != nil && log.Fork() == nil {
		if err := self.args.keepJoinFloor(before, log.State(), sourceSelection); err != nil {
			return err
		}
	}
	if log == nil {
		return nil
	}
	self.noteRefusedBase(log)
	if store == nil {
		return nil
	}
	state := log.State()
	document := &configClientDocument{
		Version:       configClientDocumentVersion,
		NetworkId:     self.args.NetworkId,
		SignedGenesis: log.signedGenesis,
		Pin:           &sidecarConfigPinReply{N: state.n, Chain: bytes.Clone(state.chain[:])},
		AuthFeatures:  uint32(log.authFeatures),
		RefusedBase:   self.refusedBase.Load(),
		Held:          log.heldRecord(),
	}
	first := 0
	if self.settings.RetainFullTail || document.RefusedBase != nil || document.Held != nil {
		for _, rows := range log.baseRows {
			document.Rows = append(document.Rows, rows)
		}
	} else {
		byteCount := 0
		first = len(log.kept)
		for first > 0 && byteCount+len(log.kept[first-1].entryBytes) <= self.settings.RetainedEntryByteCount {
			first -= 1
			byteCount += len(log.kept[first].entryBytes)
		}
		document.Rows = log.newestBaseRowBytes(self.settings.RetainedEntryByteCount)
	}
	// The applying goroutine holds followLock through the save. It can
	// borrow the immutable retained bytes while writing each value.
	document.kept = log.kept[first:]
	// Retained encodes even a log with no entries as an empty list.
	document.Entries = [][]byte{}
	document.SigningKeys = state.keptSignerKeys(document.kept)
	// the heads of the bases this log still stands on
	named := map[[sha256.Size]byte]bool{}
	for _, base := range []*configBase{state.base, state.previousBase} {
		if base != nil && len(base.header.GetConfigHeadSha256()) == sha256.Size {
			named[[sha256.Size]byte(base.header.GetConfigHeadSha256())] = true
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for headSha256, verified := range self.verifiedHeads {
			if !named[headSha256] {
				delete(self.verifiedHeads, headSha256)
				continue
			}
			record := &configClientHeadRecord{ConfigHeadSha256: bytes.Clone(headSha256[:]), ConfigVersion: verified.configVersion}
			if verified.settings != nil {
				settingsBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(verified.settings)
				if err == nil {
					record.Settings = settingsBytes
				}
			}
			if verified.versioningRules != nil {
				record.VersioningRules, _ = proto.MarshalOptions{Deterministic: true}.Marshal(verified.versioningRules)
			}
			record.SettingsRecordSha256 = bytes.Clone(verified.settingsRecordSha256)
			record.VersioningRulesRecordSha256 = bytes.Clone(verified.versioningRulesRecordSha256)
			record.BridgeBlockRecordSha256 = bytes.Clone(verified.bridgeBlockRecordSha256)
			record.PolicySha256, record.BridgeAdminSha256 = bytes.Clone(verified.policySha256), bytes.Clone(verified.bridgeAdminSha256)
			record.RecordsKnown = true
			record.BaseChain = bytes.Clone(verified.baseChain[:])
			record.RecoveryKnown = verified.recoveryKnown
			record.recoveryBodies = verified.recoveryBodies
			document.VerifiedHeads = append(document.VerifiedHeads, record)
		}
		document.LeftOut, document.Decided = self.leftOut, self.decided
		if self.rulesNotes != nil {
			document.RulesTaken = self.rulesNotes.documentWithLock()
		}
	}()
	writer, err := store.Create(configClientFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := writeConfigClientDocument(writer, document); err != nil {
		return err
	}
	return writer.Commit()
}

// The whole key of each sidecar that signed one of kept's entries, once each, of those this log's store has in memory:
// the entries were judged by them. No source is asked.
func (self *ConfigState) keptSignerKeys(kept []*configKeptEntry) [][]byte {
	if self.signingKeys == nil {
		return nil
	}
	signingKeys := [][]byte{}
	named := map[Id]bool{}
	for _, entry := range kept {
		if entry.entry.GetKind() != bridge.AuthEntryKindStatement && entry.entry.GetKind() != bridge.AuthEntryKindBase {
			continue
		}
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(entry.entry.GetBody(), signed); err != nil {
			continue
		}
		signerId, err := IdFromBytes(signed.GetSignerId())
		if err != nil || named[signerId] {
			continue
		}
		named[signerId] = true
		row := self.sidecars[signerId]
		if row == nil || len(row.GetIdentityKeySha256()) != bridge.SigningKeyHashSize {
			continue
		}
		if publicKey := self.signingKeys.inMemory([bridge.SigningKeyHashSize]byte(row.GetIdentityKeySha256())); publicKey != nil {
			signingKeys = append(signingKeys, publicKey)
		}
	}
	return signingKeys
}

// Whether store's authlog/ file is of the log genesisChain starts, by the Genesis it names before anything else of
// size. Nothing kept, or a file that does not begin as one, is no.
func configClientKeepsLogOf(store SidecarStore, genesisChain [sha256.Size]byte) bool {
	kept, keeps := configClientKeptChain(store)
	return keeps && kept == genesisChain
}

// The Genesis chain of the log whose copy store holds, and false for no copy or one that does not read.
func configClientKeptChain(store SidecarStore) ([sha256.Size]byte, bool) {
	none := [sha256.Size]byte{}
	reader, err := store.Open(configClientFileName)
	if err != nil {
		return none, false
	}
	defer reader.Close()
	decoder := json.NewDecoder(io.LimitReader(reader, configClientDocumentMaxByteCount))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return none, false
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return none, false
		}
		if key == "signed_genesis" {
			signedGenesis := []byte{}
			if err := decoder.Decode(&signedGenesis); err != nil {
				return none, false
			}
			return bridge.GenesisChain(signedGenesis), true
		}
		value, err := decoder.Token()
		if _, nested := value.(json.Delim); err != nil || nested {
			return none, false
		}
	}
	return none, false
}

// Reads authlog/'s file at construction: the pin no restart may land below, the heads verified before, and, where the
// entries kept reach back to their newest base's tail, the log restored from them with no read. Nothing kept is no
// error.
func (self *ConfigClient) restoreFromStore() error {
	store := self.args.Store
	if store == nil {
		return nil
	}
	reader, err := store.Open(configClientFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer reader.Close()
	source := &configClientStoredLog{
		localConfigProjection:  newLocalConfigProjection(store, configClientDocumentMaxByteCount),
		configClientRowsSource: &configClientRowsSource{client: self, ctx: self.ctx},
	}
	defer source.close()
	document, err := source.readDocument(reader)
	if err != nil {
		return err
	}
	if document.Version != configClientDocumentVersion || document.NetworkId != self.args.NetworkId {
		return errConfigClientDocument
	}
	genesisDigest, err := recordSourceSha256(source.openValue(source.genesis))
	if err != nil {
		return fmt.Errorf("%w: %w", errConfigClientScratch, err)
	}
	if !bytes.Equal(genesisDigest, self.args.GenesisChain[:]) {
		return errConfigClientDocument
	}
	if 0 < len(document.LeftOut) {
		self.keepLeftOut(slices.DeleteFunc(document.LeftOut, func(record *ConfigLeftOutRecord) bool { return record == nil }))
	}
	self.keepDecided(document.Decided)
	if self.rulesNotes != nil {
		if err := self.rulesNotes.restore(document.RulesTaken); err != nil {
			return fmt.Errorf("%w: %w", errConfigClientDocument, err)
		}
	}
	if document.Pin != nil {
		if len(document.Pin.Chain) != sha256.Size {
			return fmt.Errorf("%w: a pin of %d bytes", errConfigClientDocument, len(document.Pin.Chain))
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.raiseFloorWithLock(&bridge.AuthPin{Version: document.Pin.N, Chain: bytes.Clone(document.Pin.Chain)})
		}()
	}
	if refused := document.RefusedBase; refused != nil {
		if len(refused.Chain) != sha256.Size {
			return fmt.Errorf("%w: a refused base's digest of %d bytes", errConfigClientDocument, len(refused.Chain))
		}
		self.refusedBase.Store(refused)
	}
	for _, record := range document.VerifiedHeads {
		if record == nil || len(record.ConfigHeadSha256) != sha256.Size {
			continue
		}
		// a head verified before its records' hashes were kept, or whose hashes are not SHA-256s, is read again
		// rather than anchoring a state that would judge again a record its next base carries (QD-1207), or could not
		// tell what that base changes (config_base_changes.go)
		recordSha256Known := func(recordSha256 []byte) bool {
			return len(recordSha256) == 0 || len(recordSha256) == sha256.Size
		}
		if !record.RecordsKnown || len(record.BaseChain) != sha256.Size || !recordSha256Known(record.SettingsRecordSha256) || !recordSha256Known(record.VersioningRulesRecordSha256) ||
			len(record.PolicySha256) != sha256.Size || len(record.BridgeAdminSha256) != sha256.Size {
			continue
		}
		// a record of no field set encodes as no bytes, which the document omits: its hash says the head held it
		var settings *protocol.ServiceSettings
		if record.Settings != nil || len(record.SettingsRecordSha256) != 0 {
			settings = &protocol.ServiceSettings{}
			if err := proto.Unmarshal(record.Settings, settings); err != nil {
				continue
			}
		}
		facts := &ConfigHeadFacts{Settings: settings, recoveryBodies: map[Id]*configRecoveryBody{}}
		if record.VersioningRules != nil || len(record.VersioningRulesRecordSha256) != 0 {
			facts.VersioningRules = &protocol.VersioningRules{}
			if err := proto.Unmarshal(record.VersioningRules, facts.VersioningRules); err != nil {
				continue
			}
		}
		if len(record.SettingsRecordSha256) != 0 {
			facts.settingsRecordSha256 = bytes.Clone(record.SettingsRecordSha256)
		}
		if len(record.VersioningRulesRecordSha256) != 0 {
			facts.versioningRulesRecordSha256 = bytes.Clone(record.VersioningRulesRecordSha256)
		}
		// a hash that is not a SHA-256 holds no block record (QD-1205)
		if len(record.BridgeBlockRecordSha256) == sha256.Size {
			facts.bridgeBlockRecordSha256 = bytes.Clone(record.BridgeBlockRecordSha256)
		}
		facts.policySha256, facts.bridgeAdminSha256 = bytes.Clone(record.PolicySha256), bytes.Clone(record.BridgeAdminSha256)
		for _, binding := range record.Recovery {
			if binding != nil {
				facts.recoveryBodies[binding.MemberId] = &configRecoveryBody{at: binding.At, kind: binding.Type, body: binding.Body}
			}
		}
		self.rememberHead(record.ConfigHeadSha256, record.ConfigVersion, [sha256.Size]byte(record.BaseChain), facts, record.RecoveryKnown)
	}
	for i := range int(source.signingKeys.size / configProjectionSpanByteCount) {
		span, err := source.span(source.signingKeys, i)
		if err != nil {
			return fmt.Errorf("%w: %w", errConfigClientDocument, err)
		}
		publicKey, err := source.valueBytes(span)
		if err != nil {
			return err
		}
		// bytes of no key are refused, and one no row names verifies nothing
		_, _ = self.logSettings.SigningKeys.Keep(publicKey)
	}
	count := int(source.entries.size / configProjectionSpanByteCount)
	if count == 0 {
		return nil
	}
	first, _, err := source.entryAt(0)
	if err != nil {
		return fmt.Errorf("%w: %w", errConfigClientDocument, err)
	}
	signedGenesis, err := source.valueBytes(source.genesis)
	if err != nil {
		return err
	}
	genesis, err := configParseGenesis(signedGenesis)
	if err != nil {
		return fmt.Errorf("%w: %w", errConfigClientDocument, err)
	}
	// a joining device whose keychain holds no generation of the config repo restores its rows-only pass (QD-817)
	rowsOnly := false
	configRepoId := Id{}
	if self.args.Joiner != nil {
		self.genesis.CompareAndSwap(nil, genesis)
		if configRepoId, err = IdFromBytes(genesis.GetConfigRepoId()); err != nil {
			return fmt.Errorf("%w: %w", errConfigClientDocument, err)
		}
		held, _ := self.args.Joiner.RepoKeyHeld(configRepoId)
		rowsOnly = !held
	}
	// The genesis byte slice belongs only to this log. A restart from
	// entry 1 judges every head it can read. A later start uses the newest base.
	newLog := func() *ConfigLog {
		log := newConfigLog(self.logSettings, genesis, self.args.GenesisChain, signedGenesis)
		log.rowsOnly = rowsOnly
		if !rowsOnly {
			log.vetoes = &self.vetoes.held
		}
		return log
	}
	restoreNewest := func(log *ConfigLog) error {
		return log.restoreEntries(count, source.entryAt, configRetainedRowsSource{next: source, privateRestart: true}, nil)
	}
	log := newLog()
	if first.GetN() == 1 {
		err = source.replayFromGenesis(log, count)
		if errors.Is(err, ErrConfigHeadUnavailable) || errors.Is(err, ErrConfigRowsUnavailable) {
			// with its store away the device reads no older base's head, and it keeps the rows of two bases alone: the
			// newest base's head it verified before (the file header's full tail row). Where that is not held either,
			// the replay's own reason stands
			newest := newLog()
			if newestErr := restoreNewest(newest); newestErr == nil {
				log, err = newest, nil
			} else {
				err = fmt.Errorf("%w; from its newest base: %w", err, newestErr)
			}
		}
	} else {
		err = restoreNewest(log)
	}
	if err != nil {
		// the kept 64 KiB rarely reach a base's tail: the first follow reads the rest from api, held to the pin
		return err
	}
	if err := log.checkFloor(self.floorPin()); err != nil {
		return err
	}
	if rowsOnly {
		// nothing is confirmed by it: the key client takes its state for the config group's join alone
		self.unconfirmed.Store(log)
		self.args.Joiner.AuthUnconfirmed(log.State(), configRepoId)
		return nil
	}
	if base := log.State().Base(); base != nil {
		self.startBase = base.GetVersion()
	}
	// a kept log turned on a feature the release that kept it did not implement: it was rebuilt here under this
	// release's rules, and waits for the network's next base before anything acts on it (§16.6's update row)
	if faulty := log.State().AuthFeatures() &^ AuthFeature(document.AuthFeatures); faulty != 0 {
		log.startRederive(faulty)
	}
	if document.Held != nil {
		held, err := document.Held.held()
		if err != nil {
			return fmt.Errorf("%w: %w", errConfigClientDocument, err)
		}
		log.adoptHeld(held)
	}
	self.configLog.Store(log)
	self.keptState.Store(log.State())
	self.position.Set(log.Pin().GetVersion())
	self.stopped.Set(self.Fork())
	return nil
}
