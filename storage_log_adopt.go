//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrConfigAdoptNoRun      = errors.New("config adoption has no witnessed run")
	ErrConfigAdoptDisagrees  = errors.New("config adoption disagrees with the store's pin")
	ErrConfigRestoreRequired = errors.New("config restore is required")
)

// StorageBackend supplies the durable control files outside the objects a
// migration exports. A holder opens a single writer on its storage backend.
type ConfigSequencerControl interface {
	ReadControl(context.Context, string) ([]byte, error)
	WriteControl(context.Context, string, []byte) error
	DeleteControl(context.Context, string) error
}

// A holder's durable recovery record for one network's log (D-TEAM-39): the
// tip the last adoption committed, the floor a restored log must hold on its
// chain, and the tip of an adoption whose objects are being written.
type ConfigSequencerCheckpoint struct {
	Committed *bridge.AuthPin `json:"committed,omitempty"`
	Floor     *bridge.AuthPin `json:"floor,omitempty"`
	Writing   *bridge.AuthPin `json:"writing,omitempty"`
	// Set while the log is stopped for its handoff (storage_log_moved.go): another holder appends to it.
	Moved *ConfigSequencerMoved `json:"moved,omitempty"`
}

// Whether a restore is due or an adoption is half written. Appends answer
// restore_required until Restore finishes.
func (self ConfigSequencerCheckpoint) restoring() bool {
	return self.Floor != nil || self.Writing != nil
}

// The control file that holds a network's checkpoint.
func configSequencerControlName(id Id) string {
	return "migrate/config-log-" + id.String()
}

// Loads the network's checkpoint from the control files: empty when there is
// none, an error for a malformed one. A sequencer with no control reads
// nothing.
func (self *ConfigSequencer) checkpointRead(ctx context.Context, network *configSequencerNetwork) error {
	if self.settings.Control == nil {
		return nil
	}
	body, err := self.settings.Control.ReadControl(ctx, configSequencerControlName(network.id))
	if errors.Is(err, ErrBlobNotFound) {
		network.checkpoint = ConfigSequencerCheckpoint{}
		return nil
	}
	if err != nil {
		return err
	}
	var checkpoint ConfigSequencerCheckpoint
	if err := json.Unmarshal(body, &checkpoint); err != nil {
		return err
	}
	if (checkpoint.Committed != nil && !validConfigAdoptionPin(checkpoint.Committed)) ||
		(checkpoint.Floor != nil && !validConfigAdoptionPin(checkpoint.Floor)) ||
		(checkpoint.Writing != nil && !validConfigAdoptionPin(checkpoint.Writing)) ||
		(checkpoint.Moved != nil && !validConfigAdoptionPin(checkpoint.Moved.Tip)) {
		return errors.New("malformed config recovery checkpoint")
	}
	network.checkpoint = checkpoint
	return nil
}

// Saves the checkpoint, deleting its control file once it holds nothing, and
// keeps it on the network's slot. A sequencer with no control keeps it in
// memory alone.
func (self *ConfigSequencer) checkpointWrite(ctx context.Context, network *configSequencerNetwork, checkpoint ConfigSequencerCheckpoint) error {
	if control := self.settings.Control; control != nil {
		name := configSequencerControlName(network.id)
		if checkpoint.restoring() || checkpoint.Committed != nil || checkpoint.Moved != nil {
			body, err := json.Marshal(checkpoint)
			if err != nil {
				return err
			}
			if err := control.WriteControl(ctx, name, body); err != nil {
				return err
			}
		} else if err := control.DeleteControl(ctx, name); err != nil {
			return err
		}
	}
	network.checkpoint = checkpoint
	return nil
}

// The 409 restore_required refusal.
func configSequencerRestoreRequired() error {
	return &ConfigSequencerError{Status: http.StatusConflict, Code: "restore_required", Err: ErrConfigRestoreRequired}
}

// Whether reads may be served: yes while a restore is only due, and no while
// an adoption's objects are being written.
func (self *ConfigSequencer) readable(ctx context.Context, network *configSequencerNetwork) error {
	if err := self.checkpointRead(ctx, network); err != nil {
		return configSequencerUnavailable(nil, err)
	}
	// A rolled-back store may serve its old verified prefix to help devices
	// find it. Adoption's partial durable writes must stay private.
	if network.checkpoint.Writing != nil {
		return configSequencerRestoreRequired()
	}
	return nil
}

// Before opening an exported store to writers, its holder records the known
// floor and waits for devices to witness the retained continuation.
func (self *ConfigSequencer) RequireRestore(ctx context.Context, id Id, floor *bridge.AuthPin) error {
	if self.settings.Control == nil || !validConfigAdoptionPin(floor) {
		return errors.New("config restore requires durable control and a valid pin")
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return err
	}
	return self.requireRestore(ctx, network, floor)
}

// Raises the checkpoint's floor to a higher pin. A lower or equal one changes
// nothing, and an equal position on another chain disagrees.
func (self *ConfigSequencer) requireRestore(ctx context.Context, network *configSequencerNetwork, floor *bridge.AuthPin) error {
	checkpoint := network.checkpoint
	if checkpoint.Floor != nil && floor.GetVersion() <= checkpoint.Floor.GetVersion() {
		if floor.GetVersion() == checkpoint.Floor.GetVersion() && !equalConfigAdoptionPin(floor, checkpoint.Floor) {
			return ErrConfigAdoptDisagrees
		}
		return nil
	}
	checkpoint.Floor = proto.Clone(floor).(*bridge.AuthPin)
	return self.checkpointWrite(ctx, network, checkpoint)
}

// Ends the restore that waits at copy, the tip of the export this store was restored from, by the store's own log,
// which the export brought whole. A floor a device raised past the copy, a run half written and a log that does not
// hold the copy all keep waiting.
func (self *ConfigSequencer) restoreFromCopy(ctx context.Context, id Id, copy *bridge.AuthPin) error {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	if err := self.checkpointRead(ctx, network); err != nil {
		return err
	}
	checkpoint := network.checkpoint
	if checkpoint.Writing != nil || !equalConfigAdoptionPin(checkpoint.Floor, copy) {
		return nil
	}
	if err := self.catchUp(ctx, network); err != nil {
		return err
	}
	if network.log == nil || !network.log.State().OnChain(copy) {
		return nil
	}
	checkpoint.Floor = nil
	return self.checkpointWrite(ctx, network, checkpoint)
}

// Handles a statement the verifier refused as a replay or for its signer
// while its header pins a position past the cached tip. Where the store holds
// the next entry, that entry is applied and the append judges again (true).
// Where it does not, and this is a holder, and a standing member device that
// is neither read-only nor paired signed the statement within its lifetime,
// the store is behind what a device witnessed: the pin becomes the restore
// floor and the answer is restore_required. Anything else leaves the refusal
// standing (false).
func (self *ConfigSequencer) followStatementPin(ctx context.Context, network *configSequencerNetwork, signedBytes []byte, timeMs int64) (bool, error) {
	signed := &bridge.Signed{}
	if proto.Unmarshal(signedBytes, signed) != nil {
		return false, nil
	}
	kind := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(kind)
	if !ok {
		return false, nil
	}
	body, err := ParseConfigStatement(purpose, kind, signed.GetBody())
	statement, ok := body.(configHeaderMessage)
	if err != nil || !ok {
		return false, nil
	}
	header := statement.GetHeader()
	tip := network.log.Pin()
	at := header.GetAt()
	if !bytes.Equal(header.GetNetworkId(), network.id.Bytes()) || !validConfigAdoptionPin(at) || at.GetVersion() <= tip.GetVersion() {
		return false, nil
	}
	entry, err := self.entry(ctx, network.id, tip.GetVersion()+1)
	if err == nil {
		if err := self.apply(ctx, network, entry); err != nil {
			network.clearVerifierAfter(err)
			return false, configSequencerUnavailable(tip, err)
		}
		return true, nil
	}
	if !errors.Is(err, ErrBlobNotFound) {
		return false, configSequencerUnavailable(tip, err)
	}
	if self.settings.Control == nil {
		return false, nil
	}
	state := network.log.State()
	signer, err := state.verifySigner(signed, purpose, kind, timeMs)
	if err != nil || signer.Kind != ConfigSignerSidecar {
		return false, nil
	}
	row, standing := state.standingSidecar(signer.SidecarId, timeMs)
	if !standing || !configRowMemberDevice(row) || configRowReadOnly(row) || configSequencerPaired(row) ||
		len(header.GetNonce()) != configNonceByteCount || header.GetNotAfterMs() < timeMs ||
		timeMs+configStatementMaxLifetimeMs < header.GetNotAfterMs() {
		return false, nil
	}
	if err := self.requireRestore(ctx, network, at); err != nil {
		return false, configSequencerUnavailable(tip, err)
	}
	return false, configSequencerRestoreRequired()
}

// One entry of a run: its position, its chain digest, the SHA-256 of its
// bytes, its rows' digest if it is a base, and the bytes, which are borrowed.
type configAdoptEntry struct {
	position uint64
	chain    [sha256.Size]byte
	digest   [sha256.Size]byte
	rows     *[sha256.Size]byte
	bytes    []byte
}

// Evidence consumed by WriteRun. An entry's original bytes and the signed
// Genesis remain at their original positions. Inputs are borrowed until that
// call returns, and WriteRun checks their digests again before it writes.
type ConfigAdoptedRun struct {
	genesis    []byte
	genesisSum [sha256.Size]byte
	from       *bridge.AuthPin
	entries    []configAdoptEntry
	rows       map[[sha256.Size]byte][]byte
	state      *ConfigState
	stoppedAt  uint64
	witnessed  bool
	descended  bool
	policy     configAdoptPolicy
}

// The rules that can change a verdict. A spend check is an opaque callback,
// so its evidence belongs to the settings that name it: a sequencer verifies
// each network under its own copy of them (ConfigSequencer.verifierSettings),
// and every copy is one policy.
type configAdoptPolicy struct {
	pinRetentionMs int64
	recovery       ConfigRecoverySettings
	prefix         AclPrefixSettings
	spend          *ConfigLogSettings
	keyed          bool
}

// The policy a verifier's settings give, by which WriteRun refuses a run
// verified under other rules.
func configAdoptPolicyOf(settings *ConfigLogSettings) configAdoptPolicy {
	prefix := settings.AclPrefix
	if prefix == nil {
		prefix = DefaultAclPrefixSettings()
	}
	policy := configAdoptPolicy{
		pinRetentionMs: settings.BasePinRetention.Milliseconds(),
		recovery:       *settings.recovery(),
		prefix:         *prefix,
		keyed:          settings.BridgeBodyJudge != nil,
	}
	if settings.AclSpendCheck != nil {
		policy.spend = settings
		if settings.copiedFrom != nil {
			policy.spend = settings.copiedFrom
		}
	}
	return policy
}

// The run's newest verified pin, nil for no run.
func (self *ConfigAdoptedRun) Tip() *bridge.AuthPin {
	if self == nil || self.state == nil {
		return nil
	}
	return self.state.Pin()
}

// The verified state at the run's tip, nil for no run.
func (self *ConfigAdoptedRun) State() *ConfigState {
	if self == nil {
		return nil
	}
	return self.state
}

// The position the run stops before, where the uploads held no entry that
// enough members agree on; 0 when it stops for no such reason.
func (self *ConfigAdoptedRun) StoppedAt() uint64 {
	if self == nil {
		return 0
	}
	return self.stoppedAt
}

// Whether a pin lies on the run's history: nil, a pin the verified state
// holds, the pin the run continues from, or one of its entries' pins.
func (self *ConfigAdoptedRun) onChain(pin *bridge.AuthPin) bool {
	if pin == nil {
		return true
	}
	if self.state.OnChain(pin) || equalConfigAdoptionPin(self.from, pin) {
		return true
	}
	i, found := slices.BinarySearchFunc(self.entries, pin.GetVersion(), func(entry configAdoptEntry, position uint64) int {
		switch {
		case entry.position < position:
			return -1
		case position < entry.position:
			return 1
		default:
			return 0
		}
	})
	return found && bytes.Equal(self.entries[i].chain[:], pin.GetChain())
}

// Indexes rows by their SHA-256.
func configAdoptRows(rows [][]byte) map[[sha256.Size]byte][]byte {
	byDigest := make(map[[sha256.Size]byte][]byte, len(rows))
	for _, value := range rows {
		byDigest[sha256.Sum256(value)] = value
	}
	return byDigest
}

// The verifier's rows source over a run's rows, failing for a digest none of
// them has.
func configAdoptRowsSource(rows map[[sha256.Size]byte][]byte) ConfigRowsOnlySource {
	return func(_ Id, digest []byte) ([]byte, error) {
		if len(digest) != sha256.Size {
			return nil, errors.New("config adoption rows digest has the wrong length")
		}
		if body, ok := rows[[sha256.Size]byte(digest)]; ok {
			return body, nil
		}
		return nil, errors.New("config adoption is missing a base's rows")
	}
}

// An empty run under a Genesis, continuing from a pin when one is given, with
// the settings' policy.
func newConfigAdoptedRun(settings *ConfigLogSettings, genesis []byte, from *bridge.AuthPin) *ConfigAdoptedRun {
	return &ConfigAdoptedRun{
		genesis: genesis, genesisSum: sha256.Sum256(genesis), from: from,
		rows: make(map[[sha256.Size]byte][]byte), policy: configAdoptPolicyOf(settings),
	}
}

// Adds a parsed entry to the run, and for a base the rows of exactly its
// digest and size, without which it fails.
func (self *ConfigAdoptedRun) add(entry *configSequencerEntry, rows map[[sha256.Size]byte][]byte) error {
	part := configAdoptEntry{
		position: entry.pin.GetVersion(), chain: [sha256.Size]byte(entry.pin.GetChain()),
		digest: sha256.Sum256(entry.bytes), bytes: entry.bytes,
	}
	if entry.header != nil {
		digest := [sha256.Size]byte(entry.header.GetRowsSha256())
		body, ok := rows[digest]
		if !ok || len(body) != int(entry.header.GetRowsByteCount()) {
			return errors.New("config adoption is missing the exact rows of a base")
		}
		self.rows[digest] = body
		part.rows = &digest
	}
	self.entries = append(self.entries, part)
	return nil
}

// Applies an entry to the verifier and fails on any refusal: a run carries no
// entry the log's rules reject.
func applyConfigAdoption(log *ConfigLog, entry *configSequencerEntry, rows ConfigRowsSource) error {
	verdict, err := log.Apply(entry.bytes, rows)
	if err != nil {
		return err
	}
	if !verdict.Accepted() {
		return fmt.Errorf("config adoption entry %d: %w", entry.pin.GetVersion(), verdict.Refusal)
	}
	return nil
}

// Verifies from the first retained base onward, then verifies starting at the
// newest base independently. A new store must already have an authentic
// Genesis; the caller supplies its out-of-band owner or holder binding.
func verifyConfigAdoptRun(settings *ConfigLogSettings, genesis []byte, entries [][]byte, rows map[[sha256.Size]byte][]byte) (*ConfigAdoptedRun, error) {
	if len(entries) == 0 {
		return nil, ErrConfigAdoptNoRun
	}
	log, err := NewConfigLogRowsOnly(settings, genesis)
	if err != nil {
		return nil, err
	}
	run := newConfigAdoptedRun(settings, genesis, nil)
	source := configAdoptRowsSource(rows)
	anchored := false
	for i, body := range entries {
		entry, err := parseConfigSequencerEntry(log.networkId, body)
		if err != nil {
			return nil, err
		}
		if err := run.add(entry, rows); err != nil {
			return nil, err
		}
		if i == 0 && entry.pin.GetVersion() == 1 {
			anchored = true
		}
		if anchored {
			if err := applyConfigAdoption(log, entry, source); err != nil {
				return nil, err
			}
		} else if entry.header != nil {
			log, err = RestoreConfigLogRowsOnly(settings, &ConfigRetained{SignedGenesis: genesis, Entries: entries[:i+1]}, source, nil)
			if err != nil {
				return nil, err
			}
			anchored = true
		}
	}
	if !anchored || log.State().Base() == nil {
		return nil, errors.New("config adoption holds no base")
	}
	newest, err := RestoreConfigLogRowsOnly(settings, &ConfigRetained{SignedGenesis: genesis, Entries: entries}, source, nil)
	if err != nil {
		return nil, err
	}
	if !equalConfigAdoptionPin(log.Pin(), newest.Pin()) {
		return nil, ErrConfigAdoptDisagrees
	}
	run.state = log.State()
	return run, nil
}

// Verifies the run a handoff, an upgrade or a downgrade delivers, as a new
// device would at its newest base: every chain, signature and signer rule
// from its first base, and the config head's descent from C_0 through
// configPushes. Uses the default keyless rules.
func VerifyConfigHandoff(genesis []byte, entries [][]byte, rows [][]byte, configPushes [][]byte) (*ConfigAdoptedRun, error) {
	return verifyConfigHandoff(DefaultConfigLogSettings(), genesis, entries, rows, configPushes)
}

// Uses the destination's configured keyless verdict rules.
func (self *ConfigSequencer) VerifyConfigHandoff(genesis []byte, entries [][]byte, rows [][]byte, configPushes [][]byte) (*ConfigAdoptedRun, error) {
	return verifyConfigHandoff(self.settings.Verifier, genesis, entries, rows, configPushes)
}

// Verifies the run, then its config head's descent, and marks it descended.
func verifyConfigHandoff(settings *ConfigLogSettings, genesis []byte, entries [][]byte, rows [][]byte, configPushes [][]byte) (*ConfigAdoptedRun, error) {
	run, err := verifyConfigAdoptRun(settings, genesis, entries, configAdoptRows(rows))
	if err != nil {
		return nil, err
	}
	if err := run.checkDescent(nil, configPushes); err != nil {
		return nil, err
	}
	run.descended = true
	return run, nil
}

// Checks that configPushes lead to the config head the run's base names, from
// previous's head or, with none, from C_0.
func (self *ConfigAdoptedRun) checkDescent(previous *bridge.ProjectionHeader, configPushes [][]byte) error {
	repo, err := IdFromBytes(self.state.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	// The signed base commits to the exact config head. The repo's readers
	// authenticate historical pushes at their own positions.
	return CheckConfigPushes(repo, previous, self.state.Base(), configPushes)
}

// Verifies a renewal's continuation on the receiving log's exact pin, with
// overlap checked before the continuation is replayed. The receiving verifier
// is untouched. An empty continuation has to be authorized by its caller.
func (self *ConfigLog) VerifyContinuation(entries [][]byte, rows [][]byte, configPushes [][]byte) (*ConfigAdoptedRun, error) {
	if !self.RowsOnly() || self.State().Base() == nil {
		return nil, ErrConfigAdoptNoRun
	}
	old := self.State()
	run := newConfigAdoptedRun(self.settings, self.signedGenesis, old.Pin())
	run.state = old
	byDigest := configAdoptRows(rows)
	var log *ConfigLog
	var previous *configSequencerEntry
	for _, body := range entries {
		entry, err := parseConfigSequencerEntry(self.networkId, body)
		if err != nil {
			return nil, err
		}
		if previous != nil && (entry.pin.GetVersion()-1 != previous.pin.GetVersion() ||
			!bytes.Equal(entry.value.GetPrevChain(), previous.pin.GetChain())) {
			return nil, ErrConfigAdoptDisagrees
		}
		previous = entry
		if entry.pin.GetVersion() <= old.Pin().GetVersion() {
			if !old.OnChain(entry.pin) {
				return nil, ErrConfigAdoptDisagrees
			}
			continue
		}
		if log == nil {
			if entry.pin.GetVersion()-1 != old.Pin().GetVersion() || !bytes.Equal(entry.value.GetPrevChain(), old.Pin().GetChain()) {
				return nil, ErrConfigAdoptDisagrees
			}
			retained := &ConfigRetained{SignedGenesis: self.signedGenesis, Rows: self.baseRows}
			for _, kept := range self.kept {
				retained.Entries = append(retained.Entries, kept.entryBytes)
			}
			log, err = RestoreConfigLogRowsOnly(self.settings, retained, configAdoptRowsSource(byDigest), old.Pin())
			if err != nil {
				return nil, err
			}
		}
		if err := run.add(entry, byDigest); err != nil {
			return nil, err
		}
		if err := applyConfigAdoption(log, entry, configAdoptRowsSource(byDigest)); err != nil {
			return nil, err
		}
	}
	if log != nil {
		run.state = log.State()
	}
	base := old.Base()
	if uint64(len(configPushes)) == run.state.Base().GetConfigVersion() {
		// The full walk must pass through the receiving verifier's config
		// head as well as reach the newly signed base.
		oldVersion := base.GetConfigVersion()
		if uint64(len(configPushes)) < oldVersion {
			return nil, ErrConfigAdoptDisagrees
		}
		repo, err := IdFromBytes(old.Genesis().GetConfigRepoId())
		if err != nil {
			return nil, err
		}
		if err := CheckConfigPushes(repo, nil, base, configPushes[:oldVersion]); err != nil {
			return nil, err
		}
		base = nil
	}
	if err := run.checkDescent(base, configPushes); err != nil {
		return nil, err
	}
	run.descended = true
	return run, nil
}

// One device's re-seed upload, with the sidecar that made it.
type ConfigAdoptUpload struct {
	SidecarId Id
	Upload    *ConfigReseedUpload
}

// The member a sidecar uploads for, if it may: a member's device standing at
// the state's own time, neither read-only, paired nor suspended.
func configAdoptUploader(state *ConfigState, id Id) (Id, bool) {
	row, standing := state.standingSidecar(id, state.timeMs)
	if !standing || !configRowMemberDevice(row) || configRowReadOnly(row) || configSequencerPaired(row) {
		return Id{}, false
	}
	acl, err := state.Acl()
	if err != nil || acl.Suspended(id) {
		return Id{}, false
	}
	return configRowMember(row)
}

// How many distinct members an adoption needs: 2 where the state admits
// uploaders of two or more members, else 1.
func configAdoptMemberCount(state *ConfigState) int {
	memberIds := map[Id]bool{}
	for id := range state.sidecars {
		if member, ok := configAdoptUploader(state, id); ok {
			memberIds[member] = true
			if 2 <= len(memberIds) {
				return 2
			}
		}
	}
	return max(1, len(memberIds))
}

// The site-loss rule counts distinct eligible members, allowing a personal
// run whose verified state admits uploaders for a single member.
func AdoptConfigUploads(floor *bridge.AuthPin, uploads []ConfigAdoptUpload) (*ConfigAdoptedRun, error) {
	return adoptConfigUploads(DefaultConfigLogSettings(), floor, uploads, nil)
}

// Uses the destination's configured keyless verdict rules.
func (self *ConfigSequencer) AdoptConfigUploads(floor *bridge.AuthPin, uploads []ConfigAdoptUpload) (*ConfigAdoptedRun, error) {
	return adoptConfigUploads(self.settings.Verifier, floor, uploads, nil)
}

// Tries each Signed Genesis the uploads carry with entries, or with a guard
// only the guard's, and adopts the one run that verifies. Two that do
// disagree. None is ErrConfigAdoptNoRun, or the last failure.
func adoptConfigUploads(settings *ConfigLogSettings, floor *bridge.AuthPin, uploads []ConfigAdoptUpload, guard *ConfigAdoptedRun) (*ConfigAdoptedRun, error) {
	geneses := map[[sha256.Size]byte][]byte{}
	for _, upload := range uploads {
		if upload.Upload != nil && len(upload.Upload.Entries) != 0 && upload.Upload.SignedGenesis != nil {
			digest := bridge.GenesisChain(upload.Upload.SignedGenesis)
			if guard == nil || guard.state.genesisChain == digest {
				geneses[digest] = upload.Upload.SignedGenesis
			}
		}
	}
	var adopted *ConfigAdoptedRun
	var lastErr error = ErrConfigAdoptNoRun
	for digest, genesis := range geneses {
		run, err := adoptConfigUploadsUnder(settings, floor, uploads, digest, genesis, guard)
		if err != nil {
			lastErr = err
			continue
		}
		if adopted != nil {
			return nil, ErrConfigAdoptDisagrees
		}
		adopted = run
	}
	if adopted == nil {
		return nil, lastErr
	}
	adopted.witnessed = true
	return adopted, nil
}

// Select the latest proved state without switching to a different history.
func latestConfigAdoptRun(latest, candidate *ConfigAdoptedRun) (*ConfigAdoptedRun, error) {
	if latest == nil {
		return candidate, nil
	}
	if latest.state.n < candidate.state.n {
		latest, candidate = candidate, latest
	}
	if !latest.onChain(candidate.Tip()) {
		return nil, ErrConfigAdoptDisagrees
	}
	return latest, nil
}

// The adoption under one Genesis. Each upload with entries is verified alone,
// and the newest verified state on the floor's chain, or the guard's, names
// the eligible uploaders. Each position then takes the one entry enough
// distinct members hold, by its bytes or by a pin of an entry another upload
// carried, and the run stops at the first gap or disagreement. The joined run
// is verified again whole, must hold the floor, is refused if its own state
// needs more members than vouched for it, and is marked descended when an
// eligible config writer's pushes prove its head.
func adoptConfigUploadsUnder(settings *ConfigLogSettings, floor *bridge.AuthPin, uploads []ConfigAdoptUpload, digest [sha256.Size]byte, genesis []byte, guard *ConfigAdoptedRun) (*ConfigAdoptedRun, error) {
	rows := make(map[[sha256.Size]byte][]byte)
	toVerify := make([]ConfigAdoptUpload, 0, len(uploads))
	for _, input := range uploads {
		if input.Upload == nil || sha256.Sum256(input.Upload.SignedGenesis) != digest {
			continue
		}
		for _, body := range input.Upload.Rows {
			rows[sha256.Sum256(body)] = body
		}
		toVerify = append(toVerify, input)
	}
	type verifiedUpload struct {
		id  Id
		run *ConfigAdoptedRun
	}
	var verified []verifiedUpload
	latest := guard
	for _, input := range toVerify {
		if len(input.Upload.Entries) == 0 {
			continue
		}
		run, err := verifyConfigAdoptRun(settings, genesis, input.Upload.Entries, rows)
		if err != nil {
			continue
		}
		verified = append(verified, verifiedUpload{id: input.SidecarId, run: run})
		if guard == nil && run.onChain(floor) {
			latest, err = latestConfigAdoptRun(latest, run)
			if err != nil {
				return nil, err
			}
		}
	}
	if len(verified) == 0 {
		return nil, ErrConfigAdoptNoRun
	}
	if latest == nil {
		return nil, ErrConfigAdoptDisagrees
	}
	best := latest.state

	type vote struct {
		entry   []byte
		members map[Id]bool
	}
	candidates := map[uint64]map[[sha256.Size]byte]*vote{}
	genesisMembers := map[Id]bool{}
	add := func(n uint64, chain [sha256.Size]byte, member Id, body []byte) {
		at := candidates[n]
		if at == nil {
			at = make(map[[sha256.Size]byte]*vote)
			candidates[n] = at
		}
		candidate := at[chain]
		if candidate == nil {
			candidate = &vote{members: make(map[Id]bool)}
			at[chain] = candidate
		}
		if body != nil {
			candidate.entry = body
		}
		candidate.members[member] = true
	}
	for _, input := range verified {
		if !latest.onChain(input.run.Tip()) {
			continue
		}
		member, ok := configAdoptUploader(best, input.id)
		if !ok {
			continue
		}
		genesisMembers[member] = true
		for _, entry := range input.run.entries {
			add(entry.position, entry.chain, member, entry.bytes)
		}
	}
	for _, input := range toVerify {
		if len(input.Upload.Entries) != 0 {
			continue
		}
		member, ok := configAdoptUploader(best, input.SidecarId)
		if !ok {
			continue
		}
		for _, pin := range input.Upload.Pins {
			if !validConfigAdoptionPin(pin) || pin.GetVersion() == 0 {
				continue
			}
			chain := [sha256.Size]byte(pin.GetChain())
			candidate := candidates[pin.GetVersion()][chain]
			if candidate != nil && candidate.entry != nil {
				candidate.members[member] = true
				// The phone holds the same signed Genesis and a pin
				// for an independently verified entry.
				genesisMembers[member] = true
			}
		}
	}
	required := configAdoptMemberCount(best)
	if len(genesisMembers) < required {
		return nil, ErrConfigAdoptNoRun
	}
	var entries [][]byte
	var last *configSequencerEntry
	var stoppedAt uint64
	positions := make([]uint64, 0, len(candidates))
	for n := range candidates {
		positions = append(positions, n)
	}
	slices.Sort(positions)
	for _, n := range positions {
		if last != nil && n-1 != last.pin.GetVersion() {
			stoppedAt = last.pin.GetVersion() + 1
			break
		}
		var next *configSequencerEntry
		for _, candidate := range candidates[n] {
			if candidate.entry == nil || len(candidate.members) < required {
				continue
			}
			entry, err := parseConfigSequencerEntry(best.NetworkId(), candidate.entry)
			if err != nil {
				return nil, err
			}
			if next != nil {
				return nil, ErrConfigAdoptDisagrees
			}
			next = entry
		}
		if next == nil && last == nil {
			continue
		}
		if next == nil || (last != nil && !bytes.Equal(next.value.GetPrevChain(), last.pin.GetChain())) {
			stoppedAt = n
			break
		}
		entries = append(entries, next.bytes)
		last = next
	}
	run, err := verifyConfigAdoptRun(settings, genesis, entries, rows)
	if err != nil {
		return nil, err
	}
	if !run.onChain(floor) {
		return nil, ErrConfigAdoptDisagrees
	}
	if required < configAdoptMemberCount(run.state) {
		return nil, ErrConfigAdoptNoRun
	}
	for _, input := range toVerify {
		_, eligible := configAdoptUploader(best, input.SidecarId)
		if !eligible || !run.state.IsConfigWriter(input.SidecarId) || len(input.Upload.ConfigPushes) == 0 {
			continue
		}
		if run.checkDescent(nil, input.Upload.ConfigPushes) == nil {
			run.descended = true
			break
		}
	}
	run.stoppedAt = stoppedAt
	return run, nil
}

// Writes a verified run whose config head's descent was proved (a handoff's,
// an upgrade's, a continuation's) into the store, create-once, equal bytes
// counting as done, so a retry after a lost answer is safe. Refused while a
// restore is due.
func (self *ConfigSequencer) WriteRun(ctx context.Context, id Id, run *ConfigAdoptedRun) error {
	return self.writeRun(ctx, id, run, false, nil)
}

// Writes a verified run as WriteRun does into a store that holds none of the log, or that handed the log to from, the
// zero id for api, and takes it back: the run then continues what this store stopped at, and the stop ends in the write
// that commits the run. A log stopped for another holder than from is taken back only with a run that goes on past that
// stop: the holder it went to has given it on since, and from has stopped at the run's end for this store. One that
// ends at the stop or before it stays the other holder's.
func (self *ConfigSequencer) TakeRunBack(ctx context.Context, id Id, run *ConfigAdoptedRun, from Id) error {
	return self.writeRun(ctx, id, run, false, &from)
}

// Judges run as TakeRunBack would and writes nothing. A mover asks this before the run's source stops for it: a log
// stopped for a store that then refuses it would be left with no sequencer.
func (self *ConfigSequencer) CheckRunBack(ctx context.Context, id Id, run *ConfigAdoptedRun, from Id) error {
	if err := self.checkRunForm(id, run, false); err != nil {
		return err
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	_, _, err = self.judgeRun(ctx, network, run, false, &from)
	return err
}

// Whether err is this store's own word that it does not take a run, rather than a store it could not read.
func configRunNotTaken(err error) bool {
	return errors.Is(err, ErrConfigAdoptDisagrees) || errors.Is(err, ErrConfigAdoptNoRun) ||
		errors.Is(err, ErrConfigRestoreRequired) || configLogMoved(err)
}

// Writes a witnessed run to end a restore (D-TEAM-39). A holder's alone,
// since it needs the control files, and the run must hold the checkpoint's
// floor.
func (self *ConfigSequencer) Restore(ctx context.Context, id Id, run *ConfigAdoptedRun) error {
	return self.writeRun(ctx, id, run, true, nil)
}

// The adoption write. It refuses a run of another network, of other rules or
// of changed bytes, and one that the store's own entries, floor or
// half-written tip do not lie under. It compares every object the store
// already holds before writing any, records the tip as writing, creates the
// rows, the entries and last the Genesis, reloads the verifier, which must
// reach the run's tip, and commits the checkpoint. A restore with no descent
// proof must keep the store's config head. A retry of the same run after a
// kill at any step finishes it.
func (self *ConfigSequencer) writeRun(ctx context.Context, id Id, run *ConfigAdoptedRun, restore bool, back *Id) error {
	if err := self.checkRunForm(id, run, restore); err != nil {
		return err
	}
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	have, done, err := self.judgeRun(ctx, network, run, restore, back)
	if err != nil || done {
		return err
	}
	return self.commitRun(ctx, network, run, have)
}

// Refuses a run of another network or of other rules, and one with no proof of what it is written for.
func (self *ConfigSequencer) checkRunForm(id Id, run *ConfigAdoptedRun, restore bool) error {
	if run == nil || run.state == nil || run.state.NetworkId() != id || sha256.Sum256(run.genesis) != run.genesisSum {
		return ErrConfigAdoptNoRun
	}
	if run.policy.keyed || run.policy != configAdoptPolicyOf(self.settings.Verifier) {
		return fmt.Errorf("%w: the run was verified under different authorization rules", ErrConfigAdoptDisagrees)
	}
	if restore && (!run.witnessed || self.settings.Control == nil) {
		return ErrConfigAdoptNoRun
	}
	if !restore && !run.descended {
		return ErrConfigAdoptNoRun
	}
	return nil
}

// Whether the store takes run, under the network's gate and with no write: the tip its own entries end at, nil with
// none, and whether it holds the run whole already.
func (self *ConfigSequencer) judgeRun(ctx context.Context, network *configSequencerNetwork, run *ConfigAdoptedRun, restore bool, back *Id) (*bridge.AuthPin, bool, error) {
	id := network.id
	if err := self.checkMoved(id); err != nil {
		return nil, false, err
	}
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, false, err
	}
	checkpoint := network.checkpoint
	tip := run.Tip()
	if err := checkpoint.movedRefusal(); err != nil {
		if back == nil {
			return nil, false, err
		}
		if checkpoint.Moved.Holder != *back && (tip.GetVersion() <= checkpoint.Moved.Tip.GetVersion() || !run.onChain(checkpoint.Moved.Tip)) {
			return nil, false, err
		}
	}
	if checkpoint.Floor != nil && !restore {
		return nil, false, configSequencerRestoreRequired()
	}
	if checkpoint.Writing != nil && !equalConfigAdoptionPin(checkpoint.Writing, tip) {
		return nil, false, ErrConfigAdoptDisagrees
	}
	if !run.onChain(checkpoint.Floor) {
		return nil, false, ErrConfigAdoptDisagrees
	}

	// Compare existing objects before any new writes. The immutable creates
	// then make a retry safe even if an answer to the original write was lost.
	genesisKey := ConfigEntryKey(id, 0)
	err := self.immutableMatch(ctx, genesisKey, run.genesis)
	fresh := errors.Is(err, ErrBlobNotFound)
	if !fresh && err != nil {
		return nil, false, err
	}
	if fresh && run.from != nil {
		return nil, false, ErrConfigAdoptDisagrees
	}
	var have *bridge.AuthPin
	if !fresh {
		if err := self.catchUp(ctx, network); err != nil {
			return nil, false, err
		}
		if network.log == nil {
			return nil, false, ErrConfigAdoptDisagrees
		}
		have = network.log.Pin()
		if tip.GetVersion() < have.GetVersion() || !run.onChain(have) {
			return nil, false, ErrConfigAdoptDisagrees
		}
		if run.from != nil && !network.log.State().OnChain(run.from) {
			return nil, false, ErrConfigAdoptDisagrees
		}
	}
	if !checkpoint.restoring() && checkpoint.Moved == nil && equalConfigAdoptionPin(checkpoint.Committed, tip) && equalConfigAdoptionPin(have, tip) {
		return have, true, nil
	}
	if restore && !run.descended {
		var previous *bridge.ProjectionHeader
		if network.log != nil {
			previous = network.log.State().Base()
		}
		base := run.state.Base()
		if previous == nil || previous.GetConfigVersion() != base.GetConfigVersion() ||
			!bytes.Equal(previous.GetConfigHeadSha256(), base.GetConfigHeadSha256()) {
			return nil, false, errors.New("restore needs the adopted config head's descent proof")
		}
	}
	// A genesis can be absent after a base-one write or a partial adoption.
	// Refuse unrelated positions before installing the checkpoint.
	if err := self.walkPositions(ctx, id, have.GetVersion(), func(n uint64) (bool, error) {
		_, found := slices.BinarySearchFunc(run.entries, n, func(entry configAdoptEntry, n uint64) int {
			switch {
			case entry.position < n:
				return -1
			case n < entry.position:
				return 1
			default:
				return 0
			}
		})
		if !found {
			return false, ErrConfigAdoptDisagrees
		}
		return false, nil
	}); err != nil {
		return nil, false, err
	}
	started := fresh
	for _, entry := range run.entries {
		if sha256.Sum256(entry.bytes) != entry.digest {
			return nil, false, ErrConfigAdoptDisagrees
		}
		if !started && have.GetVersion() < entry.position {
			if entry.position-1 != have.GetVersion() {
				return nil, false, ErrConfigAdoptDisagrees
			}
			started = true
		}
		if err := self.immutableMatch(ctx, ConfigEntryKey(id, entry.position), entry.bytes); err != nil && !errors.Is(err, ErrBlobNotFound) {
			return nil, false, err
		}
	}
	for digest, rows := range run.rows {
		if sha256.Sum256(rows) != digest {
			return nil, false, ErrConfigAdoptDisagrees
		}
		if err := self.immutableMatch(ctx, ConfigRowsKey(id, digest[:]), rows); err != nil && !errors.Is(err, ErrBlobNotFound) {
			return nil, false, err
		}
	}
	return have, false, nil
}

// Writes a run judgeRun took into the store, whose own entries end at have.
func (self *ConfigSequencer) commitRun(ctx context.Context, network *configSequencerNetwork, run *ConfigAdoptedRun, have *bridge.AuthPin) error {
	id, tip, checkpoint := network.id, run.Tip(), network.checkpoint
	testHookBarrier("config_sequencer.adopt.verified", id.String())
	if err := self.barrier(ctx, "adopt.verified", id, tip.GetVersion()); err != nil {
		return err
	}
	checkpoint.Writing = tip
	if err := self.checkpointWrite(ctx, network, checkpoint); err != nil {
		return err
	}
	if err := self.writeRunObjects(ctx, network, run, have); err != nil {
		return err
	}
	testHookBarrier("config_sequencer.adopt.written", id.String())
	if err := self.barrier(ctx, "adopt.written", id, tip.GetVersion()); err != nil {
		return err
	}

	network.clearVerifier()
	if err := self.load(ctx, network, nil); err != nil {
		return err
	}
	if network.log == nil || !equalConfigAdoptionPin(network.log.Pin(), tip) {
		network.clearVerifier()
		return ErrConfigAdoptDisagrees
	}
	testHookBarrier("config_sequencer.adopt.published", id.String())
	if err := self.barrier(ctx, "adopt.published", id, tip.GetVersion()); err != nil {
		return err
	}
	if self.hooks.Answered != nil {
		if err := self.hooks.Answered(ctx, id, tip, network.log.State(), false); err != nil {
			return err
		}
	}
	if err := self.checkpointWrite(ctx, network, ConfigSequencerCheckpoint{Committed: tip}); err != nil {
		return err
	}
	if self.hooks.Took != nil {
		self.hooks.Took(ctx, id, tip, network.log.State(), run.entries[len(run.entries)-1].bytes)
	}
	return nil
}

// Creates the run's objects past what the store holds: each base's rows
// before its entry, the entries in order, then the Genesis.
func (self *ConfigSequencer) writeRunObjects(ctx context.Context, network *configSequencerNetwork, run *ConfigAdoptedRun, have *bridge.AuthPin) error {
	writtenRows := make(map[[sha256.Size]byte]bool)
	for _, entry := range run.entries {
		if entry.position <= have.GetVersion() {
			continue
		}
		if entry.rows != nil && !writtenRows[*entry.rows] {
			if err := self.putImmutable(ctx, network.id, ConfigRowsKey(network.id, entry.rows[:]), run.rows[*entry.rows]); err != nil {
				return err
			}
			writtenRows[*entry.rows] = true
		}
		if err := self.putImmutable(ctx, network.id, ConfigEntryKey(network.id, entry.position), entry.bytes); err != nil {
			return err
		}
	}
	return self.publishGenesis(ctx, network, run.genesis)
}

// Whether a sidecar's row carries the paired capability, bit 5, whose devices
// no log route admits and no adoption counts.
func configSequencerPaired(row *bridge.SidecarRow) bool {
	return row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0
}
