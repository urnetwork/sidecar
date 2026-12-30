//go:build !ios_extension && !sidecar_http

// The sponsor's enclave settings file (DESIGN-COMPUTE §11.4, §11.7, §11.13; D-ENC-10, D-ENC-16, IC-23; ENC-M14-02):
// enclaves/<id>.json on the main file-mode ref of the member's vault, <id> the enclave id in 32 lowercase hex digits,
// one file per enclave, which only the sponsor's other devices write.
//
//	holds       the enclave's id, name, shape, role, provider and label, egress mode, Harness settings and keeper; the
//	            chip identities its incarnations used (§11.7's keeper rule); the versions released from §7.8's hold with
//	            their effect keys and the egress-off version naming kind 20's; and per incarnation its provisioning
//	            state (EnclaveProvisionState): B as sent, the nonce, the setup session's secret s, the keys and
//	            AttestationResult the evidence bound, the step reached and the tries used. No device resumes a launch cut
//	            off before running (D-ENC-10): from the step it reached, any untagged consented device of the sponsor
//	            closes what it left (enclave_provision_recover.go), and the next start counts its try
//	format      UTF-8 JSON, one object, "version": 1, at most EnclaveSettings.SettingsFileMaxByteCount; a field this
//	            build does not know makes the file unreadable here, so no write drops what a newer release wrote
//	readers     a version is taken only where its push's writer is consented for the member at the newest verified
//	            state, untagged and no enclave (MemberHarnessConfigAuthority.ConfigWriter, bit 3 among it); any other
//	            writer's version, a bit-3 incarnation's, another member's device's or a tagged sidecar's, is passed over
//	            and alarmed (record_alarm path_rule, once a push), and the newest version the read takes is read
//	            instead (§11.4, §16.6's reading row; IC-23)
//	writes      by a device that is itself such a writer (ErrEnclaveSettingsWriter otherwise, before anything is read),
//	            one base-versioned write of the whole file at the version its read saw, a compare-and-set: of two devices
//	            that write on the version they both read, one lands and the other is refused
//	            ErrEnclaveSettingsConflict and reads again, so a step advances once
//	secrets     s, B and the bound keys live only in the vault's EVS ciphertext: the store hands them to the vault's
//	            one write and to its caller, never to a log, an alarm, an error or a file outside the vault
//
// The network's indexer enclave reads no vault: its settings ride its provisioning bundle, and a change is a new
// incarnation (§11.10's role row), the plan's reading of §11.4's sealed delivery. A tagged sidecar, an enclave until CACL-M14-01 reads bit-3 rows as its sponsor's devices among them, reads no
// file here, and writes none.
//
// The store reads the vault at each call and keeps nothing between calls but which pushes it alarmed on. Nothing here
// creates, derives or unwraps a key. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The file's directory on the member's vault's main ref, and its one version.
const (
	enclaveSettingsDirectory = "enclaves/"
	enclaveSettingsVersion   = 1
)

// §11.7's steps a device runs, the last one done kept per incarnation.
const (
	EnclaveStepBootstrap = 2
	EnclaveStepCreate    = 3
	EnclaveStepNonce     = 5
	EnclaveStepVerified  = 6
	EnclaveStepAdmitted  = 7
	EnclaveStepJoined    = 8
	EnclaveStepRunning   = 9
)

var (
	// This device writes no enclave's settings: it is no untagged, consented device of the member that is no enclave,
	// or holds no identity yet. Nothing was read or written.
	ErrEnclaveSettingsWriter = errors.New("enclave settings are written only by an untagged consented device of the sponsor that is no enclave")
	// No verified config state, no evs client, or no vault of the member. Nothing was read or written.
	ErrEnclaveSettingsUnavailable = errors.New("the enclave settings cannot be read now")
	// The file as it stands does not read here, so a write would drop what it holds. Nothing was written.
	ErrEnclaveSettingsUnreadable = errors.New("the enclave settings do not read")
	// Another device's write landed after this read: read again and redo the step from what it shows. Nothing was
	// written.
	ErrEnclaveSettingsConflict = errors.New("the enclave settings moved since they were read")
	// The file to write is not of its format: another enclave's, a step out of range, a B that is not this
	// incarnation's, or past a bound. Nothing was written.
	ErrEnclaveSettingsInvalid = errors.New("the enclave settings are malformed")
)

// enclaves/<id>.json, <id> the enclave id in 32 lowercase hex digits.
func EnclaveSettingsPath(enclaveId Id) string {
	return enclaveSettingsDirectory + hex.EncodeToString(enclaveId[:]) + ".json"
}

// One version a run's write left in §7.8's hold and the person released, with its release's effect key.
type EnclaveReleasedVersion struct {
	RepoId    Id     `json:"repo_id"`
	Path      string `json:"path"`
	Version   uint64 `json:"version"`
	EffectKey string `json:"effect_key"`
}

// One incarnation's provisioning, as far as steps 2-9 have reached, which no other device goes on with. Its B, nonce, secret and bound
// keys are the vault's alone.
type EnclaveProvisionState struct {
	Incarnation uint64 `json:"incarnation"`
	// The last of §11.7's steps done, EnclaveStepBootstrap to EnclaveStepRunning.
	Step int `json:"step"`
	// The tries used under the approval this incarnation runs under, this one included.
	Tries int `json:"tries"`
	// The approval's effect key, kind 19's or a person's start's, which the broker's create runs under.
	EffectKey string `json:"effect_key,omitempty"`
	// B as sent, the step 5 nonce, and under setup over SSH the session's secret s.
	Bootstrap   []byte `json:"bootstrap"`
	Nonce       []byte `json:"nonce,omitempty"`
	SetupSecret []byte `json:"setup_secret,omitempty"`
	// The public keys and the AttestationResult step 6 verified, each deterministic protobuf (EnclavePublicKeys,
	// AttestationResult); empty before step 6.
	Keys        []byte `json:"keys,omitempty"`
	Attestation []byte `json:"attestation,omitempty"`
	// The incarnation's sidecar, once step 7 admitted it.
	SidecarId *Id `json:"sidecar_id,omitempty"`
	// When the step was done, ms since the epoch, which its state's timeout counts from (§11.6).
	StepMs int64 `json:"step_ms"`
}

// The keys step 6 verified, nil before.
func (self *EnclaveProvisionState) PublicKeys() (*protocol.EnclavePublicKeys, error) {
	if len(self.Keys) == 0 {
		return nil, nil
	}
	keys := &protocol.EnclavePublicKeys{}
	if err := proto.Unmarshal(self.Keys, keys); err != nil {
		return nil, fmt.Errorf("%w: keys: %w", ErrEnclaveSettingsInvalid, err)
	}
	return keys, nil
}

// The AttestationResult step 6 verified, nil before.
func (self *EnclaveProvisionState) AttestationResult() (*protocol.AttestationResult, error) {
	if len(self.Attestation) == 0 {
		return nil, nil
	}
	result := &protocol.AttestationResult{}
	if err := proto.Unmarshal(self.Attestation, result); err != nil {
		return nil, fmt.Errorf("%w: attestation: %w", ErrEnclaveSettingsInvalid, err)
	}
	return result, nil
}

// enclaves/<id>.json's object (§11.4).
type EnclaveSettingsFile struct {
	Version   int    `json:"version"`
	EnclaveId Id     `json:"enclave_id"`
	Name      string `json:"name"`
	Shape     string `json:"shape"`
	// "agents" or "indexer" (§11.10).
	Role     string `json:"role"`
	Provider string `json:"provider"`
	// Whether this agents' enclave may use the person's own provider keys (provider_key_enclave.go), on their word alone.
	ProviderKeys bool   `json:"provider_keys,omitempty"`
	Label        string `json:"label"`
	// §11.8's mode: auto, exits, none or direct.
	Egress string `json:"egress"`
	// The enclave's Harness settings, one JSON object, HARN's to read; empty for none.
	Harness json.RawMessage `json:"harness,omitempty"`
	// The always-on device that restarts it alone (§11.7), nil for none.
	Keeper *Id `json:"keeper,omitempty"`
	// The chip identities its incarnations used, Intel PPIDs and AMD chip ids in lowercase hex, oldest first.
	ChipIds []string `json:"chip_ids,omitempty"`
	// Versions released from §7.8's hold, oldest first.
	Released []*EnclaveReleasedVersion `json:"released,omitempty"`
	// Kind 20's effect key, where the person turned default egress off (§11.8), empty for none.
	EgressOffEffectKey string `json:"egress_off_effect_key,omitempty"`
	// What the person accepted as they made it, nil where an agent did or before it was kept (enclave_again.go).
	Accepted *EnclaveAcceptedTerms `json:"accepted,omitempty"`
	// Each incarnation's provisioning, oldest first.
	Incarnations []*EnclaveProvisionState `json:"incarnations,omitempty"`
}

// The incarnation's provisioning state, nil where the file holds none.
func (self *EnclaveSettingsFile) Incarnation(incarnation uint64) *EnclaveProvisionState {
	for _, state := range self.Incarnations {
		if state.Incarnation == incarnation {
			return state
		}
	}
	return nil
}

// The file's role as B names it.
func enclaveSettingsRole(role string) (protocol.EnclaveRole, bool) {
	switch role {
	case "agents":
		return protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, true
	case "indexer":
		return protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, true
	}
	return protocol.EnclaveRole_ENCLAVE_ROLE_UNSPECIFIED, false
}

// Adds the enclave's next incarnation, the oldest leaving a file that holds as many as it may.
func (self *EnclaveSettingsFile) addIncarnation(state *EnclaveProvisionState, settings *EnclaveSettings) {
	incarnations := append(slices.Clone(self.Incarnations), state)
	self.Incarnations = incarnations[max(len(incarnations)-max(settings.SettingsIncarnationMaxCount, 1), 0):]
}

// The file in its form for enclaveId: version 1; its id; a role; each incarnation once, oldest first, from 1, at a step
// of §11.7's, its B this enclave's and this incarnation's in the one encoding, its nonce and secret of their sizes, its
// keys and attestation decodable; and each list within its bound.
func (self *EnclaveSettingsFile) check(enclaveId Id, settings *EnclaveSettings) error {
	role, known := enclaveSettingsRole(self.Role)
	switch {
	case self.Version != enclaveSettingsVersion:
		return fmt.Errorf("%w: version %d", ErrEnclaveSettingsInvalid, self.Version)
	case self.EnclaveId != enclaveId || enclaveId == (Id{}):
		return fmt.Errorf("%w: another enclave's", ErrEnclaveSettingsInvalid)
	case !known:
		return fmt.Errorf("%w: role", ErrEnclaveSettingsInvalid)
	case self.ProviderKeys && self.Role != "agents":
		return fmt.Errorf("%w: provider key copy", ErrEnclaveSettingsInvalid)
	case settings.SettingsIncarnationMaxCount < len(self.Incarnations):
		return fmt.Errorf("%w: %d incarnations", ErrEnclaveSettingsInvalid, len(self.Incarnations))
	case settings.SettingsChipIdMaxCount < len(self.ChipIds):
		return fmt.Errorf("%w: %d chip identities", ErrEnclaveSettingsInvalid, len(self.ChipIds))
	case settings.SettingsReleasedMaxCount < len(self.Released):
		return fmt.Errorf("%w: %d released versions", ErrEnclaveSettingsInvalid, len(self.Released))
	case 0 < len(self.Harness) && !json.Valid(self.Harness):
		return fmt.Errorf("%w: harness", ErrEnclaveSettingsInvalid)
	}
	if self.Accepted != nil {
		if err := self.Accepted.check(); err != nil {
			return err
		}
	}
	for _, chipId := range self.ChipIds {
		if decoded, err := hex.DecodeString(chipId); err != nil || len(decoded) == 0 || hex.EncodeToString(decoded) != chipId {
			return fmt.Errorf("%w: a chip identity", ErrEnclaveSettingsInvalid)
		}
	}
	for i, state := range self.Incarnations {
		if state == nil || state.Incarnation == 0 || (0 < i && state.Incarnation <= self.Incarnations[i-1].Incarnation) {
			return fmt.Errorf("%w: incarnations[%d] out of order", ErrEnclaveSettingsInvalid, i)
		}
		if state.Step < EnclaveStepBootstrap || EnclaveStepRunning < state.Step || state.Tries < 1 {
			return fmt.Errorf("%w: incarnations[%d] at step %d after %d tries", ErrEnclaveSettingsInvalid, i, state.Step, state.Tries)
		}
		bootstrap, err := ParseEnclaveBootstrap(state.Bootstrap, settings.Formats)
		if err != nil {
			return fmt.Errorf("%w: incarnations[%d]: %w", ErrEnclaveSettingsInvalid, i, err)
		}
		if !bytes.Equal(bootstrap.GetEnclaveId(), enclaveId.Bytes()) || bootstrap.GetIncarnation() != state.Incarnation || bootstrap.GetRole() != role {
			return fmt.Errorf("%w: incarnations[%d]'s B is another's", ErrEnclaveSettingsInvalid, i)
		}
		if 0 < len(state.Nonce) && len(state.Nonce) != settings.Formats.NonceByteCount {
			return fmt.Errorf("%w: incarnations[%d]'s nonce", ErrEnclaveSettingsInvalid, i)
		}
		if 0 < len(state.SetupSecret) && len(state.SetupSecret) != sha256.Size {
			return fmt.Errorf("%w: incarnations[%d]'s setup secret", ErrEnclaveSettingsInvalid, i)
		}
		if _, err := state.PublicKeys(); err != nil {
			return err
		}
		if _, err := state.AttestationResult(); err != nil {
			return err
		}
	}
	return nil
}

// The file's bytes: one JSON object, refusing a file not in its form or past SettingsFileMaxByteCount.
func MarshalEnclaveSettingsFile(file *EnclaveSettingsFile, settings *EnclaveSettings) ([]byte, error) {
	if file == nil {
		return nil, fmt.Errorf("%w: no file", ErrEnclaveSettingsInvalid)
	}
	if err := file.check(file.EnclaveId, settings); err != nil {
		return nil, err
	}
	data, err := json.Marshal(file)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSettingsInvalid, err)
	}
	if settings.SettingsFileMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: %d bytes", ErrEnclaveSettingsInvalid, len(data))
	}
	return data, nil
}

// The file data holds for enclaveId: UTF-8, one JSON object and nothing after it, no field this build does not know,
// in its form (check). Errors wrap ErrEnclaveSettingsUnreadable and name no value from the file.
func ParseEnclaveSettingsFile(data []byte, enclaveId Id, settings *EnclaveSettings) (*EnclaveSettingsFile, error) {
	if settings.SettingsFileMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: past %d bytes", ErrEnclaveSettingsUnreadable, settings.SettingsFileMaxByteCount)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: not UTF-8", ErrEnclaveSettingsUnreadable)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	file := &EnclaveSettingsFile{}
	if err := decoder.Decode(file); err != nil {
		return nil, fmt.Errorf("%w: not the file's object", ErrEnclaveSettingsUnreadable)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%w: bytes after the object", ErrEnclaveSettingsUnreadable)
	}
	if err := file.check(enclaveId, settings); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSettingsUnreadable, err)
	}
	return file, nil
}

// What a store runs on: the member harness config store's judgments and vault calls (models_member_config.go), which
// read the same rows the same way.
type EnclaveSettingsStoreArgs struct {
	// This sidecar's id; an error, before it has one, reads and writes nothing.
	Self func() (Id, error)
	// The judgments at the newest verified state; an error reads and writes nothing.
	Authority func() (MemberHarnessConfigAuthority, error)
	// The vault's calls by its repo id: EvsClient.Repo's. Nil, or nil for a vault, reads and writes nothing.
	Vault func(repoId Id) MemberHarnessConfigVault
	// record_alarm's one sink (RecordAlarm): a version passed over. Nil drops it.
	Alarm func(alarm *RecordAlarm)
	// Nil is DefaultEnclaveSettings.
	Settings *EnclaveSettings
}

// One read of an enclave's file.
type EnclaveSettingsRead struct {
	EnclaveId Id
	// The file, nil where none was written or the newest one taken is a removal.
	File *EnclaveSettingsFile
	// The version taken and its push's writer, 0 and zero for none.
	Version         uint64
	WriterSidecarId Id
	// The versions passed over above the one taken, newest first.
	PassedOver []uint64
	// the path's newest version, which a write is made on: 0 where evs shows nothing of the path
	base    uint64
	vaultId Id
	// the push that made base's version, zero for none (EvsPathWrite.IfPushId)
	basePushId Id
	// The ref head at which History read the path. A name lookup must use one head throughout.
	head uint64
	// The config position the version's push was signed at, what its writer had read.
	authPosition uint64
}

// The sponsor's enclave settings in this network. See the file header.
type EnclaveSettingsStore struct {
	args     *EnclaveSettingsStoreArgs
	settings *EnclaveSettings
	// how far each file's versions were read
	walks *vaultFileWalks

	stateLock sync.Mutex
	// the pushes whose versions were alarmed on, each once
	alarmedPushIds map[Id]bool
}

// A store on args.
func NewEnclaveSettingsStore(args *EnclaveSettingsStoreArgs) (*EnclaveSettingsStore, error) {
	if args == nil || args.Self == nil || args.Authority == nil {
		return nil, fmt.Errorf("%w: a store needs its sidecar and its authority", ErrEnclaveSettingsUnavailable)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveSettings()
	}
	return &EnclaveSettingsStore{args: args, settings: settings, walks: newVaultFileWalks(), alarmedPushIds: map[Id]bool{}}, nil
}

// Where this sidecar reads and writes: its member's vault.
type enclaveSettingsPlace struct {
	authority MemberHarnessConfigAuthority
	sidecarId Id
	memberId  Id
	vaultId   Id
	vault     MemberHarnessConfigVault
}

// The place, refusing a sidecar that reads no vault: a tagged one, an enclave for now among them, or one whose member
// holds none.
func (self *EnclaveSettingsStore) place() (*enclaveSettingsPlace, error) {
	sidecarId, err := self.args.Self()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSettingsUnavailable, err)
	}
	authority, err := self.args.Authority()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSettingsUnavailable, err)
	}
	memberId, member := authority.Member(sidecarId)
	if !member {
		return nil, fmt.Errorf("%w: a sidecar that reads no member's vault", ErrEnclaveSettingsUnavailable)
	}
	vaultId, held := authority.Vault(memberId)
	if !held {
		return nil, fmt.Errorf("%w: the member holds no vault", ErrEnclaveSettingsUnavailable)
	}
	var vault MemberHarnessConfigVault
	if self.args.Vault != nil {
		vault = self.args.Vault(vaultId)
	}
	if vault == nil {
		return nil, fmt.Errorf("%w: no evs client", ErrEnclaveSettingsUnavailable)
	}
	return &enclaveSettingsPlace{authority: authority, sidecarId: sidecarId, memberId: memberId, vaultId: vaultId, vault: vault}, nil
}

// The enclave's file as this sidecar reads it now: the newest version a member's device that is no enclave wrote, each
// one above it passed over and alarmed. A file nothing took reads as no file. ErrEnclaveSettingsUnreadable where the
// version taken does not read, or a read passed over SettingsReadVersionMaxCount versions and found none the store
// takes: the next read goes on from there (vault_file_walk.go). A read that the vault's other writers overtook is made
// again (evsReadAgain): a step of the enclave's would end on it.
func (self *EnclaveSettingsStore) Read(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, error) {
	return evsReadAgain(ctx, self.settings.SettingsReadAttemptCount, func() (*EnclaveSettingsRead, error) {
		place, err := self.place()
		if err != nil {
			return nil, err
		}
		return self.readAt(ctx, place, enclaveId)
	})
}

// The file in the place's vault.
func (self *EnclaveSettingsStore) readAt(ctx context.Context, place *enclaveSettingsPlace, enclaveId Id) (*EnclaveSettingsRead, error) {
	path := EnclaveSettingsPath(enclaveId)
	read := &EnclaveSettingsRead{EnclaveId: enclaveId, vaultId: place.vaultId}
	// the newest version alone answers nearly every read: the walk asks for the older ones only where the store passes that
	// one over, since a file is written at every step of its enclave, and read more often still
	walk, err := self.walks.read(ctx, place.vault, vaultFileKey{vaultId: place.vaultId, path: path}, newVaultFileJudge(place.authority, place.memberId), &EvsReadArgs{}, self.settings.SettingsReadVersionMaxCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, nil
	}
	if err != nil {
		return nil, err
	}
	read.head, read.base, read.basePushId, read.PassedOver = walk.head, walk.newest.Version, walk.newest.PushId, walk.passedOver
	for _, version := range walk.writers {
		self.alarm(place.vaultId, version)
	}
	version := walk.taken
	if version == nil {
		if walk.isUnfinished() {
			return nil, fmt.Errorf("%w: none of the newest %d versions is one a member's device wrote, and the older ones are not read yet", ErrEnclaveSettingsUnreadable, len(read.PassedOver))
		}
		return read, nil
	}
	read.Version, read.WriterSidecarId, read.authPosition = version.Version, version.SignerSidecarId, version.AuthPosition
	if version.Removed {
		return read, nil
	}
	file, err := self.readVersion(ctx, place, enclaveId, version)
	if err != nil {
		return nil, err
	}
	read.File = file.keptAt(place.authority)
	return read, nil
}

// The file as the network's log leaves it (§11.7): a keeper that was removed from the network keeps nothing, so no reader
// takes one for a keeper, and the next write, whatever it is for, takes the name out. The file itself stays as it is.
func (self *EnclaveSettingsFile) keptAt(authority MemberHarnessConfigAuthority) *EnclaveSettingsFile {
	if self.Keeper == nil || !authority.Removed(*self.Keeper) {
		return self
	}
	file := *self
	file.Keeper = nil
	return &file
}

// One version of the enclave's file, which the caller has checked the writer of. A check that looks at the enclave many
// times reads the version's bytes once (recordSyncOnce); each look has a file of its own.
func (self *EnclaveSettingsStore) readVersion(ctx context.Context, place *enclaveSettingsPlace, enclaveId Id, version *EvsHistoryVersion) (*EnclaveSettingsFile, error) {
	path, once := EnclaveSettingsPath(enclaveId), recordSyncOnceOf(ctx)
	key := recordOnceVersion{repoId: place.vaultId, path: path, version: version.Version, pushId: version.PushId}
	data, ok := once.file(key)
	if !ok {
		buffer := &harnessConfigBuffer{maxByteCount: self.settings.SettingsFileMaxByteCount}
		if _, err := place.vault.ReadHead(ctx, &EvsReadArgs{Path: path, Version: version.Version}, buffer); err != nil {
			if errors.Is(err, errHarnessConfigOversize) {
				return nil, fmt.Errorf("%w: version %d is past %d bytes", ErrEnclaveSettingsUnreadable, version.Version, self.settings.SettingsFileMaxByteCount)
			}
			return nil, err
		}
		data = buffer.data
		once.readFile(key, data)
	}
	file, err := ParseEnclaveSettingsFile(data, enclaveId, self.settings)
	if err != nil {
		return nil, fmt.Errorf("version %d: %w", version.Version, err)
	}
	return file, nil
}

// record_alarm path_rule for a version a writer the store takes nothing from pushed, once a push: ids alone, never a
// byte of the file.
func (self *EnclaveSettingsStore) alarm(vaultId Id, version *EvsHistoryVersion) {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.alarmedPushIds[version.PushId] {
			return false
		}
		self.alarmedPushIds[version.PushId] = true
		return true
	}()
	if !first || self.args.Alarm == nil {
		return
	}
	writerId := version.SignerSidecarId
	self.args.Alarm(&RecordAlarm{Reason: SidecarRecordAlarmPathRule, LogId: vaultId, SidecarId: &writerId})
}

// Writes file as the enclave's settings on the version read saw, a compare-and-set: ErrEnclaveSettingsConflict where
// another write landed after read, so the caller reads again and redoes its step from what it shows. Refused
// ErrEnclaveSettingsWriter, before anything is read, on a device that is no untagged consented device of its member or
// is an enclave. Answers the file as written.
func (self *EnclaveSettingsStore) Write(ctx context.Context, read *EnclaveSettingsRead, file *EnclaveSettingsFile) (*EnclaveSettingsRead, error) {
	return self.write(ctx, read, file)
}

// Removes the enclave's file on the version read saw, as a remove's effect erases its settings (§11.11), under Write's
// rules.
func (self *EnclaveSettingsStore) Remove(ctx context.Context, read *EnclaveSettingsRead) (*EnclaveSettingsRead, error) {
	return self.write(ctx, read, nil)
}

// One base-versioned write of the whole file, or its removal for nil.
func (self *EnclaveSettingsStore) write(ctx context.Context, read *EnclaveSettingsRead, file *EnclaveSettingsFile) (*EnclaveSettingsRead, error) {
	if read == nil {
		return nil, fmt.Errorf("%w: a write is made on a read", ErrEnclaveSettingsInvalid)
	}
	place, err := self.place()
	if err != nil {
		if errors.Is(err, ErrEnclaveSettingsUnavailable) {
			// a sidecar that reads no member's vault writes none either
			return nil, fmt.Errorf("%w: %w", ErrEnclaveSettingsWriter, err)
		}
		return nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrEnclaveSettingsWriter
	}
	if place.vaultId != read.vaultId {
		return nil, fmt.Errorf("%w: a read of another vault", ErrEnclaveSettingsConflict)
	}
	write := &EvsPathWrite{Path: EnclaveSettingsPath(read.EnclaveId), IfBaseVersion: &read.base, IfPushId: evsNamedPush(read.basePushId)}
	var data []byte
	if file != nil {
		if file.EnclaveId != read.EnclaveId {
			return nil, fmt.Errorf("%w: another enclave's", ErrEnclaveSettingsInvalid)
		}
		// a launch writes the file it began with, which may name a keeper removed since
		if data, err = MarshalEnclaveSettingsFile(file.keptAt(place.authority), self.settings); err != nil {
			return nil, err
		}
		write.Content = bytes.NewReader(data)
	} else {
		write.Remove = true
	}
	key := hex.EncodeToString(read.EnclaveId[:])
	testHookBarrier("enclave.settings.write.before", key)
	result, err := place.vault.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}, insists: true})
	testHookBarrier("enclave.settings.write.after", key)
	var conflict *EvsPathConflictError
	if errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict) {
		return nil, fmt.Errorf("%w: at version %d", ErrEnclaveSettingsConflict, read.base)
	}
	if err != nil {
		return nil, err
	}
	written := &EnclaveSettingsRead{EnclaveId: read.EnclaveId, WriterSidecarId: place.sidecarId, vaultId: place.vaultId}
	if file != nil {
		// the caller's file is copied, so a later change of it changes nothing written
		if written.File, err = ParseEnclaveSettingsFile(data, read.EnclaveId, self.settings); err != nil {
			return nil, err
		}
	}
	if result != nil && 0 < len(result.PathVersions) {
		written.Version, written.base, written.basePushId = result.PathVersions[0], result.PathVersions[0], result.PushId
	}
	return written, nil
}

// The chip identities kept, the newest appended once, the oldest dropped past SettingsChipIdMaxCount.
func (self *EnclaveSettingsFile) AddChipId(chipId []byte, settings *EnclaveSettings) {
	chipIdHex := hex.EncodeToString(chipId)
	if len(chipId) == 0 || slices.Contains(self.ChipIds, chipIdHex) {
		return
	}
	self.ChipIds = append(self.ChipIds, chipIdHex)
	if over := len(self.ChipIds) - max(settings.SettingsChipIdMaxCount, 0); 0 < over {
		self.ChipIds = slices.Clone(self.ChipIds[over:])
	}
}

// Whether an earlier incarnation of the enclave already used the chip: the keeper's rule (§11.7).
func (self *EnclaveSettingsFile) UsedChipId(chipId []byte) bool {
	return 0 < len(chipId) && slices.Contains(self.ChipIds, hex.EncodeToString(chipId))
}
