//go:build !ios_extension && !sidecar_http

// The member's harness config store (CACL-M11-01; DESIGN §16.7, plan-MCP-harness-config-schema #1 and #2, QD-529,
// QD-104; DESIGN-COMPUTE §16.4, §16.6, IC-23): the one door to harness/config.json on the main file-mode ref of the
// member's vault in this network, where the compute keys live beside DESIGN's own: `models` (CACL), `compute.disclosures`
// (CTRUST), `approvals` (SAFE) and `compute.indexer_grant` (ENC). DESIGN's `claims` and `record.redact.pii` may later
// read it through SidecarClaimsConfig and DirectoryRunsConfig, which this file leaves unwired.
//
//	format      UTF-8 JSON, one object, "version": 1, at most ModelsKeySettings.ConfigMaxByteCount (64 KiB)
//	missing     no vault, no file, or the newest version taken a removal: defaults
//	unreadable  not UTF-8, not one object, a key twice in one object, no "version": 1 or past the cap: defaults and a
//	            config_unreadable gap; a write refuses such a file, since it never writes over bytes it cannot keep
//	no vault    a tagged sidecar, a cloud one among them, reads no vault: defaults, never a stale copy
//	writers     a version is taken only where its push's writer is consented for the member at the newest verified
//	            state, untagged and no enclave (capability bit 3); any other writer's version is passed over and alarmed
//	            (record_alarm path_rule, once a writer's newest version), and the newest version the read takes is read
//	            instead, so nothing an enclave or a tagged sidecar writes is ever taken, and none outlasts its revocation
//	            (IC-23)
//	bound       a read passes over at most ConfigReadVersionMaxCount versions and the next goes on from there
//	            (vault_file_walk.go), since a removed device may have written any number. Until one reaches the end the
//	            read is not_read_to_end: it holds nothing of the file and stops no write. A write then starts the file
//	            again; of the notes it names in "older_below" how far the versions before it were read
//	limits      a setting that limits something counts at its strictest over the versions passed over that a device of
//	            the member's own wrote, until the person answers (models_member_unconfirmed.go); of any other file, and
//	            of the member's notes, such versions give the devices' names alone ("passed_over"), so that a page says
//	            whose notes aren't used and never shows an empty one as if nothing had been there
//	write       only the person's act: origin SidecarActConfirmed, no harness process among the caller's ancestors,
//	            on an approval-capable device; MCP, a hook and an unconfirmed control call are refused before anything
//	            is read, as MCP's guard refuses the vault's harness/ path (DESIGN §16.6). One base-versioned write of
//	            the whole file: each change splices its keys' values into the bytes as read, so every other key, its
//	            bytes and their order stay exactly as they were, never re-serialized from a parsed tree; a write that
//	            another landed before reads the file again and applies the change again, up to ConfigWriteAttemptCount
//	            times
//
// The store reads the vault at each call and keeps nothing between calls but which versions it alarmed on. A key is a
// path of names, models or compute then disclosures, so `compute.disclosures` is the member disclosures of the member
// compute. Nothing here creates, derives or unwraps a key. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The file's path on the member's vault's main ref (DESIGN §16.7).
const MemberHarnessConfigPath = "harness/config.json"

// The file's format: the key every file carries, and the one version of it.
const (
	memberHarnessConfigVersionKey = "version"
	memberHarnessConfigVersion    = 1
	// a file started again over a history that was not read to its end: no version at or past this one counted then
	memberHarnessConfigOlderBelowKey = "older_below"
	// the devices named by a write over versions of theirs that count no longer
	memberHarnessConfigPassedOverKey = "passed_over"
)

// The coverage gap a file that does not read names (DESIGN §16.7).
const MemberHarnessConfigGapUnreadable = "config_unreadable"

// Where a read's values came from.
type MemberHarnessConfigSource string

const (
	// A version of the file, which reads.
	MemberHarnessConfigSourceFile MemberHarnessConfigSource = "file"
	// No vault, no file, or a removal: the defaults.
	MemberHarnessConfigSourceMissing MemberHarnessConfigSource = "missing"
	// A file that does not read: the defaults, and a config_unreadable gap.
	MemberHarnessConfigSourceUnreadable MemberHarnessConfigSource = "unreadable"
	// A sidecar that reads no vault, a tagged one: the defaults.
	MemberHarnessConfigSourceNoVault MemberHarnessConfigSource = "no_vault"
	// The versions read so far hold none that counts, and older ones may: see the file header's bound row.
	MemberHarnessConfigSourceNotReadToEnd MemberHarnessConfigSource = "not_read_to_end"
)

var (
	// The member's harness config is written only by the person's act: a confirmed command on /dev/tty or in an app's
	// UI, with no harness process among its caller's ancestors, on an approval-capable device. Nothing was written.
	ErrHarnessConfigRefused = errors.New("the harness config is written only by the person's own act on an approval-capable device, never through MCP, a hook or a harness")
	// No verified config state, or no evs client: nothing was read or written.
	ErrHarnessConfigUnavailable = errors.New("the harness config cannot be read now")
	// The member holds no vault to write the file in, or this sidecar is one that reads none. Nothing was written.
	ErrHarnessConfigNoVault = errors.New("the member holds no vault to keep the harness config in")
	// The file as it stands does not read, so a change would write over bytes it cannot keep. Nothing was written.
	ErrHarnessConfigUnreadable = errors.New("the harness config does not read: fix or remove it before changing it")
	// The change would leave the file past ModelsKeySettings.ConfigMaxByteCount. Nothing was written.
	ErrHarnessConfigTooLarge = errors.New("the harness config would pass its size cap")
	// Another write landed before each of the write's tries. Nothing was written.
	ErrHarnessConfigConflict = errors.New("the harness config kept changing under the write")
	// A change names a key under a value that is no object. Nothing was written.
	ErrHarnessConfigShape = errors.New("the harness config holds no object where the change names a key")
	// A change's value is not one JSON value. Nothing was written.
	ErrHarnessConfigEdit = errors.New("a harness config change that is no JSON value")
)

// What the store calls on the member's vault: an EvsRepo's reads and its one write.
type MemberHarnessConfigVault interface {
	History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error)
	ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error)
	WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error)
}

var _ MemberHarnessConfigVault = (*EvsRepo)(nil)

// What the store judges by, at the newest verified state: a ConfigState gives it (NewMemberHarnessConfigAuthority).
type MemberHarnessConfigAuthority interface {
	// The member a sidecar's admission names, false for a tagged sidecar or one the state does not hold.
	Member(sidecarId Id) (Id, bool)
	// The member's live vault, the earliest created, false for none.
	Vault(memberId Id) (Id, bool)
	// Whether the store takes a version a sidecar wrote as the member's config: the sidecar consented for the member,
	// untagged, with no capability bit 3 (DESIGN-COMPUTE §16.6, IC-23).
	ConfigWriter(sidecarId Id, memberId Id) bool
	// Whether the sidecar may write the member's config on the person's act: approval-capable (DESIGN §16.6).
	ApprovalCapable(sidecarId Id) bool
	// Whether the sidecar is a person's browser, whose word alone turns no automatic approvals on (safety_modes_proof.go).
	Browser(sidecarId Id) bool
	// The presence key that the sidecar registered for the member under keyId, not revoked and live at the time, or nil.
	PresenceKey(keyId []byte, sidecarId Id, memberId Id, at time.Time) *bridge.KeyRow
	// The network these judgments are of.
	NetworkId() Id
}

// An authority that can tell since when the member's config writers stand: no version signed at an earlier authorization
// pin is one of theirs. With one that can't, a walk reads on to the path's first version.
type memberHarnessConfigAdmissions interface {
	// The earliest admission's position among the sidecars ConfigWriter takes now, 0 for none known.
	ConfigWritersSince(memberId Id) uint64
}

// An authority that can tell the member's own devices, removed, parked and no longer consented ones too; with one that
// can't, a version passed over says nothing.
type memberHarnessConfigOwnDevices interface {
	OwnDevice(sidecarId Id, memberId Id) bool
}

// The store's judgments at one verified state: its rows, its acl and its record logs.
type memberHarnessConfigStateAuthority struct {
	state *ConfigState
	acl   *AclState
	auth  RecordAuthView
}

// The judgments at state, or ErrHarnessConfigUnavailable where it is nil or its acl part does not build.
func NewMemberHarnessConfigAuthority(state *ConfigState) (MemberHarnessConfigAuthority, error) {
	if state == nil {
		return nil, fmt.Errorf("%w: no verified config state", ErrHarnessConfigUnavailable)
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return nil, fmt.Errorf("%w: the state's acl does not build", ErrHarnessConfigUnavailable)
	}
	return &memberHarnessConfigStateAuthority{state: state, acl: acl, auth: NewRecordAuthView(state)}, nil
}

// The member the sidecar's row names, false for a tagged sidecar or none.
func (self *memberHarnessConfigStateAuthority) Member(sidecarId Id) (Id, bool) {
	row := self.state.SidecarRow(sidecarId)
	if row == nil {
		return Id{}, false
	}
	return configRowMember(row)
}

// The record's vault rule (RecordAuthView.Vault).
func (self *memberHarnessConfigStateAuthority) Vault(memberId Id) (Id, bool) {
	return self.auth.Vault(memberId)
}

// Consented for the member, untagged, and no enclave by its row's capability bit 3, which no admission carries before
// the enclaves feature (DESIGN-COMPUTE §16.6).
func (self *memberHarnessConfigStateAuthority) ConfigWriter(sidecarId Id, memberId Id) bool {
	row := self.state.SidecarRow(sidecarId)
	if row == nil {
		return false
	}
	rowMemberId, untagged := configRowMember(row)
	if !untagged || rowMemberId != memberId || configRowEnclave(row) {
		return false
	}
	return self.acl.ConsentedFor(sidecarId, memberId)
}

// The earliest admission among the member's devices that count today, one admitted a second time included: only a
// paired device is ever admitted again, with its later admission alone in its row, and it had no right to write to a
// vault before that one.
func (self *memberHarnessConfigStateAuthority) ConfigWritersSince(memberId Id) uint64 {
	since := uint64(0)
	for _, sidecarId := range self.state.SidecarIds() {
		if !self.ConfigWriter(sidecarId, memberId) {
			continue
		}
		admittedAt := self.state.SidecarRow(sidecarId).GetAdmittedAt()
		if admittedAt == 0 {
			return 0
		}
		if since == 0 || admittedAt < since {
			since = admittedAt
		}
	}
	return since
}

// An untagged device whose admission names the member, no enclave, whether or not it stands today.
func (self *memberHarnessConfigStateAuthority) OwnDevice(sidecarId Id, memberId Id) bool {
	row := self.state.SidecarRow(sidecarId)
	rowMemberId, untagged := configRowMember(row)
	return untagged && rowMemberId == memberId && !configRowEnclave(row)
}

// AclState.ApprovalCapable, refusing an enclave's row as well.
func (self *memberHarnessConfigStateAuthority) ApprovalCapable(sidecarId Id) bool {
	row := self.state.SidecarRow(sidecarId)
	return row != nil && !configRowEnclave(row) && self.acl.ApprovalCapable(sidecarId)
}

// The browser bit of the sidecar's row (owner decision 1436).
func (self *memberHarnessConfigStateAuthority) Browser(sidecarId Id) bool {
	return self.state.SidecarRow(sidecarId).GetCapabilities()&configCapabilityBrowser != 0
}

// One of ConfigState's live presence keys, of this member.
func (self *memberHarnessConfigStateAuthority) PresenceKey(keyId []byte, sidecarId Id, memberId Id, at time.Time) *bridge.KeyRow {
	for _, key := range self.state.livePresenceKeysAt(sidecarId, at.UnixMilli()) {
		if bytes.Equal(key.GetKeyId(), keyId) && bytes.Equal(key.GetMemberId(), memberId.Bytes()) {
			return key
		}
	}
	return nil
}

// The state's network.
func (self *memberHarnessConfigStateAuthority) NetworkId() Id {
	return self.state.NetworkId()
}

// What a store runs on.
type MemberHarnessConfigArgs struct {
	// This sidecar's id, which reads and writes as its member's device; an error, before it has one, reads and writes
	// nothing.
	Self func() (Id, error)
	// The judgments at the newest verified state; an error reads and writes nothing.
	Authority func() (MemberHarnessConfigAuthority, error)
	// The judgments at a state that covers the network's whole log, following the log once where this device holds none;
	// an error where it can't. Nil knows of no such state.
	Covered func(ctx context.Context) (MemberHarnessConfigAuthority, error)
	// The vault's calls by its repo id: EvsClient.Repo's. Nil, or nil for a vault, reads and writes nothing.
	Vault func(repoId Id) MemberHarnessConfigVault
	// record_alarm's one sink (RecordAlarm): a version passed over. Nil drops it.
	Alarm func(alarm *RecordAlarm)
	// Nil is DefaultModelsKeySettings.
	Settings *ModelsKeySettings
	// The copy that this device keeps (models_member_held.go), nil for none.
	held *memberHarnessConfigHeld
	// The Sidecar whose person confirms a save of what agents follow. Nil has none, so a browser saves nothing here.
	Saver *Sidecar
}

// What a write needs of its caller (DESIGN-COMPUTE §16.4, DESIGN §16.6): who asked, and whether a harness runs above it.
type MemberHarnessConfigUpdateArgs struct {
	// The act's origin: only SidecarActConfirmed writes.
	Origin SidecarActOrigin
	// A harness process is among the caller's ancestors (Sidecar.HarnessAncestor), which refuses the write.
	HarnessAncestor bool
	// The unconfirmed settings the act says a value for: one that the change leaves as it is, is answered with that.
	Answers []string
	// What the write saves (harness_save.go). A browser refuses one without it.
	saving *harnessSaving
}

// The same act, declared as saving.
func (self *MemberHarnessConfigUpdateArgs) of(saving *harnessSaving) *MemberHarnessConfigUpdateArgs {
	if self == nil {
		return nil
	}
	declared := *self
	declared.saving = saving
	return &declared
}

// One change to the file: the value at a key's path set, or the key removed.
type MemberHarnessConfigEdit struct {
	// The key's path from the file's object: models, or compute then disclosures.
	Path []string
	// The value, one JSON value, which goes into the file as these bytes; nil removes the key, and a key the file does
	// not hold stays absent.
	Value json.RawMessage
}

// A change, given the file as it reads now: the edits to make, none to write nothing. Update calls it again on the file
// as it reads again after another write landed first, so it must depend on read alone.
type MemberHarnessConfigChange func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error)

// One read of the file.
type MemberHarnessConfigRead struct {
	// Where the values came from.
	Source MemberHarnessConfigSource
	// config_unreadable for a file that does not read, else empty.
	Gap string
	// Why the file does not read, naming no value from it.
	Reason string
	// The vault read, zero for none.
	VaultId Id
	// The version taken and its push's writer, 0 and zero for none.
	Version         uint64
	WriterSidecarId Id
	// The versions passed over above the one taken, newest first: an enclave's, a tagged sidecar's or another
	// writer's the store takes nothing from.
	PassedOver []uint64
	// The version below which the file's history was not read when this one, or this read, started from nothing; 0 where
	// it was read to its end.
	OlderBelow uint64
	// When the version taken was pushed, 0 for none.
	TimeMillis int64
	// The store didn't answer, and this is the copy that this device keeps (ReadOnDevice).
	OnDevice bool
	// The member's own devices whose versions were passed over, here or before a write that named them, newest first.
	PassedOverDevices []*MemberHarnessConfigPassedOver
	// The settings the person has yet to say. Key gives what counts of each until then.
	Unconfirmed []*MemberHarnessConfigUnconfirmed
	// The choices of those devices that limit nothing and aren't used any more.
	NotUsed []*MemberSettingNotUsed
	// The path's newest version, which a write is made on: 0 where evs shows nothing of the path.
	base uint64
	// whether a version by this device would be taken now, and whether it is or was one of the member's own; nil where
	// nobody can tell
	writer func(Id) bool
	owned  func(Id) bool
	// whether one of the member's own devices wrote a version that was passed over just now, unlike PassedOverDevices,
	// which also names those of an earlier write
	isOwnPassedOver bool
	// the file's bytes and its object, nil for the defaults; with the unconfirmed settings at what counts of them where
	// isShown, the file's own bytes then in stored
	data    []byte
	object  *harnessJsonObject
	stored  []byte
	isShown bool
}

// Whether a version that doesn't count lies over the one taken.
func (self *MemberHarnessConfigRead) isPassedOver() bool {
	return len(self.PassedOver) != 0 || self.Version != 0 && self.base != self.Version
}

// The file's bytes as read, nil for the defaults.
func (self *MemberHarnessConfigRead) Bytes() []byte {
	return bytes.Clone(self.fileBytes())
}

// The value that counts at the key's path, the file's own verbatim unless the setting is unconfirmed; false where the
// file reads as the defaults, the key is absent, or a name on its path holds no object.
func (self *MemberHarnessConfigRead) Key(path ...string) (json.RawMessage, bool) {
	if self.object == nil || len(path) == 0 {
		return nil, false
	}
	object := self.object
	for i, name := range path {
		member, found := object.member(name)
		if !found {
			return nil, false
		}
		if i == len(path)-1 {
			return bytes.Clone(self.data[member.valueStart:member.valueEnd]), true
		}
		nested, err := parseHarnessJsonObject(self.data, member.valueStart, member.valueEnd)
		if err != nil {
			return nil, false
		}
		object = nested
	}
	return nil, false
}

// The member's harness config in this network. See the file header.
type MemberHarnessConfig struct {
	args     *MemberHarnessConfigArgs
	settings *ModelsKeySettings
	// whether a write may turn automatic approvals on, whatever key it is for: in a browser only with the person's proof
	// (safety_modes_proof.go)
	turnsApprovalsOn bool
	// what stands below a browser's version, for its proof
	approvalTrails safetyApprovalTrails

	// how far each file's versions were read
	walks *vaultFileWalks

	stateLock sync.Mutex
	// the pushes whose versions were alarmed on, each once
	alarmedPushIds map[Id]bool
}

// A store on args.
func NewMemberHarnessConfig(args *MemberHarnessConfigArgs) (*MemberHarnessConfig, error) {
	if args == nil || args.Self == nil || args.Authority == nil {
		return nil, fmt.Errorf("%w: a store needs its sidecar and its authority", ErrHarnessConfigUnavailable)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultModelsKeySettings()
	}
	return &MemberHarnessConfig{
		args: args, settings: settings, turnsApprovalsOn: safetyApprovalTurnsAutoOn, walks: newVaultFileWalks(),
		alarmedPushIds: map[Id]bool{},
	}, nil
}

// Where this sidecar reads: the authority, this sidecar and its member, and the vault's id and calls; a read of the
// defaults where the sidecar reads no vault or the member holds none.
type memberHarnessConfigPlace struct {
	authority MemberHarnessConfigAuthority
	sidecarId Id
	memberId  Id
	vaultId   Id
	vault     MemberHarnessConfigVault
	// a read of how the file would stand after a removal, which raises no alarm and keeps no walk
	isDraft bool
}

// Whether the store takes what this device writes.
func (self *memberHarnessConfigPlace) writer(sidecarId Id) bool {
	return self.authority.ConfigWriter(sidecarId, self.memberId)
}

// Whether the device is or was one of the member's own, false where the authority can't tell.
func (self *memberHarnessConfigPlace) owned(sidecarId Id) bool {
	own, ok := self.authority.(memberHarnessConfigOwnDevices)
	return ok && own.OwnDevice(sidecarId, self.memberId)
}

// The place, or the defaults' read where there is none to read.
func (self *MemberHarnessConfig) place() (*memberHarnessConfigPlace, *MemberHarnessConfigRead, error) {
	sidecarId, err := self.args.Self()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, err)
	}
	authority, err := self.args.Authority()
	if err != nil {
		return nil, nil, err
	}
	memberId, member := authority.Member(sidecarId)
	if !member {
		return nil, &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceNoVault}, nil
	}
	vaultId, held := authority.Vault(memberId)
	if !held {
		return nil, &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing}, nil
	}
	var vault MemberHarnessConfigVault
	if self.args.Vault != nil {
		vault = self.args.Vault(vaultId)
	}
	if vault == nil {
		return nil, nil, fmt.Errorf("%w: no evs client", ErrHarnessConfigUnavailable)
	}
	return &memberHarnessConfigPlace{authority: authority, sidecarId: sidecarId, memberId: memberId, vaultId: vaultId, vault: vault}, nil, nil
}

// Whether no device of the member ever made their vault. The config log holds its making, so only a state that covers
// the whole log can say so: an error where this device holds none, which leaves it unknown.
func (self *MemberHarnessConfig) neverHeldVault(ctx context.Context) (bool, error) {
	if self.args.Covered == nil {
		return false, fmt.Errorf("%w: nothing covers the network's log", ErrHarnessConfigUnavailable)
	}
	sidecarId, err := self.args.Self()
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, err)
	}
	authority, err := self.args.Covered(ctx)
	if err != nil {
		return false, err
	}
	memberId, member := authority.Member(sidecarId)
	if !member {
		return false, ErrHarnessConfigNoVault
	}
	_, held := authority.Vault(memberId)
	return !held, nil
}

// ErrHarnessConfigNoVault, naming why the member's vault isn't made yet too, where the state shows that it isn't.
func (self *MemberHarnessConfig) noVault() error {
	sidecarId, err := self.args.Self()
	if err != nil {
		return ErrHarnessConfigNoVault
	}
	authority, err := self.args.Authority()
	if err != nil {
		return ErrHarnessConfigNoVault
	}
	state, ok := authority.(*memberHarnessConfigStateAuthority)
	if !ok {
		return ErrHarnessConfigNoVault
	}
	return recordVaultWaiting(state.auth, sidecarId, ErrHarnessConfigNoVault)
}

// The file as this sidecar reads it now: see the file header. An error reads nothing: no state, no evs client, or a
// read of the vault that failed.
func (self *MemberHarnessConfig) Read(ctx context.Context) (*MemberHarnessConfigRead, error) {
	place, defaults, err := self.place()
	if err != nil || defaults != nil {
		return defaults, err
	}
	return self.readAt(ctx, place)
}

// The file in the place's vault: the newest version a writer the store takes from wrote, each one above it passed over
// and alarmed.
func (self *MemberHarnessConfig) readAt(ctx context.Context, place *memberHarnessConfigPlace) (*MemberHarnessConfigRead, error) {
	return self.readFileAt(ctx, place, MemberHarnessConfigPath)
}

// The same authenticated version selection and size limit serve the
// separate memory file. Neither path is supplied by a tool or a caller.
func (self *MemberHarnessConfig) readFileAt(ctx context.Context, place *memberHarnessConfigPlace, path string) (*MemberHarnessConfigRead, error) {
	read, err := self.readFileBelow(ctx, place, path, 0)
	if err == nil {
		self.keepHeld(place, path, read)
	}
	return read, err
}

// Keeps the config as this device just read or wrote it, for ReadOnDevice.
func (self *MemberHarnessConfig) keepHeld(place *memberHarnessConfigPlace, path string, read *MemberHarnessConfigRead) {
	if self.args.held == nil || path != MemberHarnessConfigPath || place.isDraft {
		return
	}
	if err := self.args.held.keep(place, read); err != nil && self.args.held.failed != nil {
		self.args.held.failed(err)
	}
}

// The file as it stood below a version, for what a person asks to see again: 0 reads it as it is now.
func (self *MemberHarnessConfig) readFileBelow(ctx context.Context, place *memberHarnessConfigPlace, path string, below uint64) (*MemberHarnessConfigRead, error) {
	read := &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing, VaultId: place.vaultId, writer: place.writer, owned: place.owned}
	key := vaultFileKey{vaultId: place.vaultId, path: path, below: below}
	walks := self.walks
	if place.isDraft {
		walks = newVaultFileWalks()
	}
	walk, err := walks.read(ctx, place.vault, key, self.judge(place, path), &EvsReadArgs{}, self.settings.ConfigReadVersionMaxCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, nil
	}
	if err != nil {
		return nil, err
	}
	read.base, read.PassedOver = walk.newest.Version, walk.passedOver
	for _, version := range walk.writers {
		read.isOwnPassedOver = read.isOwnPassedOver || place.owned(version.SignerSidecarId)
		if !place.isDraft {
			self.alarm(place.vaultId, version)
		}
	}
	if version := walk.taken; version == nil {
		if walk.isUnfinished() {
			read.Source, read.OlderBelow = MemberHarnessConfigSourceNotReadToEnd, read.PassedOver[len(read.PassedOver)-1]
			read.Reason = fmt.Sprintf("no version from %d on is one a member's device wrote, and the older ones are not read yet", read.OlderBelow)
		}
	} else {
		read.Version, read.WriterSidecarId, read.TimeMillis = version.Version, version.SignerSidecarId, version.Time.UnixMilli()
		if !version.Removed {
			if read, err = self.readVersionAt(ctx, place, path, read); err != nil {
				return nil, err
			}
		}
	}
	if path == MemberHarnessConfigPath && read.Source == MemberHarnessConfigSourceFile && safetyApprovalWrittenVersion(read) != 0 &&
		place.authority.Browser(walk.taken.SignerSidecarId) {
		isProven, err := self.isApprovalsProven(ctx, place, walk.taken, read)
		if err != nil {
			return nil, err
		}
		if !isProven {
			read.holdApprovals()
		}
	}
	fold, _ := walk.folded.(*memberSettingsFold)
	if path == MemberHarnessConfigPath {
		if read.Source != MemberHarnessConfigSourceUnreadable {
			read.limit(fold, walk.isUnfinished() || fold != nil && fold.isUnread)
		}
	} else if fold != nil {
		for _, passedOver := range fold.passedOver {
			read.namePassedOver(passedOver)
		}
	}
	return read, nil
}

// Whose versions of path count, and what the ones of the member's own other devices still say.
func (self *MemberHarnessConfig) judge(place *memberHarnessConfigPlace, path string) *vaultFileJudge {
	judge := newVaultFileJudge(place.authority, place.memberId)
	own, ok := place.authority.(memberHarnessConfigOwnDevices)
	if !ok {
		return judge
	}
	judge.folds = func(sidecarId Id) bool { return own.OwnDevice(sidecarId, place.memberId) }
	judge.fold = func(ctx context.Context, held any, versions []*EvsHistoryVersion) (any, error) {
		fold, _ := held.(*memberSettingsFold)
		settings := make([]*MemberHarnessConfigRead, len(versions))
		if path == MemberHarnessConfigPath {
			errs, isGone := make([]error, len(versions)), make([]bool, len(versions))
			var group sync.WaitGroup
			for i, version := range versions {
				settings[i] = &MemberHarnessConfigRead{Version: version.Version}
				if version.Removed {
					continue
				}
				group.Go(func() {
					settings[i], errs[i] = self.readVersionAt(ctx, place, path, settings[i])
					if err := errs[i]; errors.Is(err, ErrEvsCollected) || errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsKeyMissing) {
						// nothing brings its bytes back, or none may ever come, and neither locks the settings
						errs[i], isGone[i] = nil, true
					}
				})
			}
			group.Wait()
			fold = fold.unread(slices.Contains(isGone, true))
			if err := errors.Join(errs...); err != nil {
				return nil, err
			}
		}
		for i, version := range versions {
			if settings[i] != nil && settings[i].Source == MemberHarnessConfigSourceUnreadable {
				settings[i] = nil
			}
			fold = fold.with(version, settings[i])
		}
		return fold, nil
	}
	judge.join = func(newer any, older any) any {
		newerFold, _ := newer.(*memberSettingsFold)
		olderFold, _ := older.(*memberSettingsFold)
		return newerFold.join(olderFold)
	}
	return judge
}

// Fills read with the bytes of the version it names.
func (self *MemberHarnessConfig) readVersionAt(ctx context.Context, place *memberHarnessConfigPlace, path string, read *MemberHarnessConfigRead) (*MemberHarnessConfigRead, error) {
	buffer := &harnessConfigBuffer{maxByteCount: self.settings.ConfigMaxByteCount}
	if _, err := place.vault.ReadHead(ctx, &EvsReadArgs{Path: path, Version: read.Version}, buffer); err != nil {
		if errors.Is(err, errHarnessConfigOversize) {
			return readUnreadable(read, fmt.Sprintf("version %d is past %d bytes", read.Version, self.settings.ConfigMaxByteCount)), nil
		}
		return nil, err
	}
	object, err := parseHarnessConfig(buffer.data, self.settings)
	if err != nil {
		return readUnreadable(read, fmt.Sprintf("version %d: %v", read.Version, err)), nil
	}
	read.setFile(buffer.data, object)
	read.loadUnconfirmed()
	return read, nil
}

// The file's bytes and object, and what its writer left unread (OlderBelow).
func (self *MemberHarnessConfigRead) setFile(data []byte, object *harnessJsonObject) {
	self.Source, self.data, self.object = MemberHarnessConfigSourceFile, data, object
	if raw, held := self.Key(memberHarnessConfigOlderBelowKey); held && json.Unmarshal(raw, &self.OlderBelow) != nil {
		// a mark that doesn't read is one all the same
		self.OlderBelow = self.Version
	}
}

// read as the defaults with the gap and why.
func readUnreadable(read *MemberHarnessConfigRead, reason string) *MemberHarnessConfigRead {
	read.Source, read.Gap, read.Reason = MemberHarnessConfigSourceUnreadable, MemberHarnessConfigGapUnreadable, reason
	read.data, read.object, read.stored, read.isShown, read.Unconfirmed = nil, nil, nil, false, nil
	return read
}

// record_alarm path_rule for a version a writer the store takes nothing from pushed, once a push.
func (self *MemberHarnessConfig) alarm(vaultId Id, version *EvsHistoryVersion) {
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

// The one rule for the device that saves, whichever way it writes: a read-only or a tagged one, and any other that may
// not approve for its member, saves nothing.
func checkHarnessConfigWriter(authority MemberHarnessConfigAuthority, sidecarId Id) error {
	if !authority.ApprovalCapable(sidecarId) {
		return fmt.Errorf("%w: this device is not approval-capable", ErrHarnessConfigRefused)
	}
	return nil
}

// Checks the person's confirmation before resolving the member's vault.
func checkHarnessConfigConfirmation(args *MemberHarnessConfigUpdateArgs) error {
	if args == nil || args.Origin != SidecarActConfirmed {
		return fmt.Errorf("%w: the act's origin is no person's confirmation", ErrHarnessConfigRefused)
	}
	if args.HarnessAncestor {
		return fmt.Errorf("%w: a harness process is among the caller's ancestors", ErrHarnessConfigRefused)
	}
	return nil
}

// Writes change into the file, on the person's act alone: see the file header. Answers the file as written, or as read
// where the change made no edit.
func (self *MemberHarnessConfig) Update(ctx context.Context, args *MemberHarnessConfigUpdateArgs, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
	if err := checkHarnessConfigConfirmation(args); err != nil {
		return nil, err
	}
	if change == nil {
		return nil, fmt.Errorf("%w: no change", ErrHarnessConfigEdit)
	}
	sidecarId, err := self.args.Self()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, err)
	}
	authority, err := self.args.Authority()
	if err != nil {
		return nil, err
	}
	if err := checkHarnessConfigWriter(authority, sidecarId); err != nil {
		return nil, err
	}
	place, defaults, err := self.place()
	if err != nil {
		return nil, err
	}
	if defaults != nil {
		return nil, self.noVault()
	}
	if len(args.Answers) != 0 {
		change = change.withAnswers(args.Answers)
	}
	return self.updateAt(ctx, place, args.saving, change, nil)
}

// Applies an already authorized edit at its selected vault and re-reads that vault on a path conflict.
func (self *MemberHarnessConfig) updateAt(ctx context.Context, place *memberHarnessConfigPlace, saving *harnessSaving, change MemberHarnessConfigChange, guard *evsFileWriteGuard) (*MemberHarnessConfigRead, error) {
	return self.updateFileAt(ctx, place, MemberHarnessConfigPath, saving, change, guard)
}

// Apply an authorized update to a member file. A moved head reruns the
// change against the new version in the same vault. Every write of the member's
// files ends here, so what saving takes of the person is asked here, once a
// write is sure to follow.
func (self *MemberHarnessConfig) updateFileAt(ctx context.Context, place *memberHarnessConfigPlace, path string, saving *harnessSaving, change MemberHarnessConfigChange, guard *evsFileWriteGuard) (*MemberHarnessConfigRead, error) {
	gate, err := self.args.Saver.openHarnessSave(saving)
	if err != nil {
		return nil, err
	}
	for range max(self.settings.ConfigWriteAttemptCount, 1) {
		if guard != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		read, err := self.readFileAt(ctx, place, path)
		if err != nil {
			return nil, err
		}
		if read.Source == MemberHarnessConfigSourceUnreadable {
			return nil, fmt.Errorf("%w: %s", ErrHarnessConfigUnreadable, read.Reason)
		}
		edits, err := change(read)
		if err != nil {
			return nil, err
		}
		if len(edits) == 0 {
			return read, nil
		}
		if edits, err = read.editsWithAnswers(path, edits, self.settings.ConfigPassedOverMaxCount); err != nil {
			return nil, err
		}
		data := read.fileBytes()
		if data == nil {
			data = memberHarnessConfigEmpty()
			if read.OlderBelow != 0 && path != MemberHarnessConfigPath {
				edits = append(slices.Clip(edits), &MemberHarnessConfigEdit{
					Path: []string{memberHarnessConfigOlderBelowKey}, Value: json.RawMessage(strconv.FormatUint(read.OlderBelow, 10)),
				})
			}
		}
		if path == MemberHarnessConfigPath && read.fileBytes() != nil && read.isPassedOver() {
			// what lies over it may have taken the person's tuned settings back, so they don't ride along with another change
			edits = append([]*MemberHarnessConfigEdit{{Path: []string{harnessTunedKey}}}, edits...)
		}
		if path == MemberHarnessConfigPath {
			// a proof is of the version it was made for
			edits = append([]*MemberHarnessConfigEdit{{Path: []string{safetyApprovalProofKey}}}, edits...)
		}
		for _, edit := range edits {
			if data, err = applyHarnessConfigEdit(data, edit); err != nil {
				return nil, err
			}
		}
		if self.settings.ConfigMaxByteCount < len(data) {
			return nil, fmt.Errorf("%w: %d bytes, past %d", ErrHarnessConfigTooLarge, len(data), self.settings.ConfigMaxByteCount)
		}
		object, err := parseHarnessConfig(data, self.settings)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrHarnessConfigEdit, err)
		}
		if len(read.PassedOver) == 0 && bytes.Equal(data, read.fileBytes()) {
			// the same bytes are still written over a version that doesn't count, so this device's is the newest again
			return read, nil
		}
		written := self.writtenAt(place, read, data, object)
		if path == MemberHarnessConfigPath && !self.turnsApprovalsOn && safetyApprovalTurnedOn(read, written) {
			if !gate.provesApprovals() {
				return nil, errSafetyApprovalTurnsOnElsewhere
			}
			proof, err := self.args.Saver.proveSafetyApprovals(ctx, place.vaultId, read.base, safetyApprovalAcknowledgedVersion(written))
			if err != nil {
				return nil, err
			}
			if data, err = applyHarnessConfigEdit(data, proof); err != nil {
				return nil, err
			}
			if object, err = parseHarnessConfig(data, self.settings); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrHarnessConfigTooLarge, err)
			}
			written = self.writtenAt(place, read, data, object)
			// the person just confirmed exactly this version
			gate.confirmed = true
		}
		if gate.waits(read) {
			if err := gate.confirm(ctx, place.vaultId); err != nil {
				return nil, err
			}
		}
		base := read.base
		result, err := place.vault.WritePaths(ctx, &EvsWritePathsArgs{
			Writes: []*EvsPathWrite{{
				Path:          path,
				Content:       bytes.NewReader(data),
				IfBaseVersion: &base,
			}},
			guard: guard,
		})
		var conflict *EvsPathConflictError
		if errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict) {
			// another write landed first: read the file again and apply the change again
			continue
		}
		if err != nil {
			return nil, err
		}
		if result != nil && 0 < len(result.PathVersions) {
			written.Version, written.base = result.PathVersions[0], result.PathVersions[0]
			self.keepHeld(place, path, written)
		}
		return written, nil
	}
	return nil, fmt.Errorf("%w: %d tries", ErrHarnessConfigConflict, max(self.settings.ConfigWriteAttemptCount, 1))
}

// The file as this device is about to write it over read.
func (self *MemberHarnessConfig) writtenAt(place *memberHarnessConfigPlace, read *MemberHarnessConfigRead, data []byte, object *harnessJsonObject) *MemberHarnessConfigRead {
	written := &MemberHarnessConfigRead{
		Source:          MemberHarnessConfigSourceFile,
		VaultId:         place.vaultId,
		WriterSidecarId: place.sidecarId,
		OlderBelow:      read.OlderBelow,
		writer:          place.writer,
		owned:           place.owned,
		data:            data,
		object:          object,
	}
	written.loadUnconfirmed()
	return written
}

// The file of a member who has none yet.
func memberHarnessConfigEmpty() []byte {
	return []byte(fmt.Sprintf(`{"%s":%d}`, memberHarnessConfigVersionKey, memberHarnessConfigVersion))
}

// A version's content past the cap.
var errHarnessConfigOversize = errors.New("past the harness config's cap")

// What one version's read writes into: its bytes, refusing any past maxByteCount.
type harnessConfigBuffer struct {
	maxByteCount int
	data         []byte
}

// Appends, or errHarnessConfigOversize past the cap.
func (self *harnessConfigBuffer) Write(data []byte) (int, error) {
	if self.maxByteCount < len(self.data)+len(data) {
		return 0, errHarnessConfigOversize
	}
	self.data = append(self.data, data...)
	return len(data), nil
}

// The file's object, or why it does not read: UTF-8, one object and nothing after it, no key twice in it, "version"
// the integer 1, at most the cap.
func parseHarnessConfig(data []byte, settings *ModelsKeySettings) (*harnessJsonObject, error) {
	if settings.ConfigMaxByteCount < len(data) {
		return nil, fmt.Errorf("past %d bytes", settings.ConfigMaxByteCount)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8")
	}
	object, err := parseHarnessJsonObject(data, 0, len(data))
	if err != nil {
		return nil, err
	}
	member, found := object.member(memberHarnessConfigVersionKey)
	if !found {
		return nil, errors.New("no version")
	}
	raw := data[member.valueStart:member.valueEnd]
	var version json.Number
	// a json.Number also takes a string that holds a number, which is no version
	if raw[0] == '"' || json.Unmarshal(raw, &version) != nil {
		return nil, errors.New("a version that is no number")
	}
	if number, err := version.Int64(); err != nil || number != memberHarnessConfigVersion {
		return nil, errors.New("another version")
	}
	return object, nil
}

// One JSON object as its bytes give it: its members in order, each key with its value's span. Offsets are into the
// bytes it was parsed from.
type harnessJsonObject struct {
	// its '{', and the offset after its '}'
	start int
	end   int
	// in the order written
	members []harnessJsonMember
}

// One member of an object.
type harnessJsonMember struct {
	key string
	// the key's opening quote, and the value's span, its bytes exactly as written
	keyStart   int
	valueStart int
	valueEnd   int
}

// The member named key, false for none.
func (self *harnessJsonObject) member(key string) (harnessJsonMember, bool) {
	for _, member := range self.members {
		if member.key == key {
			return member, true
		}
	}
	return harnessJsonMember{}, false
}

// The index of the member named key, -1 for none.
func (self *harnessJsonObject) index(key string) int {
	for i, member := range self.members {
		if member.key == key {
			return i
		}
	}
	return -1
}

var (
	// A value that is no object where one is read.
	errHarnessJsonNotObject = errors.New("not one object")
	// An object naming one key twice, which readers could take either way.
	errHarnessJsonDuplicate = errors.New("a key twice in one object")
)

// The object data[from:to] holds, whitespace about it, refusing anything else there or a key named twice in it.
func parseHarnessJsonObject(data []byte, from int, to int) (*harnessJsonObject, error) {
	if from < 0 || to < from || len(data) < to {
		return nil, errHarnessJsonNotObject
	}
	text := data[from:to]
	decoder := json.NewDecoder(bytes.NewReader(text))
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHarnessJsonNotObject, err)
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, errHarnessJsonNotObject
	}
	object := &harnessJsonObject{start: from + int(decoder.InputOffset()) - 1}
	seen := map[string]bool{}
	for decoder.More() {
		previous := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errHarnessJsonNotObject, err)
		}
		key, ok := token.(string)
		if !ok {
			return nil, errHarnessJsonNotObject
		}
		if seen[key] {
			return nil, errHarnessJsonDuplicate
		}
		seen[key] = true
		keyStart := previous
		for keyStart < len(text) && text[keyStart] != '"' {
			keyStart += 1
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: %v", errHarnessJsonNotObject, err)
		}
		valueEnd := int(decoder.InputOffset())
		object.members = append(object.members, harnessJsonMember{
			key:        key,
			keyStart:   from + keyStart,
			valueStart: from + valueEnd - len(value),
			valueEnd:   from + valueEnd,
		})
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errHarnessJsonNotObject
	}
	object.end = from + int(decoder.InputOffset())
	if len(bytes.TrimSpace(data[object.end:to])) != 0 {
		return nil, fmt.Errorf("%w: more after it", errHarnessJsonNotObject)
	}
	return object, nil
}

// A key as JSON writes it.
func harnessJsonKey(key string) []byte {
	encoded, _ := json.Marshal(key)
	return encoded
}

// value under each of path's names in turn, innermost last: {"b":{"c":value}} for path b, c.
func harnessJsonNest(path []string, value json.RawMessage) []byte {
	nested := []byte(value)
	for i := len(path) - 1; 0 <= i; i -= 1 {
		nested = append(append(append(append([]byte("{"), harnessJsonKey(path[i])...), ':'), nested...), '}')
	}
	return nested
}

// data with the edit made, every byte outside the value it sets or the member it adds or removes kept.
func applyHarnessConfigEdit(data []byte, edit *MemberHarnessConfigEdit) ([]byte, error) {
	if edit == nil || len(edit.Path) == 0 {
		return nil, fmt.Errorf("%w: no key", ErrHarnessConfigEdit)
	}
	if edit.Value != nil && !json.Valid(edit.Value) {
		return nil, ErrHarnessConfigEdit
	}
	if len(edit.Path) == 1 && edit.Path[0] == memberHarnessConfigVersionKey {
		return nil, fmt.Errorf("%w: the version is the format's", ErrHarnessConfigEdit)
	}
	return harnessJsonSplice(data, 0, len(data), edit.Path, edit.Value)
}

// The object in data[from:to] with value set at path, or its key removed for a nil value.
func harnessJsonSplice(data []byte, from int, to int, path []string, value json.RawMessage) ([]byte, error) {
	object, err := parseHarnessJsonObject(data, from, to)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHarnessConfigShape, err)
	}
	index := object.index(path[0])
	splice := func(start int, end int, text []byte) []byte {
		spliced := make([]byte, 0, len(data)-(end-start)+len(text))
		spliced = append(spliced, data[:start]...)
		spliced = append(spliced, text...)
		return append(spliced, data[end:]...)
	}
	insert := func(member []byte) []byte {
		if len(object.members) == 0 {
			return splice(object.start+1, object.start+1, member)
		}
		last := object.members[len(object.members)-1]
		return splice(last.valueEnd, last.valueEnd, append([]byte(","), member...))
	}
	if index < 0 {
		if value == nil {
			return data, nil
		}
		return insert(append(append(harnessJsonKey(path[0]), ':'), harnessJsonNest(path[1:], value)...)), nil
	}
	member := object.members[index]
	if 1 < len(path) {
		return harnessJsonSplice(data, member.valueStart, member.valueEnd, path[1:], value)
	}
	if value != nil {
		return splice(member.valueStart, member.valueEnd, value), nil
	}
	switch {
	case index < len(object.members)-1:
		// the member, its comma and the space up to the next key
		return splice(member.keyStart, object.members[index+1].keyStart, nil), nil
	case 0 < index:
		// the comma before the last member, and the member
		return splice(object.members[index-1].valueEnd, member.valueEnd, nil), nil
	}
	return splice(member.keyStart, member.valueEnd, nil), nil
}
