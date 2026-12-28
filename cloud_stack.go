//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The stack record (D-ENC-21; STORAGE-814 T65): cloud/<stack id>.json on the main file-mode ref of the member's vault,
// <stack id> in 32 lowercase hex digits, one file per stack, so every device of the member sees the stacks the person
// made and create resumes from it on the device that began it (QD-1669: never across devices for an enclave's
// provisioning).
//
//	holds    the cloud, account, region and kind, the plan's shape, machine type and disk, the resources' names, the
//	         last of create's steps done, the invites minted and when the last one lapses, the VM's sidecar and safety
//	         number once its boot line was read, the admission approval opened for it, each device's CA certificate
//	         fingerprint, and while an enclave restarts the incarnation it replaces; never a key, a token, an invite
//	         or a credential
//	format   UTF-8 JSON, one object, "version": 1, at most CloudSettings.StackRecordMaxByteCount; a field this build does
//	         not know makes it unreadable, so no write drops what a newer release wrote
//	readers  the newest version a consented, untagged device of the member wrote (MemberHarnessConfigAuthority's
//	         ConfigWriter); a version another writer pushed is passed over and alarmed, as enclaves/<id>.json is read
//	claims   where no version counts, what a device of the member wrote that counts no longer: shown as nobody's word,
//	         starting nothing (cloud_claim.go)
//	removal  the removal of a device's access to the cloud alone reads fresh what that device wrote last while it was one
//	         (FormerConfigWriter): the record says which devices the cloud trusts, and where it names its writer among
//	         them, that one's access ends too. A compromised device's version is refused there as anywhere
//	writes   one base-versioned write of the whole file on the version its read saw, a compare-and-set: of two devices
//	         writing at once one lands and the other is refused CLOUD_CONFLICT and reads again

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"unicode/utf8"
)

// The record's directory on the member's vault's main ref, and its one version.
const (
	cloudStackDirectory = "cloud/"
	cloudStackVersion   = 1
)

// Create's steps, in order (STORAGE-814 T65): each done step is kept in the record, and a rerun resumes after it.
const (
	CloudStepNone      = ""
	CloudStepInvite    = "invite"
	CloudStepCreate    = "create"
	CloudStepBoot      = "boot"
	CloudStepEnroll    = "enroll"
	CloudStepEvidence  = "evidence"
	CloudStepAdmit     = "admit"
	CloudStepDesignate = "designate"
)

// The steps in their order.
var cloudSteps = []string{CloudStepNone, CloudStepInvite, CloudStepCreate, CloudStepBoot, CloudStepEnroll, CloudStepEvidence, CloudStepAdmit, CloudStepDesignate}

// The record does not read: not of its format, past its bound, or no version among the newest a member's device wrote.
var ErrCloudStackUnreadable = errors.New("the cloud stack record does not read")

// The sidecar is no member's device, or its member holds no vault.
var errCloudStackNoVault = fmt.Errorf("%w: a sidecar that reads no member's vault", ErrCloud)

// cloud/<stack id>.json, <stack id> in 32 lowercase hex digits.
func CloudStackPath(stackId Id) string {
	return cloudStackDirectory + hex.EncodeToString(stackId[:]) + ".json"
}

// A device the cloud trusts for the stack: its sidecar and its CA certificate's SHA-256.
type CloudStackDevice struct {
	SidecarId         Id     `json:"sidecar_id"`
	CertificateSha256 string `json:"certificate_sha256"`
}

// One stack (the file's comment). Nothing here is a secret.
type CloudStackRecord struct {
	Version int    `json:"version"`
	StackId Id     `json:"stack_id"`
	Cloud   string `json:"cloud"`
	Kind    string `json:"kind"`
	// An agents' enclave's name in its member's settings (enclaves/<id>.json), empty for every other kind.
	Name string `json:"name,omitempty"`
	// The plan the stack was made to.
	Shape       string `json:"shape"`
	Region      string `json:"region"`
	MachineType string `json:"machine_type"`
	DataDiskGiB int64  `json:"data_disk_gib"`
	// The services and store the designation names, for the indexer kinds.
	Services []string `json:"services,omitempty"`
	Store    bool     `json:"store,omitempty"`
	// The resources' names, once the create step found or made them.
	Resources *CloudStackResources `json:"resources,omitempty"`
	// Where the stack is being made (CloudAdapter.PlanStack), written before anything is made in the cloud and taken away
	// once Resources names what was. With it and no Resources, any part of the stack may stand there and cost money.
	Planned *CloudStackResources `json:"planned,omitempty"`
	// While a device may be making it: until when, ms since the epoch. Longer than that no making runs.
	MakingUntilMs int64 `json:"making_until_ms,omitempty"`
	// The last step done.
	Step string `json:"step"`
	// The device that began create, which alone resumes it (QD-1669).
	CreatorSidecarId Id `json:"creator_sidecar_id"`
	// How many invites were minted, and when the newest lapses, ms since the epoch.
	InviteCount     int   `json:"invite_count"`
	InviteExpiresMs int64 `json:"invite_expires_ms,omitempty"`
	// The VM's sidecar and safety number, once its boot line was read and its identity verified.
	SidecarId    *Id    `json:"sidecar_id,omitempty"`
	SafetyNumber string `json:"safety_number,omitempty"`
	// The admission approval opened for the VM, the person's card.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// Each device the cloud trusts for the stack.
	Devices []CloudStackDevice `json:"devices"`
	// An enclave kind's enclave id, B and the device's nonce for its evidence (DESIGN-COMPUTE §11.7's step 2 in the
	// person's own cloud), made before the VM and written to its metadata; none of them a key or token. Empty for a
	// cloud indexer, and for an enclave kind on a device that verifies no enclave's evidence.
	EnclaveId *Id    `json:"enclave_id,omitempty"`
	Bootstrap []byte `json:"bootstrap,omitempty"`
	Nonce     []byte `json:"nonce,omitempty"`
	// The exact kind 19 request, kept through approval and resumption.
	// The action alone is no proof that its spend succeeded.
	EnclaveAction []byte `json:"enclave_action,omitempty"`
	// The enclave's incarnation that B, the nonce, the action, the step and the VM's sidecar are for; absent for the
	// first, which create makes.
	Incarnation uint64 `json:"incarnation,omitempty"`
	// While a restart or an image update is under way, the incarnation it replaces (cloud_enclave_restart.go,
	// cloud_enclave_update.go); absent otherwise.
	Prior *CloudStackPrior `json:"prior,omitempty"`
}

// The incarnation a restart replaces, as the record held it when it ran: what a restart the person denied puts back.
type CloudStackPrior struct {
	Incarnation     uint64 `json:"incarnation,omitempty"`
	SidecarId       Id     `json:"sidecar_id"`
	SafetyNumber    string `json:"safety_number"`
	Bootstrap       []byte `json:"bootstrap"`
	Nonce           []byte `json:"nonce"`
	EnclaveAction   []byte `json:"enclave_action"`
	InviteCount     int    `json:"invite_count"`
	InviteExpiresMs int64  `json:"invite_expires_ms,omitempty"`
	// The sidecar of the last boot line on the VM's console before the restart started it: what the next incarnation's
	// lines come after.
	BootSidecarId Id `json:"boot_sidecar_id"`
	// An image update's: the stack as the replaced incarnation's VM has it, beside the next one's. Absent for a
	// restart, which keeps the VM.
	Resources *CloudStackResources `json:"resources,omitempty"`
	// An image update's: that VM was given up for the next, so the enclave can no longer go on with it.
	Taken bool `json:"taken,omitempty"`
}

// The number of the enclave incarnation the record's fields are for.
func (self *CloudStackRecord) incarnation() uint64 {
	return max(self.Incarnation, 1)
}

// Whether kind is one of the enclave kinds, whose VM the device admits only once its evidence verified.
func cloudEnclaveKind(kind string) bool {
	return kind == CloudKindIndexerEnclave || kind == CloudKindAgentsEnclave
}

// The step index of step, -1 for none of create's.
func cloudStepIndex(step string) int {
	return slices.Index(cloudSteps, step)
}

// Whether the record is of its form within settings' bounds.
func (self *CloudStackRecord) check(stackId Id, settings *CloudSettings) error {
	switch {
	case self.Version != cloudStackVersion:
		return fmt.Errorf("%w: version %d", ErrCloudStackUnreadable, self.Version)
	case self.StackId != stackId || stackId == (Id{}):
		return fmt.Errorf("%w: another stack's", ErrCloudStackUnreadable)
	case cloudStepIndex(self.Step) < 0:
		return fmt.Errorf("%w: an unknown step", ErrCloudStackUnreadable)
	case self.Resources != nil && self.Resources.StackId != stackId:
		return fmt.Errorf("%w: another stack's resources", ErrCloudStackUnreadable)
	case self.Planned != nil && (self.Resources != nil || self.Planned.StackId != stackId || self.Planned.Cloud != self.Cloud || self.Planned.Region != self.Region):
		return fmt.Errorf("%w: planned elsewhere", ErrCloudStackUnreadable)
	case self.Planned != nil && self.Cloud == CloudGcp && !cloudGcpIsProjectId(self.Planned.Account):
		return fmt.Errorf("%w: no project a create is under way in", ErrCloudStackUnreadable)
	case settings.StackDeviceMaxCount < len(self.Devices):
		return fmt.Errorf("%w: past %d devices", ErrCloudStackUnreadable, settings.StackDeviceMaxCount)
	case self.Name != "" && self.Kind != CloudKindAgentsEnclave:
		return fmt.Errorf("%w: a name on another kind", ErrCloudStackUnreadable)
	case self.InviteCount < 0 || self.DataDiskGiB < 0 || self.MakingUntilMs < 0:
		return fmt.Errorf("%w: a negative count", ErrCloudStackUnreadable)
	case len(self.EnclaveAction) > 0 && self.EnclaveId == nil:
		return fmt.Errorf("%w: an enclave action without an enclave", ErrCloudStackUnreadable)
	case !cloudEnclaveKind(self.Kind) && (self.EnclaveId != nil || 0 < len(self.Bootstrap) || 0 < len(self.Nonce)):
		return fmt.Errorf("%w: an enclave's B on another kind", ErrCloudStackUnreadable)
	case (self.EnclaveId == nil) != (len(self.Bootstrap) == 0) || (len(self.Bootstrap) == 0) != (len(self.Nonce) == 0):
		return fmt.Errorf("%w: an enclave's id, B and nonce come together", ErrCloudStackUnreadable)
	case self.EnclaveId == nil && (self.Incarnation != 0 || self.Prior != nil):
		return fmt.Errorf("%w: an incarnation without an enclave", ErrCloudStackUnreadable)
	case self.Prior != nil && (self.Resources == nil || self.Prior.SidecarId == (Id{}) || self.Prior.BootSidecarId == (Id{}) ||
		len(self.Prior.Bootstrap) == 0 || len(self.Prior.Nonce) == 0 || max(self.Prior.Incarnation, 1) >= self.incarnation()):
		return fmt.Errorf("%w: a restart of no earlier incarnation", ErrCloudStackUnreadable)
	case self.Prior != nil && ((self.Prior.Resources == nil && self.Prior.Taken) ||
		(self.Prior.Resources != nil && self.Prior.Resources.StackId != stackId)):
		return fmt.Errorf("%w: an image update from another stack's VM", ErrCloudStackUnreadable)
	}
	return nil
}

// The record's bytes: one JSON object within the bound.
func marshalCloudStackRecord(record *CloudStackRecord, settings *CloudSettings) ([]byte, error) {
	if err := record.check(record.StackId, settings); err != nil {
		return nil, err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if settings.StackRecordMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: past %d bytes", ErrCloudStackUnreadable, settings.StackRecordMaxByteCount)
	}
	return data, nil
}

// The record data holds for stackId: UTF-8, one JSON object and nothing after it, no field this build does not know.
func parseCloudStackRecord(data []byte, stackId Id, settings *CloudSettings) (*CloudStackRecord, error) {
	if settings.StackRecordMaxByteCount < len(data) || !utf8.Valid(data) {
		return nil, ErrCloudStackUnreadable
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	record := &CloudStackRecord{}
	if err := decoder.Decode(record); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCloudStackUnreadable, err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%w: data after the object", ErrCloudStackUnreadable)
	}
	if err := record.check(stackId, settings); err != nil {
		return nil, err
	}
	return record, nil
}

// One read of a stack's record.
type CloudStackRead struct {
	StackId Id
	// The record, nil where none was written or the newest one taken is a removal.
	Record *CloudStackRecord
	// Without a record, what a device wrote that counts no longer; nil for nothing.
	Claim *CloudStackClaim
	// the path's newest version, which a write is made on, the push that made it, zero for none (EvsPathWrite.IfPushId),
	// whether it is a removal, and the vault read
	base       uint64
	basePushId Id
	isRemoved  bool
	vaultId    Id
	memberId   Id
	sidecarId  Id
	// the count of this device's kept copy that was read in the vault's place, 0 for the vault's (enclave_store_reopen_kept.go)
	kept uint64
}

// A stack's record as a device of the member wrote it that counts no longer: it was removed, say. Nobody has judged it
// since, so it names a server that may run and cost money, and allows nothing.
type CloudStackClaim struct {
	Record *CloudStackRecord `json:"record"`
	// The device and when it wrote it.
	SidecarId  Id    `json:"sidecar_id"`
	TimeMillis int64 `json:"time_ms,omitempty"`
	// Such a device then took the record away.
	Removed bool `json:"removed,omitempty"`
	// The cloud's own page of the stack, where the person sees and deletes it when this device can't ask the cloud.
	ConsoleUrl string `json:"console_url,omitempty"`
}

// Where the wizard keeps its stack records.
type CloudStackStore interface {
	Read(ctx context.Context, stackId Id) (*CloudStackRead, error)
	// Writes record on the version read saw, CLOUD_CONFLICT where another write landed after it; nil removes it.
	Write(ctx context.Context, read *CloudStackRead, record *CloudStackRecord) (*CloudStackRead, error)
}

// What a vault store runs on: the member harness config store's judgments and vault calls, as enclaves/<id>.json's.
type CloudVaultStackStoreArgs struct {
	// This sidecar's id; an error reads and writes nothing.
	Self func() (Id, error)
	// The judgments at the newest verified state.
	Authority func() (MemberHarnessConfigAuthority, error)
	// The vault's calls by its repo id; nil reads and writes nothing.
	Vault func(repoId Id) MemberHarnessConfigVault
	// record_alarm's sink for a version passed over; nil drops it.
	Alarm func(alarm *RecordAlarm)
	// Nil is DefaultCloudSettings.
	Settings *CloudSettings
	// this device's copy of the record of the enclave that holds the network's storage, nil for none
	// (enclave_store_reopen_kept.go)
	holder *enclaveHolderStacks
}

// The member vault's stack records. Safe for concurrent use.
type cloudVaultStackStore struct {
	args     *CloudVaultStackStoreArgs
	settings *CloudSettings
	walks    *vaultFileWalks

	stateLock sync.Mutex
	// the pushes whose versions were alarmed on, each once
	alarmedPushIds map[Id]bool
}

// A store over the member's vault.
func NewCloudVaultStackStore(args *CloudVaultStackStoreArgs) (CloudStackStore, error) {
	if args == nil || args.Self == nil || args.Authority == nil {
		return nil, fmt.Errorf("%w: a stack store needs its sidecar and its authority", ErrCloud)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCloudSettings()
	}
	return &cloudVaultStackStore{args: args, settings: settings, walks: newVaultFileWalks(), alarmedPushIds: map[Id]bool{}}, nil
}

// The member's vault and the judgments this sidecar reads it by.
func (self *cloudVaultStackStore) place() (*enclaveSettingsPlace, error) {
	sidecarId, err := self.args.Self()
	if err != nil {
		return nil, err
	}
	authority, err := self.args.Authority()
	if err != nil {
		return nil, err
	}
	memberId, member := authority.Member(sidecarId)
	if !member {
		return nil, errCloudStackNoVault
	}
	vaultId, held := authority.Vault(memberId)
	if !held {
		return nil, errCloudStackNoVault
	}
	var vault MemberHarnessConfigVault
	if self.args.Vault != nil {
		vault = self.args.Vault(vaultId)
	}
	if vault == nil {
		return nil, fmt.Errorf("%w: no evs client", ErrCloud)
	}
	return &enclaveSettingsPlace{authority: authority, sidecarId: sidecarId, memberId: memberId, vaultId: vaultId, vault: vault}, nil
}

// The stack's record as this sidecar reads it now: the newest version a member's device wrote. A read that the vault's
// other writers overtook is made again (evsReadAgain): what the person does with the stack would end on it.
func (self *cloudVaultStackStore) Read(ctx context.Context, stackId Id) (*CloudStackRead, error) {
	if self.args.holder != nil {
		return self.args.holder.read(ctx, self, stackId)
	}
	return self.readVault(ctx, stackId)
}

// Read, from the vault.
func (self *cloudVaultStackStore) readVault(ctx context.Context, stackId Id) (*CloudStackRead, error) {
	return evsReadAgain(ctx, self.settings.StackReadAttemptCount, func() (*CloudStackRead, error) {
		return self.readOnce(ctx, stackId)
	})
}

// One attempt of Read.
func (self *cloudVaultStackStore) readOnce(ctx context.Context, stackId Id) (*CloudStackRead, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	read := &CloudStackRead{StackId: stackId, vaultId: place.vaultId, memberId: place.memberId, sidecarId: place.sidecarId}
	walk, err := self.walk(ctx, place, stackId)
	if err != nil {
		return nil, err
	}
	if walk == nil {
		return read, nil
	}
	read.base, read.basePushId, read.isRemoved = walk.newest.Version, walk.newest.PushId, walk.newest.Removed
	if version := walk.taken; version == nil || version.Removed {
		read.Claim = cloudStackClaimOf(walk)
	} else if read.Record, err = self.recordAt(ctx, place, stackId, version, false); err != nil {
		return nil, err
	}
	return read, nil
}

// The file's versions down to the newest that counts, nil where it never was. One not read to its end is no answer, and
// the next read goes on from there.
func (self *cloudVaultStackStore) walk(ctx context.Context, place *enclaveSettingsPlace, stackId Id) (*vaultFileWalk, error) {
	key := vaultFileKey{vaultId: place.vaultId, path: CloudStackPath(stackId)}
	walk, err := self.walks.read(ctx, place.vault, key, self.judge(place, stackId), &EvsReadArgs{}, self.settings.StackReadVersionMaxCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, version := range walk.writers {
		self.alarm(place.vaultId, version)
	}
	if walk.isUnfinished() {
		return nil, fmt.Errorf("%w: none of the newest %d versions is one a member's device wrote, and the older ones are not read yet", ErrCloudStackUnreadable, len(walk.passedOver))
	}
	return walk, nil
}

// Whose versions count, and what the member's devices that count no longer say above them: the newest record of theirs
// that reads.
func (self *cloudVaultStackStore) judge(place *enclaveSettingsPlace, stackId Id) *vaultFileJudge {
	judge := newVaultFileJudge(place.authority, place.memberId)
	own, ok := place.authority.(memberHarnessConfigOwnDevices)
	if !ok {
		return judge
	}
	judge.folds = func(sidecarId Id) bool { return own.OwnDevice(sidecarId, place.memberId) }
	judge.fold = func(ctx context.Context, held any, versions []*EvsHistoryVersion) (any, error) {
		claim, _ := held.(CloudStackClaim)
		for _, version := range versions {
			if claim.Record != nil {
				break
			}
			if version.Removed {
				claim.Removed = true
				continue
			}
			record, err := self.recordAt(ctx, place, stackId, version, false)
			if errors.Is(err, ErrCloudStackUnreadable) || errors.Is(err, ErrEvsCollected) || errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsKeyMissing) {
				continue
			}
			if err != nil {
				return nil, err
			}
			claim.Record, claim.SidecarId = record, version.SignerSidecarId
			if !version.Time.IsZero() {
				claim.TimeMillis = version.Time.UnixMilli()
			}
		}
		return claim, nil
	}
	judge.join = func(newer any, older any) any {
		newerClaim, _ := newer.(CloudStackClaim)
		olderClaim, _ := older.(CloudStackClaim)
		if newerClaim.Record != nil {
			return newerClaim
		}
		// what stands above the older record says it was taken away
		olderClaim.Removed = olderClaim.Removed || newerClaim.Removed
		return olderClaim
	}
	return judge
}

// The walk's claim, none of it shared.
func cloudStackClaimOf(walk *vaultFileWalk) *CloudStackClaim {
	claim, ok := walk.folded.(CloudStackClaim)
	if !ok || claim.Record == nil {
		return nil
	}
	claim.Record = cloneCloudStackRecord(claim.Record)
	return &claim
}

// The record one version of the file holds, a fresh one only from evs's own answer.
func (self *cloudVaultStackStore) recordAt(ctx context.Context, place *enclaveSettingsPlace, stackId Id, version *EvsHistoryVersion, fresh bool) (*CloudStackRecord, error) {
	path := CloudStackPath(stackId)
	buffer := &harnessConfigBuffer{maxByteCount: self.settings.StackRecordMaxByteCount}
	info, err := place.vault.ReadHead(ctx, &EvsReadArgs{Path: path, Version: version.Version, Fresh: fresh, NoWait: fresh}, buffer)
	if errors.Is(err, errHarnessConfigOversize) {
		return nil, fmt.Errorf("%w: version %d is past %d bytes", ErrCloudStackUnreadable, version.Version, self.settings.StackRecordMaxByteCount)
	}
	if err != nil {
		return nil, err
	}
	if fresh && (info == nil || info.Path != path || info.Version != version.Version || info.Offline != nil || info.IgnoredAbove != 0 || info.RuleState != "" || info.SignerSidecarId != version.SignerSidecarId) {
		return nil, ErrCloudStackUnreadable
	}
	record, err := parseCloudStackRecord(buffer.data, stackId, self.settings)
	if err != nil {
		return nil, fmt.Errorf("version %d: %w", version.Version, err)
	}
	return record, nil
}

// For inventory confirmation only a fresh authenticated history and its newest version count, a device of the member's or
// one's since removed (the file's comment): one that has to be passed over there answers nothing.
func (self *cloudVaultStackStore) readFresh(ctx context.Context, stackId Id) (*CloudStackRead, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	path := CloudStackPath(stackId)
	read := &CloudStackRead{StackId: stackId, vaultId: place.vaultId, memberId: place.memberId, sidecarId: place.sidecarId}
	history, err := place.vault.History(ctx, &EvsReadArgs{Path: path, Fresh: true, NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, nil
	}
	if err != nil {
		return nil, err
	}
	if history == nil || history.Path != path || history.BelowUnknown || len(history.Versions) == 0 && !history.Whole {
		return nil, ErrCloudStackUnreadable
	}
	if len(history.Versions) == 0 {
		return read, nil
	}
	version := history.Versions[0]
	if version == nil {
		return nil, ErrCloudStackUnreadable
	}
	read.base, read.basePushId = version.Version, version.PushId
	if version.Ignored {
		return nil, ErrCloudStackUnreadable
	}
	stands := place.authority.ConfigWriter(version.SignerSidecarId, place.memberId)
	if !stands && !place.authority.FormerConfigWriter(version.SignerSidecarId, place.memberId, version.AuthPosition) {
		self.alarm(place.vaultId, version)
		return nil, ErrCloudStackUnreadable
	}
	if version.Removed {
		return read, nil
	}
	record, err := self.recordAt(ctx, place, stackId, version, true)
	if err != nil {
		return nil, err
	}
	if !stands && !slices.ContainsFunc(record.Devices, func(device CloudStackDevice) bool { return device.SidecarId == version.SignerSidecarId }) {
		// a removed device that left itself out: its access could stay open with nobody told
		return nil, ErrCloudStackUnreadable
	}
	read.Record = record
	return read, nil
}

// record_alarm path_rule for a version another writer pushed, once a push.
func (self *cloudVaultStackStore) alarm(vaultId Id, version *EvsHistoryVersion) {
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

// One base-versioned write of the whole record, or its removal for nil.
func (self *cloudVaultStackStore) Write(ctx context.Context, read *CloudStackRead, record *CloudStackRecord) (*CloudStackRead, error) {
	if read == nil {
		return nil, fmt.Errorf("%w: a write is made on a read", ErrCloud)
	}
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, fmt.Errorf("%w: this device writes no stack record of its member", ErrCloud)
	}
	if place.vaultId != read.vaultId {
		return nil, cloudRefusal(CloudCodeConflict, "a read of another vault")
	}
	if holder := self.args.holder; holder != nil && (read.kept != 0 || holder.starts(record)) {
		return holder.write(read, record)
	}
	write := &EvsPathWrite{Path: CloudStackPath(read.StackId), IfBaseVersion: &read.base, IfPushId: evsNamedPush(read.basePushId)}
	var data []byte
	if record != nil {
		if record.StackId != read.StackId {
			return nil, fmt.Errorf("%w: another stack's record", ErrCloud)
		}
		if data, err = marshalCloudStackRecord(record, self.settings); err != nil {
			return nil, err
		}
		write.Content = bytes.NewReader(data)
	} else {
		write.Remove = true
	}
	key := hex.EncodeToString(read.StackId[:])
	testHookBarrier("cloud.stack.write.before", key)
	result, err := place.vault.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}, insists: true})
	testHookBarrier("cloud.stack.write.after", key)
	var conflict *EvsPathConflictError
	if errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict) {
		return nil, cloudRefusal(CloudCodeConflict, "another device's write of the stack record landed first")
	}
	if err != nil {
		return nil, err
	}
	written := &CloudStackRead{StackId: read.StackId, vaultId: place.vaultId, memberId: place.memberId, sidecarId: place.sidecarId}
	if record != nil {
		// the caller's record is copied, so a later change of it changes nothing written
		if written.Record, err = parseCloudStackRecord(data, read.StackId, self.settings); err != nil {
			return nil, err
		}
	}
	if result != nil && 0 < len(result.PathVersions) {
		written.base, written.basePushId = result.PathVersions[0], result.PushId
	}
	return written, nil
}

// What the cloud says of a stack's server. Nothing in it comes from the stack's record but the last two.
type CloudStackFacts struct {
	StackId Id     `json:"stack_id"`
	Cloud   string `json:"cloud"`
	// A GCP project or an AWS account number.
	Account string `json:"account"`
	Region  string `json:"region"`
	Zone    string `json:"zone,omitempty"`
	Name    string `json:"name"`
	// When the cloud made it, ms since the epoch, 0 where it doesn't say.
	CreatedMillis int64 `json:"created_ms,omitempty"`
	// sidecar's own label for this stack as the server carries it, empty where it doesn't.
	Label       string `json:"label,omitempty"`
	State       string `json:"state"`
	MachineType string `json:"machine_type,omitempty"`
	DataDiskGiB int64  `json:"data_disk_gib,omitempty"`
	// Which server this is, for the delete that the person confirms: its state and size may change meanwhile.
	Sha256 string `json:"sha256"`
	// The device that holds the network's store, where this server may be it.
	StoreHolderId *Id `json:"store_holder_id,omitempty"`
	// The device the record says runs on the server, where the network still admits it.
	AdmittedSidecarId *Id `json:"admitted_sidecar_id,omitempty"`

	// what the cloud answered for the label, and what a delete takes away
	resources *CloudStackResources
	// the cloud has deleted it, and only this device's part is left
	isGone bool
}

// A copy of resources that shares nothing with them, nil for nil.
func cloneCloudStackResources(resources *CloudStackResources) *CloudStackResources {
	if resources == nil {
		return nil
	}
	copied := *resources
	copied.Names = map[string]string{}
	for role, name := range resources.Names {
		copied.Names[role] = name
	}
	return &copied
}

// A copy of record that shares nothing with it.
func cloneCloudStackRecord(record *CloudStackRecord) *CloudStackRecord {
	copied := *record
	copied.Services = slices.Clone(record.Services)
	copied.Devices = slices.Clone(record.Devices)
	copied.Resources = cloneCloudStackResources(record.Resources)
	copied.Planned = cloneCloudStackResources(record.Planned)
	if record.SidecarId != nil {
		id := *record.SidecarId
		copied.SidecarId = &id
	}
	if record.ApprovalId != nil {
		id := *record.ApprovalId
		copied.ApprovalId = &id
	}
	if record.EnclaveId != nil {
		id := *record.EnclaveId
		copied.EnclaveId = &id
	}
	copied.Bootstrap = bytes.Clone(record.Bootstrap)
	copied.Nonce = bytes.Clone(record.Nonce)
	copied.EnclaveAction = bytes.Clone(record.EnclaveAction)
	if record.Prior != nil {
		prior := *record.Prior
		prior.Bootstrap = bytes.Clone(record.Prior.Bootstrap)
		prior.Nonce = bytes.Clone(record.Prior.Nonce)
		prior.EnclaveAction = bytes.Clone(record.Prior.EnclaveAction)
		prior.Resources = cloneCloudStackResources(record.Prior.Resources)
		copied.Prior = &prior
	}
	return &copied
}
