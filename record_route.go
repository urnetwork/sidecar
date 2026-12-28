// RECORD.md section 4.2's routing at M3, and section 5.2's stream path, on every leg.
//
// M3 routes every kind to its author's vault (§16.8's table): the author is the member a sidecar's admission names, or
// a tagged sidecar's sponsor (§7.10); the member's vault is its live vault repo with the lowest RepoCreate position
// (plan-RECORD-small-readings#3), which RecordAuthView answers. A consented device writes its own stream there, and the
// author's other sidecars deposit (§8.5). A sidecar with no author, an author with no vault yet, or a sidecar the vault
// takes neither a stream nor a deposit from, routes nowhere: the writer keeps the capture in the spool and the run's
// coverage names no_vault (section 4.2's no author row). RecordVault.Ensure, which files the vault's RepoCreate, is
// RECORD-M3-12's.
//
// Team mode, which sends T's kinds to the team record as well and D's to the directory, is record_team.go's
// (RECORD-M6-01), over the vault route here: a kind no log of the network holds is refused rather than written
// anywhere (section 6.3's Personal none). A read receipt never routes here: it is deposited to the repo read, through
// RECORD-M3-05's RecordReceipts, and awaits evs before its read runs.
//
// The stream path is plan-RECORD-stream-names#4's, in one function, RecordStreamPath. The stream's ref name, ur/<id>/
// record, is the binding's (RECORD-M3-12), and which text of the id it carries is question record-m3-01-owned-ref-id-
// text's; RecordStreams takes no ref name. DESIGN-COMPUTE §24.5 adds s/<n>, RecordBodyPath: a session entry's sealed
// body filed apart from its header at e/<n>, the same n in the same layout (CTXH-M11-02).
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Section 5.2's stream path layout, which is a format value: 2,048 entries to a leaf directory and 2,048 leaves to the
// level above.
const (
	recordStreamLeafEntryCount  = 2048
	recordStreamLevelEntryCount = recordStreamLeafEntryCount * recordStreamLeafEntryCount
	recordStreamPathPrefix      = "e/"
	// DESIGN-COMPUTE §24.5's: a body filed apart from its entry
	recordBodyPathPrefix = "s/"
)

var (
	// A kind section 6.3 sends to no log this network holds: D's own with no directory, a copy in a personal network,
	// T's upkeep with no team record, and R's (record_team.go).
	ErrRecordRouteTeamOnly = errors.New("record kind is for a team log")
	// A read receipt, which is deposited to the repo read before the read (RECORD-M3-05), never appended.
	ErrRecordRouteReceipt = errors.New("record read receipts are deposited, not appended")
	// No log takes this sidecar's entries now: no author, no vault, or no right there. The writer spools and the
	// coverage names no_vault.
	errRecordUnrouted = errors.New("record has no log to write")

	// The person's vault isn't made yet, and this device makes it (record_vault_member.go). The state ends by itself:
	// within moments of the network's config standing here, or, offline, once the network is reached again.
	ErrRecordVaultNotReady = errors.New("your private storage is still being set up")
	// The person's vault isn't made yet, and only another of their devices may make it. The state lasts until one of
	// their own devices that signs for them, neither read_only nor an enclave, runs.
	ErrRecordVaultOtherDevice = errors.New("your private storage is set up by another of your devices")
	// The person's vault is there and its key hasn't been given to this device yet, while another device of theirs that
	// held it stands (GkmGroupClient.vaultKeyWaiting). The state lasts until one of those runs, or until the person's
	// recovery code opens the vault here (Sidecar.OpenVaultWithCode).
	ErrRecordVaultKeyWaiting = errors.New("this device waits for the key to your private storage")
	// The person's vault is there, its key hasn't been given to this device, and no other device of theirs that stands is
	// known to have held it: a hint for the recovery code (OpenVaultWithCode) and never a reason to erase or start over,
	// since a device that held the key and stopped before it filed itself as the vault's admin isn't known. For the first
	// 30 s, in which a new vault's maker files itself, it reads ErrRecordVaultKeyWaiting
	// (GkmSettings.VaultKeyNoDeviceWait), so a page shows each as it comes. The state lasts until a key comes.
	ErrRecordVaultKeyNoDevice = errors.New("no other device of yours is known to hold the key to your private storage")
	// errRecordUnrouted's cause where the author is a member whose vault no device has made yet.
	errRecordNoVault = errors.New("the author has no vault")
)

// RecordVaultWaitingReason's answers.
const (
	RecordVaultWaitingNotReady    = "vault_not_ready"
	RecordVaultWaitingOtherDevice = "vault_other_device"
	RecordVaultWaitingKey         = "vault_key_waiting"
	RecordVaultWaitingKeyNoDevice = "vault_key_no_device"
	// No vault's: this device is changing over to another store (Sidecar.StorageFailure).
	StorageSwitching      = "storage_switching"
	StorageSwitchingWaits = "storage_switching_waits"
)

// This device is changing over from the store it used to its network's, and reaches neither until that ends.
type StorageSwitchingError struct {
	// The change has gone on for a while (SidecarStorageDeviceSettings.SwitchingWaitsAfter) and the device that holds
	// the store hasn't answered: it goes on once that device is online.
	Waits bool
	// That device, nil while Waits is false.
	HolderId *Id
}

// What the person's storage does.
func (self *StorageSwitchingError) Error() string {
	if self.Waits {
		return "your storage is still moving, and waits for the device that holds it"
	}
	return "your storage is moving"
}

// Why err says that the person's vault isn't made yet, isn't open to this device yet, or can't be reached while the
// storage moves, also where a daemon answered it: empty for any other error, and for one that says too that what it
// failed may have been done or was refused (act_outcome.go).
func RecordVaultWaitingReason(err error) string {
	switching := (*StorageSwitchingError)(nil)
	switch {
	case actOutcomeUnknown(err), actRefused(err):
		return ""
	case errors.As(err, &switching):
		if switching.Waits {
			return StorageSwitchingWaits
		}
		return StorageSwitching
	case errors.Is(err, ErrRecordVaultNotReady):
		return RecordVaultWaitingNotReady
	case errors.Is(err, ErrRecordVaultOtherDevice):
		return RecordVaultWaitingOtherDevice
	case errors.Is(err, ErrRecordVaultKeyWaiting):
		return RecordVaultWaitingKey
	case errors.Is(err, ErrRecordVaultKeyNoDevice):
		return RecordVaultWaitingKeyNoDevice
	}
	return ""
}

// err, naming why the vault of this sidecar's author isn't made yet too, where auth shows that it isn't. A state that
// isn't here, a sidecar with no author and a vault that refuses this sidecar leave err as it is.
func recordVaultWaiting(auth RecordAuthView, sidecarId Id, err error) error {
	creators, ok := auth.(interface{ VaultCreator(Id, Id) bool })
	if !ok || err == nil {
		return err
	}
	memberId, member := auth.Member(sidecarId)
	authorId := memberId
	if !member {
		if authorId, ok = auth.Sponsor(sidecarId); !ok {
			return err
		}
	}
	if _, ok := auth.Vault(authorId); ok {
		return err
	}
	if member && creators.VaultCreator(sidecarId, memberId) {
		return fmt.Errorf("%w: %w", ErrRecordVaultNotReady, err)
	}
	return fmt.Errorf("%w: %w", ErrRecordVaultOtherDevice, err)
}

// Section 6.3's kinds whose Personal column is none.
var recordKindsTeamOnly = []RecordKind{
	RecordKindAnnounce,
	RecordKindRequest,
	RecordKindDecision,
	RecordKindErasureRequest,
	RecordKindCopy,
	RecordKindLogSettings,
	RecordKindCheckpoint,
	RecordKindLedgerScope,
}

// How this sidecar reaches one log.
type recordRoute struct {
	logId Id
	// The author's other sidecars deposit; a consented device writes its own stream.
	deposit bool
}

// This sidecar's author's vault, and whether it deposits there: errRecordUnrouted when it has no author, the author
// has no vault, or the vault takes neither its stream nor its deposits, and ErrRecordLogUnread beside it while this
// device has no state that would name one.
func recordVaultRoute(auth RecordAuthView, sidecarId Id) (*recordRoute, error) {
	authorId, ok := auth.Member(sidecarId)
	if !ok {
		authorId, ok = auth.Sponsor(sidecarId)
	}
	if !ok && auth.Pin() == nil {
		return nil, fmt.Errorf("%w: %w", errRecordUnrouted, ErrRecordLogUnread)
	}
	if !ok {
		return nil, fmt.Errorf("%w: no author", errRecordUnrouted)
	}
	vaultId, ok := auth.Vault(authorId)
	if !ok {
		return nil, recordVaultWaiting(auth, sidecarId, fmt.Errorf("%w: %w", errRecordUnrouted, errRecordNoVault))
	}
	if recordVaultWriter(auth, vaultId, sidecarId) {
		return &recordRoute{logId: vaultId}, nil
	}
	if auth.Deposits(vaultId, sidecarId) && !auth.ReceiptOnly(vaultId, sidecarId) {
		return &recordRoute{logId: vaultId, deposit: true}, nil
	}
	return nil, fmt.Errorf("%w: the vault takes nothing from this sidecar", errRecordUnrouted)
}

// Whether the sidecar writes its own stream in vaultId as one of the owner's devices do: a consented one, or the owner's
// agents' enclave by the grant of its admission, which records its runs there (DESIGN-COMPUTE §11.4, §24.5). That grant
// is no device's consent, and confers none of the owner's authority.
func recordVaultWriter(auth RecordAuthView, vaultId Id, sidecarId Id) bool {
	if auth.Consented(vaultId, sidecarId) {
		return auth.Writes(vaultId, sidecarId)
	}
	_, sponsorVaultId, ok := recordProgramRunnerVault(auth, sidecarId)
	return ok && sponsorVaultId == vaultId
}

// The author's vault on one of the author's own devices, which alone discloses from it (RECORD.md section 9, §8.5): a
// consented one that reads it. The owner's agents' enclave writes its stream there and is no such device.
func recordDisclosureVault(auth RecordAuthView, sidecarId Id) (*recordRoute, bool) {
	vault, err := recordVaultRoute(auth, sidecarId)
	if err != nil || vault.deposit || !auth.Consented(vault.logId, sidecarId) || !auth.Reads(vault.logId, sidecarId) {
		return nil, false
	}
	return vault, true
}

// Section 5.2's path of a stream's nth entry, n from 1 (plan-RECORD-stream-names#4): e/<n div 4,194,304>/<(n div
// 2,048) mod 2,048>/<n>, each part decimal. In a stream that holds no ingested entry n is the header's seq.
func RecordStreamPath(n uint64) (string, error) {
	return recordStreamPrefixPath(recordStreamPathPrefix, n)
}

// The counter a stream path names, and false for any path RecordStreamPath would not make from it.
func RecordStreamPathCounter(path string) (uint64, bool) {
	return recordStreamPrefixPathCounter(recordStreamPathPrefix, path)
}

// DESIGN-COMPUTE §24.5's path of the sealed body of the stream's nth entry where that entry files its body apart:
// s/<n div 4,194,304>/<(n div 2,048) mod 2,048>/<n>, the n of its e/<n>, in e/'s layout.
func RecordBodyPath(n uint64) (string, error) {
	return recordStreamPrefixPath(recordBodyPathPrefix, n)
}

// The counter a body path names, and false for any path RecordBodyPath would not make from it.
func RecordBodyPathCounter(path string) (uint64, bool) {
	return recordStreamPrefixPathCounter(recordBodyPathPrefix, path)
}

// The nth path under prefix, e/ or s/, in section 5.2's layout.
func recordStreamPrefixPath(prefix string, n uint64) (string, error) {
	if n == 0 {
		return "", fmt.Errorf("%w: stream counter 0", ErrRecordStoredInvalid)
	}
	return fmt.Sprintf("%s%d/%d/%d", prefix, n/recordStreamLevelEntryCount, (n/recordStreamLeafEntryCount)%recordStreamLeafEntryCount, n), nil
}

// The counter a path under prefix names, false for one recordStreamPrefixPath would not make.
func recordStreamPrefixPathCounter(prefix string, path string) (uint64, bool) {
	rest, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return 0, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		return 0, false
	}
	n, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	if want, err := recordStreamPrefixPath(prefix, n); err != nil || want != path {
		return 0, false
	}
	return n, true
}
