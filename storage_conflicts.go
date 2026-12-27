//go:build !sidecar_http && !ios_extension

// The person's acts on what they wrote here while the store's holder was away and that didn't land: the file changed there too,
// or the store refused the change for good, a file's, a message to send or a deposit (evs_queue_conflict.go; §11.11's queue
// row; owner decisions 1466 and 1480; DESIGN-UI.md's T45, Changed while you edited). `ur storage conflicts` reaches them through the daemon's methods
// (daemon_storage_conflicts.go) and an app reaches them in process:
//
//	StorageConflicts       each such change, once, with why it didn't land, its version here, the newest in the store where the
//	                       file changed there, and the choices there are
//	ReadStorageConflict    one version's content, for a preview or a share
//	SaveStorageConflict    what there is of the two versions as files in a folder of this computer. It changes nothing in the
//	                       network
//	SettleStorageConflict  the person's confirmed choice: mine, theirs or both for a changed file, again or delete for a
//	                       refused change. mine and theirs give up the other version, so each names the version the person was
//	                       shown and is refused once the file has moved past it. again writes over no newer version
//
// SidecarStorageState.Conflicts counts them. The refusals are answers, as storage_acts.go's are, and name no file (I-13).

package sidecar

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The refusals' codes, beside storage_acts.go's.
const (
	// The file changed again since the two versions were shown: list them again.
	StorageRefusalConflictMoved = "STORAGE_CONFLICT_MOVED"
	// The choice was made already, here or elsewhere on this device.
	StorageRefusalConflictSettled = "STORAGE_CONFLICT_SETTLED"
	// A newer change of the same file waits to be sent.
	StorageRefusalConflictWaits = "STORAGE_CONFLICT_WAITS"
	// The device that holds the store can't be reached.
	StorageRefusalHolderOffline = "STORAGE_HOLDER_OFFLINE"
)

const (
	storageConflictMoved    = "the file changed again: look at both versions once more"
	storageConflictSettled  = "nothing is left to choose for that file"
	storageConflictWaits    = "a newer change of this file still waits to be sent: choose once it is"
	storageConflictOffline  = "the device that holds the storage can't be reached now: nothing changed, try again once it is back"
	storageConflictRemoved  = "that version removed the file, so there is nothing of it to keep"
	storageConflictUnread   = "this device's version can't be read now"
	storageConflictRecorded = "reading that place is recorded in the storage, which doesn't have this version, so no copy can be saved"
	storageConflictNotTaken = "the storage still doesn't take it: nothing changed"
	storageConflictQueue    = "the device that holds the storage can't be reached now, and this device has no room for another change that waits: nothing changed"
	storageConflictNoFolder = "the folder isn't there or can't be written to"
)

// A change made here that didn't land, with the names a person knows.
type SidecarStorageConflict struct {
	*EvsUnsettledChange
	// Who wrote the version in the store: the device's name, "" where this device doesn't know it.
	TheirsDevice string
}

// The changes made here while the store's holder was away that didn't land and that the person hasn't decided on, in the order
// made here.
func (self *Sidecar) StorageConflicts(ctx context.Context) ([]*SidecarStorageConflict, error) {
	return self.storageConflicts(ctx, nil)
}

// StorageConflicts, of queueId alone where it isn't nil.
func (self *Sidecar) storageConflicts(ctx context.Context, queueId *Id) ([]*SidecarStorageConflict, error) {
	client := self.EvsClient()
	if client == nil {
		return nil, ErrEvsNoConfig
	}
	changes, err := client.unsettledChanges(ctx, queueId)
	if err != nil {
		return nil, err
	}
	conflicts := []*SidecarStorageConflict{}
	names := self.deviceNames()
	for _, change := range changes {
		conflict := &SidecarStorageConflict{EvsUnsettledChange: change}
		if change.Theirs != nil {
			conflict.TheirsDevice = names[change.Theirs.SignerSidecarId]
		}
		conflicts = append(conflicts, conflict)
	}
	return conflicts, nil
}

// Writes a version's content to out: side mine, or theirs at version, as StorageConflicts showed it. maxByteCount bounds it,
// 0 for no bound.
func (self *Sidecar) ReadStorageConflict(ctx context.Context, queueId Id, side string, version uint64, maxByteCount int64, out io.Writer) error {
	client := self.EvsClient()
	if client == nil {
		return ErrEvsNoConfig
	}
	return storageConflictRefusal(client.ReadUnsettledChange(ctx, queueId, side, version, maxByteCount, out))
}

// The person's choice. origin must be SidecarActConfirmed. version is the store's version the person was shown, nil only for
// theirs where it couldn't be read. Refused as a *StorageRefusalError.
func (self *Sidecar) SettleStorageConflict(ctx context.Context, queueId Id, take string, version *uint64, origin SidecarActOrigin) (*EvsSettledChange, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	client := self.EvsClient()
	if client == nil {
		return nil, ErrEvsNoConfig
	}
	settled, err := client.SettleChange(ctx, queueId, take, version)
	if err != nil {
		return nil, storageConflictRefusal(err)
	}
	return settled, nil
}

// Saves both versions of a conflict as files of their own in directory, an existing folder of this computer, and answers
// their paths, the version here first. A refused change has the version here alone; a version that removed the file, and a
// version in the store that can't be read now, has no file. No file there is ever replaced, and a failure leaves none of the
// two.
func (self *Sidecar) SaveStorageConflict(ctx context.Context, queueId Id, directory string) ([]string, error) {
	saved := []string{}
	err := self.CopyStorageConflict(ctx, queueId, func(name string, content func(out io.Writer) error) error {
		file, err := storageConflictFile(directory, name)
		if err != nil {
			return storageConflictRefusal(err)
		}
		saved = append(saved, file.Name())
		return errors.Join(content(file), file.Close())
	})
	if err != nil {
		for _, name := range saved {
			os.Remove(name)
		}
		return nil, err
	}
	return saved, nil
}

// Calls save for each version that SaveStorageConflict makes a file of, with the name of its file, for a page that has no
// folder: "notes (this device 2026-01-02 1504).md". content writes what the version says. It ends with the first error.
func (self *Sidecar) CopyStorageConflict(ctx context.Context, queueId Id, save func(name string, content func(out io.Writer) error) error) error {
	conflicts, err := self.storageConflicts(ctx, &queueId)
	if err != nil {
		return err
	}
	for _, conflict := range conflicts {
		if conflict.Readable {
			err = save(conflict.fileName("this device "+conflict.Made.Format("2006-01-02 1504")), func(out io.Writer) error {
				return self.ReadStorageConflict(ctx, queueId, EvsConflictMine, 0, 0, out)
			})
		}
		if theirs := conflict.Theirs; err == nil && theirs != nil && !theirs.Removed {
			err = save(conflict.fileName("storage "+theirs.Time.UTC().Format("2006-01-02 1504")), func(out io.Writer) error {
				return self.ReadStorageConflict(ctx, queueId, EvsConflictTheirs, theirs.Version, 0, out)
			})
		}
		return err
	}
	return storageConflictRefusal(ErrEvsUnsettledGone)
}

// The name of the file that holds the version mark names. A message has none of its own.
func (self *EvsUnsettledChange) fileName(mark string) string {
	name := "message.eml"
	if self.Kind == EvsUnsettledKindFile {
		name = mailFileNameOf(path.Base(self.Path), "")
	}
	ending := storageConflictEnding(name)
	return strings.TrimSuffix(name, ending) + " (" + mark + ")" + ending
}

// ".md" of "notes.md", "" for a name that is all ending.
func storageConflictEnding(name string) string {
	ending := path.Ext(name)
	if ending == name {
		return ""
	}
	return ending
}

// A new file in directory by name, with a number where that name is taken: "notes (this device 2026-01-02 1504 2).md". Only
// this user reads it.
func storageConflictFile(directory string, name string) (*os.File, error) {
	ending := storageConflictEnding(name)
	stem := strings.TrimSuffix(strings.TrimSuffix(name, ending), ")")
	for index := 1; ; index += 1 {
		number := ""
		if 1 < index {
			number = " " + strconv.Itoa(index)
		}
		file, err := os.OpenFile(filepath.Join(directory, stem+number+")"+ending), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil || !errors.Is(err, os.ErrExist) || index == evsUnsettledCopyCount {
			return file, err
		}
	}
}

// A conflict act's error as its refusal; any other error as it is, nil for nil.
func storageConflictRefusal(err error) error {
	refused := func(code string, message string) error {
		return &StorageRefusalError{Code: code, Message: message}
	}
	if _, away := EvsHolderOfflineOf(err); away {
		return refused(StorageRefusalHolderOffline, storageConflictOffline)
	}
	switch {
	case errors.Is(err, ErrEvsUnsettledMoved):
		return refused(StorageRefusalConflictMoved, storageConflictMoved)
	case errors.Is(err, ErrEvsUnsettledGone):
		return refused(StorageRefusalConflictSettled, storageConflictSettled)
	case errors.Is(err, ErrEvsUnsettledWaits):
		return refused(StorageRefusalConflictWaits, storageConflictWaits)
	case errors.Is(err, ErrEvsUnsettledRemoved):
		return refused(StorageRefusalRefused, storageConflictRemoved)
	case errors.Is(err, ErrEvsQueueContent):
		return refused(StorageRefusalRefused, storageConflictUnread)
	case errors.Is(err, ErrEvsReceiptGate):
		return refused(StorageRefusalRefused, storageConflictRecorded)
	case errors.Is(err, ErrEvsQueueFull):
		return refused(StorageRefusalNoRoom, storageConflictQueue)
	case errors.Is(err, ErrEvsUnsettledChoice):
		return ErrStorageChoice
	case errors.Is(err, ErrEvsNoConfig):
		return refused(StorageRefusalRefused, storageRefusedOfflineRepo)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrPermission):
		return refused(StorageRefusalFolder, storageConflictNoFolder)
	}
	answer, answered := EvsErrorOf(err)
	if answered && !answer.OutcomeUnknown || errors.Is(err, ErrGkmNotWriter) ||
		slices.ContainsFunc(evsQueueInvalidErrors, func(invalid error) bool { return errors.Is(err, invalid) }) {
		return refused(StorageRefusalRefused, storageConflictNotTaken)
	}
	return err
}
