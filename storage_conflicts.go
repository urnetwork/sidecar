//go:build !sidecar_http && !ios_extension

// The person's acts on what they wrote here while the store's holder was away and that didn't land: the file changed there too,
// or the store refused the change for good (evs_queue_conflict.go; §11.11's queue row; owner decision 1466; DESIGN-UI.md's
// T45, Changed while you edited). `ur storage conflicts` reaches them through the daemon's methods
// (daemon_storage_conflicts.go) and an app reaches them in process:
//
//	StorageConflicts       each such file, once, with why it didn't land, its version here, the newest in the store where it
//	                       changed there, and the choices there are
//	ReadStorageConflict    one version's content, for a preview or a share
//	SaveStorageConflict    what there is of the two versions as files in a folder of this computer. It changes nothing in the
//	                       network
//	SettleStorageConflict  the person's confirmed choice: mine, theirs or both for a changed file, delete for a refused one.
//	                       mine and theirs give up the other version, so each names the version the person was shown and is
//	                       refused once the file has moved past it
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
	storageConflictUnread   = "this device's version can't be read any more"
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
	conflicts, err := self.storageConflicts(ctx, &queueId)
	if err != nil {
		return nil, err
	}
	for _, conflict := range conflicts {
		saved := []string{}
		save := func(mark string, side string, version uint64) error {
			file, err := storageConflictFile(directory, conflict.Path, mark)
			if err != nil {
				return err
			}
			saved = append(saved, file.Name())
			return errors.Join(self.ReadStorageConflict(ctx, queueId, side, version, 0, file), file.Close())
		}
		if !conflict.Removed {
			err = save("this device "+conflict.Made.Format("2006-01-02 1504"), EvsConflictMine, 0)
		}
		if theirs := conflict.Theirs; err == nil && theirs != nil && !theirs.Removed {
			err = save("storage "+theirs.Time.UTC().Format("2006-01-02 1504"), EvsConflictTheirs, theirs.Version)
		}
		if err != nil {
			for _, name := range saved {
				os.Remove(name)
			}
			return nil, storageConflictRefusal(err)
		}
		return saved, nil
	}
	return nil, storageConflictRefusal(ErrEvsUnsettledGone)
}

// A new file in directory for the version mark names: "notes (this device 2026-01-02 1504).md", with a number where that
// name is taken. Only this user reads it.
func storageConflictFile(directory string, filePath string, mark string) (*os.File, error) {
	name := mailFileNameOf(path.Base(filePath), "")
	ending := path.Ext(name)
	if ending == name {
		ending = ""
	}
	stem := strings.TrimSuffix(name, ending) + " (" + mark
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
	case errors.Is(err, ErrEvsUnsettledChoice):
		return ErrStorageChoice
	case errors.Is(err, ErrEvsNoConfig):
		return refused(StorageRefusalRefused, storageRefusedOfflineRepo)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, os.ErrPermission):
		return refused(StorageRefusalFolder, storageConflictNoFolder)
	}
	return err
}
