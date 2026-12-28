//go:build !sidecar_http && !ios_extension

// What bringing an export or a takeout back keeps over a restart (storage_bring_back.go): storage.back, beside
// storage.state in the network's own store. It names what was picked, how each part of it stands and what the person
// chose. It holds no path of theirs, no content and never the 12 words.
//
//	step     what is on disk by now, so that a kill at any place has one answer (storageBackStep)
//	made     the repo that each part came into, by the export or takeout and the part. The same files picked again go on
//	         there instead of making another copy, also after the person let go of them in between
//
// One that doesn't read is never written over.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	storageBackFileName     = "storage.back"
	storageBackVersion      = 1
	storageBackMaxByteCount = 16 << 20
	// 4,096: the most repos made is kept for, the oldest going first
	storageBackMadeMaxCount = 4096
)

// How far the picked files are.
type storageBackStep string

const (
	storageBackStepNone storageBackStep = ""
	// the export is on its way to this device's disk: a kill leaves part of it, which goes, and the page is at pick
	storageBackStepCopying storageBackStep = "copying"
	// it is there whole, and the folder isn't needed any more
	storageBackStepCopied storageBackStep = "copied"
	// it is compared, and the person chooses
	storageBackStepChoose   storageBackStep = "choose"
	storageBackStepBringing storageBackStep = "bringing"
	storageBackStepDone     storageBackStep = "done"
)

// How a part comes in.
type storageBackWay string

const (
	// it is shown and can't be chosen
	storageBackWayNone storageBackWay = ""
	// its files, into a repo of their own
	storageBackWayFiles storageBackWay = "files"
	// a git repo with its history, into a repo of its own
	storageBackWayGit storageBackWay = "git"
	// messages and logins, into the person's own mailbox
	storageBackWayMail storageBackWay = "mail"
	// the repo itself with its keys and history, by a migration
	storageBackWayMove storageBackWay = "move"
	// a table of logins, into the person's own mailbox
	storageBackWayLogins storageBackWay = "logins"
)

// One part, as the page has it and with what finds it in the picked files.
type storageBackPart struct {
	StorageBringBackPart
	Way storageBackWay `json:"way,omitempty"`
	// the repo of an export
	SourceId *Id               `json:"source_id,omitempty"`
	RepoKind protocol.RepoKind `json:"repo_kind,omitempty"`
	// the folder or the file of a takeout
	Folder string `json:"folder,omitempty"`
	// only what was erased here, else only what wasn't
	Erased bool `json:"erased,omitempty"`
	// when it first began to write, in unix ms
	BeganMs int64 `json:"began_ms,omitempty"`
}

// See the file header.
type storageBackRecord struct {
	Version    int             `json:"version"`
	Step       storageBackStep `json:"step,omitempty"`
	SourceKind string          `json:"source_kind,omitempty"`
	// the export's id, or what a takeout's index hashes to
	SourceId      Id     `json:"source_id,omitzero"`
	GenesisSha256 []byte `json:"genesis_sha256,omitempty"`
	RecoveryId    Id     `json:"recovery_id,omitzero"`
	SignerId      Id     `json:"signer_id,omitzero"`
	MadeAtMs      int64  `json:"made_at_ms,omitempty"`
	DeviceName    string `json:"device_name,omitempty"`
	Own           bool   `json:"own,omitempty"`
	// it is this device's own full copy (storage_copy_back.go), whose log may have gone another way than the storage's
	Copy         bool  `json:"copy,omitempty"`
	UnknownCount int64 `json:"unknown_count,omitempty"`
	// what the export's manifest says that it lacks
	LeftOutCount int64             `json:"left_out_count,omitempty"`
	LeftOut      []*StorageLeftOut `json:"left_out,omitempty"`
	// when the words' admission takes effect in the export's log, 0 for no wait
	AdmitsAtMs int64 `json:"admits_at_ms,omitempty"`

	Parts       []*storageBackPart `json:"parts,omitempty"`
	MigrationId *Id                `json:"migration_id,omitempty"`
	Made        map[string]Id      `json:"made,omitempty"`
	MadeOrder   []string           `json:"made_order,omitempty"`
}

// A copy of the record that shares nothing that can change with the original.
func (self *storageBackRecord) clone() *storageBackRecord {
	copied := *self
	copied.GenesisSha256 = bytes.Clone(self.GenesisSha256)
	copied.MigrationId = storageMigrateCloneId(self.MigrationId)
	copied.Parts = make([]*storageBackPart, 0, len(self.Parts))
	for _, part := range self.Parts {
		held := *part
		held.SourceId = storageMigrateCloneId(part.SourceId)
		copied.Parts = append(copied.Parts, &held)
	}
	copied.Made, copied.MadeOrder = map[string]Id{}, slices.Clone(self.MadeOrder)
	maps.Copy(copied.Made, self.Made)
	return &copied
}

// The part of key, nil for none.
func (self *storageBackRecord) part(key string) *storageBackPart {
	index := slices.IndexFunc(self.Parts, func(part *storageBackPart) bool { return part.Key == key })
	if index < 0 {
		return nil
	}
	return self.Parts[index]
}

// The name of a day's copy: "export 20 Nov", "takeout 20 Nov".
func (self *storageBackRecord) label() string {
	label := storageMigrateExportLabel(max(1, self.MadeAtMs))
	if self.SourceKind == StorageBringBackTakeout {
		label = "takeout" + label[len("export"):]
	}
	return label
}

// What made keeps the repo of part by. What was erased and what wasn't go into one.
func (self *storageBackRecord) madeKey(part *storageBackPart) string {
	if part.SourceId != nil {
		return self.SourceId.String() + "/" + part.SourceId.String()
	}
	return self.SourceId.String() + "/" + part.Folder
}

// Remembers which repo was made for a part, forgetting the oldest beyond the limit.
func (self *storageBackRecord) setMade(key string, repoId Id) {
	if _, held := self.Made[key]; !held {
		self.MadeOrder = append(self.MadeOrder, key)
	}
	self.Made[key] = repoId
	for storageBackMadeMaxCount < len(self.MadeOrder) {
		delete(self.Made, self.MadeOrder[0])
		self.MadeOrder = self.MadeOrder[1:]
	}
}

// Lets go of what was picked: all but made.
func (self *storageBackRecord) forget() {
	*self = storageBackRecord{Version: storageBackVersion, Made: self.Made, MadeOrder: self.MadeOrder}
}

// The record, from memory once read; an empty one before anything was picked.
func (self *Sidecar) storageBackRecord() (*storageBackRecord, error) {
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return nil, err
	}
	back := self.storageBack()
	back.recordLock.Lock()
	defer back.recordLock.Unlock()
	return self.storageBackRecordInLock(back, store, networkId)
}

// The network's saved record of a bringing back, or a new one where none is saved. The caller holds the lock.
func (self *Sidecar) storageBackRecordInLock(back *storageBack, store SidecarStore, networkId Id) (*storageBackRecord, error) {
	if back.record != nil && back.networkId == networkId {
		return back.record.clone(), nil
	}
	record := &storageBackRecord{Version: storageBackVersion}
	reader, err := store.Open(storageBackFileName)
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
	case err != nil:
		return nil, fmt.Errorf("%w: storage.back: %w", ErrSidecarStoreFailed, err)
	default:
		content, err := io.ReadAll(io.LimitReader(reader, storageBackMaxByteCount+1))
		if err = errors.Join(err, reader.Close()); err != nil {
			return nil, fmt.Errorf("%w: storage.back: %w", ErrSidecarStoreFailed, err)
		}
		if storageBackMaxByteCount < len(content) || json.Unmarshal(content, record) != nil || record.Version != storageBackVersion {
			return nil, fmt.Errorf("%w: storage.back does not decode", ErrSidecarStoreFailed)
		}
	}
	back.networkId, back.record = networkId, record
	return record.clone(), nil
}

// Changes the record, on disk before in memory. An error of change's writes nothing.
func (self *Sidecar) updateStorageBackRecord(change func(record *storageBackRecord) error) error {
	store, networkId, err := self.storageStateStore()
	if err != nil {
		return err
	}
	back := self.storageBack()
	back.recordLock.Lock()
	defer back.recordLock.Unlock()
	record, err := self.storageBackRecordInLock(back, store, networkId)
	if err != nil {
		return err
	}
	if err := change(record); err != nil {
		return err
	}
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if storageBackMaxByteCount < len(content) {
		return fmt.Errorf("%w: storage.back of %d bytes", ErrSidecarStoreFailed, len(content))
	}
	writer, err := store.Create(storageBackFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	back.record = record
	return nil
}
