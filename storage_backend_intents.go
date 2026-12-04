//go:build !sidecar_http && !sidecar_page && !ios_extension

// Notes of the writes in progress, so that a restarted store never serves what a power cut could still undo.
//
// A write renames its file and then syncs the directory. Suppose the process is killed between the two. Every reader sees
// the new name, but it is not durable yet. Without notes, the next process would serve it, a device would remember that
// version, and a power cut a moment later would bring the old one back.
//
// Each write and delete first notes its path in .tmp/commits, which a kill leaves behind. A store can use those notes
// for recovery when .tmp/intent-layout confirms the slot size and that every pending namespace change has a note.
// A delete whose note fails because the disk is full removes that file before unlinking. On restart, a missing or
// mismatched layout triggers a sync of the full directory tree before any request can observe its state.
//
// A note is one write into a slot of that file, and it is never synced. A power cut may lose it, and that is fine: after a
// power cut, everything on the disk is durable. A slot keeps its last note until it is used again, which only costs the
// next open an extra sync. Closing the store cleanly removes the file.
//
// Safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"sync"
)

// The notes and the layout of their slots.
const (
	storageIntentsName      = storageTempName + "/commits"
	storageIntentLayoutName = storageTempName + "/intent-layout"
	storageIntentLayoutTag  = "UR store 1 intent layout"
)

// A slot's path length and the first bytes of its path's SHA-256.
const (
	storageIntentLengthByteCount = 2
	storageIntentCheckByteCount  = 8
	storageIntentHeaderByteCount = storageIntentLengthByteCount + storageIntentCheckByteCount
)

// One store's notes: see the file header.
type storageIntents struct {
	root StorageRoot
	// a slot's size, over any path's
	slotByteCount int

	// held while the file is made, and by nothing else
	makeLock sync.Mutex

	stateLock sync.Mutex
	// nil until the file could be made, which a full disk may refuse
	file StorageFile
	// slots no commit holds, and how many slots there are
	freeSlots []int
	slotCount int
}

// No note yet, and no file for them.
func newStorageIntents(root StorageRoot, slotByteCount int) *storageIntents {
	return &storageIntents{root: root, slotByteCount: slotByteCount}
}

// The current intent format and slot size.
func (self *storageIntents) layout() []byte {
	return binary.BigEndian.AppendUint64([]byte(storageIntentLayoutTag), uint64(self.slotByteCount))
}

// Marks the notes as usable after the directory tree is durable. A full disk may leave coverage disabled.
func (self *storageIntents) recordLayout(layout []byte) error {
	if err := self.remove(storageIntentLayoutName); err != nil {
		return err
	}
	file, err := self.root.CreateFile(storageIntentLayoutName)
	if errors.Is(err, ErrStorageDiskFull) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = file.WriteAt(layout, 0)
	err = errors.Join(err, file.Close())
	if errors.Is(err, ErrStorageDiskFull) {
		return self.remove(storageIntentLayoutName)
	}
	return err
}

// Removes the journal or the layout. Verify absence if the remove's answer was lost.
func (self *storageIntents) remove(name string) error {
	err := self.root.Remove(name)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if _, statErr := self.root.Lstat(name); errors.Is(statErr, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Notes path in a slot, held until end.
func (self *storageIntents) begin(path string) (slot int, err error) {
	if math.MaxUint16 < len(path) || self.slotByteCount-storageIntentHeaderByteCount < len(path) {
		return 0, errors.New("storage: a path too long to note")
	}
	record := make([]byte, storageIntentHeaderByteCount+len(path))
	binary.BigEndian.PutUint16(record, uint16(len(path)))
	sum := sha256.Sum256([]byte(path))
	copy(record[storageIntentLengthByteCount:], sum[:storageIntentCheckByteCount])
	copy(record[storageIntentHeaderByteCount:], path)

	file, err := self.makeFile()
	if err != nil {
		return 0, err
	}
	slot = self.takeSlot()
	stride := int64(self.slotByteCount)
	if (math.MaxInt64-int64(len(record)))/stride < int64(slot) {
		self.end(slot)
		return 0, errors.New("storage: a journal offset too large to write")
	}
	if _, err := file.WriteAt(record, int64(slot)*stride); err != nil {
		self.end(slot)
		return 0, err
	}
	return slot, nil
}

// The notes' file, made by the first commit, and by a later one where a full disk refused it before.
func (self *storageIntents) makeFile() (StorageFile, error) {
	self.makeLock.Lock()
	defer self.makeLock.Unlock()
	file := func() StorageFile {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.file
	}()
	if file != nil {
		return file, nil
	}
	file, err := self.root.CreateFile(storageIntentsName)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.file = file
	return file, nil
}

// A slot no other commit holds.
func (self *storageIntents) takeSlot() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count := len(self.freeSlots); 0 < count {
		slot := self.freeSlots[count-1]
		self.freeSlots = self.freeSlots[:count-1]
		return slot
	}
	slot := self.slotCount
	self.slotCount += 1
	return slot
}

// Gives the slot back.
func (self *storageIntents) end(slot int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.freeSlots = append(self.freeSlots, slot)
}

// Visits the last process's notes one slot at a time. A slot it died writing names a commit it had not begun.
func (self *storageIntents) recover(visit func(path string) error) error {
	file, err := self.root.OpenFile(storageIntentsName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	record := make([]byte, min(self.slotByteCount, storageIntentHeaderByteCount+math.MaxUint16))
	stride := int64(self.slotByteCount)
	for offset := int64(0); ; offset += stride {
		count, err := file.ReadAt(record, offset)
		if err != nil && err != io.EOF {
			return err
		}
		if path, ok := parseStorageIntent(record[:count]); ok {
			if err := visit(path); err != nil {
				return err
			}
		}
		if err == io.EOF || math.MaxInt64-stride < offset {
			return nil
		}
	}
}

// The path a slot notes, false for an unused slot or one cut short.
func parseStorageIntent(record []byte) (string, bool) {
	const pathOffset = storageIntentHeaderByteCount
	if len(record) < pathOffset {
		return "", false
	}
	pathByteCount := int(binary.BigEndian.Uint16(record))
	if pathByteCount == 0 || len(record) < pathOffset+pathByteCount {
		return "", false
	}
	path := record[pathOffset : pathOffset+pathByteCount]
	sum := sha256.Sum256(path)
	if string(sum[:storageIntentCheckByteCount]) != string(record[storageIntentLengthByteCount:pathOffset]) {
		return "", false
	}
	return string(path), true
}

// Closes the notes, and removes them when every commit they note is durable.
func (self *storageIntents) close(durable bool) {
	file := func() StorageFile {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		file := self.file
		self.file = nil
		return file
	}()
	if file == nil {
		return
	}
	file.Close()
	if durable {
		// one left behind only costs the next open a sync
		self.root.Remove(storageIntentsName)
	}
}
