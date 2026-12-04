//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend's working set (§11.15's 4 MiB, §22.5; owner decisions 814 to 816), measured in child processes: a
// segment many times the bound streams in through PutStream and out through Get and GetRange, and a list pages through
// a directory of many thousands of names, each within the bound. Beside each runs a twin that holds what it should
// stream, the whole body or the whole directory, and grows past the bound, so the measure would catch the bound lost.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"runtime"
	"strings"
	"testing"
)

const (
	storageHeapBodyByteCount = 64 * 1024 * 1024
	storageHeapNameCount     = 200 * 1000
	storageHeapPrefix        = "slot/0198c2d4e5f60718293a4b5c6d7e8f90/"
)

// A body of storageHeapBodyByteCount bytes made as it is read, 64 KiB of it held.
type storageHeapBody struct {
	block     []byte
	remaining int64
}

func newStorageHeapBody() *storageHeapBody {
	block := make([]byte, 64*1024)
	for index := range block {
		block[index] = byte(index * 31)
	}
	return &storageHeapBody{block: block, remaining: storageHeapBodyByteCount}
}

func (self *storageHeapBody) Read(p []byte) (int, error) {
	if self.remaining == 0 {
		return 0, io.EOF
	}
	offset := int(storageHeapBodyByteCount-self.remaining) % len(self.block)
	count := copy(p[:min(int64(len(p)), self.remaining)], self.block[offset:])
	self.remaining -= int64(count)
	return count, nil
}

// A body read and dropped, hashed as a reader that streams it would.
func drainStorageHeap(t *testing.T, object *BlobObject, err error) []byte {
	if err != nil {
		t.Error(err)
		return nil
	}
	defer object.Body.Close()
	read := sha256.New()
	if _, err := io.CopyBuffer(read, object.Body, make([]byte, 64*1024)); err != nil {
		t.Error(err)
	}
	return read.Sum(nil)
}

func TestStorageBackendStreamsWithinTheWorkingSet(t *testing.T) {
	caseName, parent := evsHeapProbeCaseInChild(t, []string{"put", "put held", "get", "get held", "range"})
	if parent {
		return
	}
	settings := DefaultStorageBackendSettings()
	if caseName == "put held" {
		// the twin: a chunk as long as the body holds it whole
		settings.CopyByteCount = storageHeapBodyByteCount
	}
	storageFs, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend, err := OpenStorageBackend(storageFs, "network", nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	segments, err := backend.BlobStore().SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, newStorageHeapBody()); err != nil {
		t.Fatal(err)
	}
	sum := hash.Sum(nil)
	ctx := context.Background()
	body := newStorageHeapBody()
	put := func() {
		if _, err := segments.PutStream(ctx, "seg/a/b", body, storageHeapBodyByteCount, sum); err != nil {
			t.Error(err)
		}
	}
	isPut := strings.HasPrefix(caseName, "put")
	if !isPut {
		put()
	}
	growth := evsHeapGrowthWhile(t, func() {
		switch caseName {
		case "put", "put held":
			put()
		case "get":
			object, err := segments.Get(ctx, "seg/a/b")
			if read := drainStorageHeap(t, object, err); string(read) != string(sum) {
				t.Error("a get read other bytes")
			}
		case "get held":
			object, err := segments.Get(ctx, "seg/a/b")
			if err != nil {
				t.Error(err)
				return
			}
			defer object.Body.Close()
			held, err := io.ReadAll(object.Body)
			if err != nil || len(held) != storageHeapBodyByteCount {
				t.Errorf("held %d bytes, %v", len(held), err)
			}
			runtime.KeepAlive(held)
		case "range":
			object, err := segments.GetRange(ctx, "seg/a/b", 1024, storageHeapBodyByteCount-2048)
			drainStorageHeap(t, object, err)
		}
	})
	runtime.KeepAlive(body)
	checkStorageHeapGrowth(t, caseName, growth)
}

// A case within the bound, or a twin that holds what it should stream past it.
func checkStorageHeapGrowth(t *testing.T, caseName string, growth uint64) {
	t.Helper()
	t.Logf("%s: the heap grew %d bytes", caseName, growth)
	if strings.HasSuffix(caseName, "held") {
		if growth <= evsTestWorkingSetByteCount {
			t.Fatalf("%s grew the heap only %d bytes: the measure would not catch the bound lost", caseName, growth)
		}
		return
	}
	if evsTestWorkingSetByteCount < growth {
		t.Fatalf("%s grew the heap %d bytes, past %d", caseName, growth, evsTestWorkingSetByteCount)
	}
}

// A store whose one directory has storageHeapNameCount objects, each empty and made as it is asked for, so nothing but
// the backend under test holds a name.
type storageHeapNamesFs struct {
}

func (self *storageHeapNamesFs) OpenStorageRoot(directory string) (StorageRoot, error) {
	return self, nil
}

func (self *storageHeapNamesFs) Lstat(name string) (StorageFileInfo, error) {
	return StorageFileInfo{}, fs.ErrNotExist
}

func (self *storageHeapNamesFs) OpenFile(name string) (StorageFile, error) {
	if name == storageFormatName {
		return &storageHeapFile{content: []byte(storageFormatContent(storageFormatVersion))}, nil
	}
	if name == storageIntentLayoutName {
		intents := newStorageIntents(self, DefaultStorageBackendSettings().IntentSlotByteCount)
		return &storageHeapFile{content: intents.layout()}, nil
	}
	if !strings.HasPrefix(name, storageHeapPrefix) {
		return nil, fs.ErrNotExist
	}
	header := &storageObjectHeader{bodySha256: sha256.Sum256(nil)}
	content, err := header.encode(name, DefaultStorageFormatSettings())
	if err != nil {
		return nil, err
	}
	return &storageHeapFile{content: content}, nil
}

func (self *storageHeapNamesFs) CreateFile(name string) (StorageFile, error) {
	return nil, errors.New("no writes")
}

func (self *storageHeapNamesFs) Rename(oldName string, newName string) error {
	return errors.New("no writes")
}

func (self *storageHeapNamesFs) Remove(name string) error {
	return nil
}

func (self *storageHeapNamesFs) RemoveDirectory(name string) error {
	return nil
}

func (self *storageHeapNamesFs) MakeDirectory(name string) error {
	return fs.ErrExist
}

func (self *storageHeapNamesFs) SyncDirectory(name string) error {
	return nil
}

func (self *storageHeapNamesFs) OpenDirectory(name string) (StorageDirectory, error) {
	if name+"/" == storageHeapPrefix || name == storageMigrateName {
		return &storageHeapNames{}, nil
	}
	return &storageHeapNames{next: storageHeapNameCount}, nil
}

func (self *storageHeapNamesFs) Lock(name string) (io.Closer, error) {
	return io.NopCloser(nil), nil
}

func (self *storageHeapNamesFs) DiskSpace() (*StorageDiskSpace, error) {
	return &StorageDiskSpace{}, nil
}

func (self *storageHeapNamesFs) Close() error {
	return nil
}

// The directory's names, in order.
type storageHeapNames struct {
	next int
}

func storageHeapName(index int) string {
	return fmt.Sprintf("%026d", index)
}

func (self *storageHeapNames) Next(count int) ([]StorageDirectoryEntry, error) {
	if self.next == storageHeapNameCount {
		return nil, io.EOF
	}
	entries := []StorageDirectoryEntry{}
	for ; self.next < storageHeapNameCount && len(entries) < count; self.next += 1 {
		entries = append(entries, StorageDirectoryEntry{Name: storageHeapName(self.next), Kind: StorageFileRegular})
	}
	return entries, nil
}

func (self *storageHeapNames) Close() error {
	return nil
}

// One file to read.
type storageHeapFile struct {
	content []byte
}

func (self *storageHeapFile) ReadAt(p []byte, offset int64) (int, error) {
	return strings.NewReader(string(self.content)).ReadAt(p, offset)
}

func (self *storageHeapFile) WriteAt(p []byte, offset int64) (int, error) {
	return 0, errors.New("no writes")
}

func (self *storageHeapFile) Info() (StorageFileInfo, error) {
	return StorageFileInfo{Kind: StorageFileRegular, ByteCount: int64(len(self.content))}, nil
}

func (self *storageHeapFile) Sync() error {
	return nil
}

func (self *storageHeapFile) Close() error {
	return nil
}

func TestStorageBackendListsWithinTheWorkingSet(t *testing.T) {
	caseName, parent := evsHeapProbeCaseInChild(t, []string{"list", "list held"})
	if parent {
		return
	}
	settings := DefaultStorageBackendSettings()
	if caseName == "list held" {
		// the twin: a set as long as the directory holds it whole
		settings.ListChunkCount = storageHeapNameCount + 1
	}
	backend, err := OpenStorageBackend(&storageHeapNamesFs{}, "network", nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	growth := evsHeapGrowthWhile(t, func() {
		// a page from the middle of the directory
		after := storageHeapPrefix + storageHeapName(storageHeapNameCount/2)
		objects, more, err := cluster.List(context.Background(), storageHeapPrefix, after, 1000)
		if err != nil || !more || len(objects) != 1000 || objects[0].Key != storageHeapPrefix+storageHeapName(storageHeapNameCount/2+1) {
			t.Errorf("a page of %d, more %t, %v", len(objects), more, err)
		}
		runtime.KeepAlive(objects)
	})
	checkStorageHeapGrowth(t, caseName, growth)
}

// A store with stale temporaries and pending intent slots generated as recovery reads them.
type storageHeapRecoveryFs struct {
	storageHeapNamesFs
	intentSyncCount int
	tempRemoveCount int
}

func (self *storageHeapRecoveryFs) OpenStorageRoot(directory string) (StorageRoot, error) {
	return self, nil
}

func (self *storageHeapRecoveryFs) OpenFile(name string) (StorageFile, error) {
	if name == storageIntentsName {
		return &storageHeapIntentRecords{slotByteCount: DefaultStorageBackendSettings().IntentSlotByteCount}, nil
	}
	return self.storageHeapNamesFs.OpenFile(name)
}

func (self *storageHeapRecoveryFs) OpenDirectory(name string) (StorageDirectory, error) {
	if name == storageTempName {
		return &storageHeapNames{}, nil
	}
	return self.storageHeapNamesFs.OpenDirectory(name)
}

func (self *storageHeapRecoveryFs) SyncDirectory(name string) error {
	if strings.HasPrefix(name, storageHeapPrefix) {
		self.intentSyncCount += 1
	}
	return nil
}

func (self *storageHeapRecoveryFs) Remove(name string) error {
	if name != storageIntentsName && strings.HasPrefix(name, storageTempName+"/") {
		self.tempRemoveCount += 1
	}
	return nil
}

// One intent read at a time, each naming a distinct directory.
type storageHeapIntentRecords struct {
	storageHeapFile
	slotByteCount int
}

func (self *storageHeapIntentRecords) ReadAt(record []byte, offset int64) (int, error) {
	slot := int(offset / int64(self.slotByteCount))
	if slot >= storageHeapNameCount {
		return 0, io.EOF
	}
	name := storageHeapPrefix + storageHeapName(slot) + "/object"
	sum := sha256.Sum256([]byte(name))
	binary.BigEndian.PutUint16(record, uint16(len(name)))
	copy(record[storageIntentLengthByteCount:], sum[:storageIntentCheckByteCount])
	copy(record[storageIntentLengthByteCount+storageIntentCheckByteCount:], name)
	return len(record), nil
}

func TestStorageBackendRecoversWithinTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	disk := &storageHeapRecoveryFs{}
	growth := evsHeapGrowthWhile(t, func() {
		backend, err := OpenStorageBackend(disk, "network", nil, nil)
		if err != nil {
			t.Error(err)
			return
		}
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	})
	if disk.intentSyncCount != storageHeapNameCount || disk.tempRemoveCount != storageHeapNameCount {
		t.Fatalf("recovery synced %d intents and removed %d temps, want %d each", disk.intentSyncCount, disk.tempRemoveCount, storageHeapNameCount)
	}
	checkStorageHeapGrowth(t, "recovery", growth)
}

func TestStorageBackendListsMigrationControlsWithinTheWorkingSet(t *testing.T) {
	caseName, parent := evsHeapProbeCaseInChild(t, []string{"migration controls", "migration controls held"})
	if parent {
		return
	}
	settings := DefaultStorageBackendSettings()
	if caseName == "migration controls held" {
		settings.ListChunkCount = storageHeapNameCount
	}
	backend, err := OpenStorageBackend(&storageHeapNamesFs{}, "network", nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	growth := evsHeapGrowthWhile(t, func() {
		records, more, err := backend.MigrateControls(context.Background(), "", storageHeapNameCount)
		wantMore := settings.ListChunkCount < storageHeapNameCount
		if err != nil || more != wantMore || len(records) != settings.ListChunkCount || records[0] != storageMigratePrefix+storageHeapName(0) {
			t.Errorf("a page of %d, more %t, %v", len(records), more, err)
		}
		runtime.KeepAlive(records)
	})
	checkStorageHeapGrowth(t, caseName, growth)
}
