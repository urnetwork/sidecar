// MAIL-M7-06's store seam: an in-memory mailStore with evs's path CAS, which MAIL's tests run on, and mailEvsStore
// over the evs stand-in, reading what EvsRepo wrote and writing each path held to the version its writer read
// (QD-721), with two devices' writers racing one i/ segment, and a message streamed through both (owner decision 815).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// One file of the test store.
type mailTestFile struct {
	content []byte
	version uint64
}

// A mailStore in memory with evs's path CAS: a write's paths commit together or not at all, each only while it
// stands at its IfVersion, and a path's version rises by one at each write. beforeWrite, when set, runs once with no
// lock held at the start of the next write, so a test lands a racing write between a writer's read and its write.
type mailTestStore struct {
	stateLock   sync.Mutex
	files       map[string]*mailTestFile
	removed     map[string]bool
	beforeWrite func()
	// A write fails with this, once, before any check.
	failWrite error
	// Every write attempted, and every read.
	writeCount int
	readCount  int
}

func newMailTestStore() *mailTestStore {
	return &mailTestStore{files: map[string]*mailTestFile{}, removed: map[string]bool{}}
}

func (self *mailTestStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readCount += 1
	file := self.files[path]
	if file == nil {
		return nil, 0, ErrEvsPathAbsent
	}
	if maxByteCount < len(file.content) {
		return nil, 0, ErrMailStoreTooLarge
	}
	return bytes.Clone(file.content), file.version, nil
}

func (self *mailTestStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	return mailTestReadBlob(ctx, self, path, maxByteCount)
}

func (self *mailTestStore) List(ctx context.Context, directory string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for path := range self.files {
		rest, ok := strings.CutPrefix(path, directory+"/")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, "/")
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, ErrEvsPathAbsent
	}
	slices.Sort(names)
	return names, nil
}

func (self *mailTestStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	hook := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		hook := self.beforeWrite
		self.beforeWrite = nil
		return hook
	}()
	if hook != nil {
		hook()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writeCount += 1
	if err := self.failWrite; err != nil {
		self.failWrite = nil
		return nil, err
	}
	conflicts := []string{}
	for _, write := range writes {
		if write.CreateOnce && self.removed[write.Path] {
			return nil, ErrEvsPathMoved
		}
		current := uint64(0)
		if file := self.files[write.Path]; file != nil {
			current = file.version
		}
		if current != write.IfVersion {
			conflicts = append(conflicts, write.Path)
		}
	}
	if 0 < len(conflicts) {
		return nil, &MailStoreConflictError{Paths: conflicts}
	}
	contents := make([][]byte, len(writes))
	for i, write := range writes {
		if write.Remove {
			continue
		}
		content, err := mailTestWriteContent(write)
		if err != nil {
			return nil, err
		}
		contents[i] = content
	}
	versions := []uint64{}
	for i, write := range writes {
		if write.Remove {
			// a removed path reads absent, its version 0, as evs's does
			delete(self.files, write.Path)
			self.removed[write.Path] = true
			versions = append(versions, 0)
			continue
		}
		file := self.files[write.Path]
		if file == nil {
			file = &mailTestFile{}
			self.files[write.Path] = file
		}
		file.content = contents[i]
		file.version += 1
		versions = append(versions, file.version)
	}
	return versions, nil
}

// ReadBlob through store's own Read, so what a test store does to a read, a hold, a failure or a capture, it does to
// a streaming read too: the content in a blob in memory, since a test store has no sealed store.
func mailTestReadBlob(ctx context.Context, store mailStore, path string, maxByteCount int64) (*Blob, uint64, error) {
	content, version, err := store.Read(ctx, path, int(min(maxByteCount, math.MaxInt)))
	if err != nil {
		return nil, 0, err
	}
	return BlobOf(content), version, nil
}

// The bytes a write puts, its Source read whole: what a test store keeps.
func mailTestWriteContent(write *mailStoreWrite) ([]byte, error) {
	if write.Source == nil {
		return bytes.Clone(write.Content), nil
	}
	content := make([]byte, write.Source.Size())
	if _, err := io.ReadFull(io.NewSectionReader(write.Source, 0, write.Source.Size()), content); err != nil {
		return nil, err
	}
	return content, nil
}

// The paths that stand, sorted.
func (self *mailTestStore) paths() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Sorted(maps.Keys(self.files))
}

// A file's content and version, nil where none stands.
func (self *mailTestStore) file(path string) *mailTestFile {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if file := self.files[path]; file != nil {
		return &mailTestFile{content: bytes.Clone(file.content), version: file.version}
	}
	return nil
}

// Sets a file outright, as a writer outside the code under test would.
func (self *mailTestStore) put(path string, content []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file := self.files[path]
	if file == nil {
		file = &mailTestFile{}
		self.files[path] = file
	}
	file.content = bytes.Clone(content)
	file.version += 1
}

// The store's own CAS, which every MAIL-M7-06 test rests on: a stale or absent-read write conflicts, naming its paths,
// and commits nothing of the push.
func TestMailTestStoreWriteIsAPathCas(t *testing.T) {
	ctx := context.Background()
	store := newMailTestStore()
	versions, err := store.Write(ctx, []*mailStoreWrite{{Path: "i/202611/0", Content: []byte("a")}, {Path: "m/202611/00/x", Content: []byte("m")}})
	if err != nil || !slices.Equal(versions, []uint64{1, 1}) {
		t.Fatalf("%v, %v", versions, err)
	}
	_, err = store.Write(ctx, []*mailStoreWrite{{Path: "i/202611/0", Content: []byte("b"), IfVersion: 1}, {Path: "m/202611/00/x", Content: []byte("n")}})
	var conflict *MailStoreConflictError
	if !errors.As(err, &conflict) || !slices.Equal(conflict.Paths, []string{"m/202611/00/x"}) || !errors.Is(err, ErrMailStoreConflict) {
		t.Fatalf("a creation over a standing path: %v", err)
	}
	if file := store.file("i/202611/0"); string(file.content) != "a" || file.version != 1 {
		t.Error("a refused push committed part of itself")
	}
	if strings.Contains(err.Error(), "202611") {
		t.Error("a conflict's error names a path")
	}
}

// The test store streams as the store over evs does: a write from a Source keeps its bytes beside one from Content in
// one push, and ReadBlob gives them back with their version, refused past its bound and where nothing stands.
func TestMailTestStoreStreams(t *testing.T) {
	ctx := context.Background()
	store := newMailTestStore()
	message := evsTestContent("message", 3*1024)
	versions, err := store.Write(ctx, []*mailStoreWrite{{Path: "i/202611/0", Content: []byte("a")}, {Path: "m/202611/00/x", Source: bytes.NewReader(message)}})
	if err != nil || !slices.Equal(versions, []uint64{1, 1}) {
		t.Fatalf("%v, %v", versions, err)
	}
	content, version, err := store.ReadBlob(ctx, "m/202611/00/x", int64(len(message)))
	if err != nil || version != 1 {
		t.Fatalf("read back at %d: %v", version, err)
	}
	defer content.Close()
	if read, err := io.ReadAll(content.Reader()); err != nil || !bytes.Equal(read, message) {
		t.Errorf("read back %d bytes of %d: %v", len(read), len(message), err)
	}
	if _, _, err := store.ReadBlob(ctx, "m/202611/00/x", int64(len(message))-1); !errors.Is(err, ErrMailStoreTooLarge) {
		t.Errorf("past the bound: %v", err)
	}
	if _, _, err := store.ReadBlob(ctx, "m/202611/00/y", int64(len(message))); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("an absent message: %v", err)
	}
}

// A source of size bytes that counts its reads and gives zeros.
type mailStoreTestCountingSource struct {
	size  int64
	reads int
}

func (self *mailStoreTestCountingSource) ReadAt(p []byte, off int64) (int, error) {
	self.reads += 1
	if self.size <= off {
		return 0, io.EOF
	}
	count := copy(p, make([]byte, min(int64(len(p)), self.size-off)))
	if count < len(p) {
		return count, io.EOF
	}
	return count, nil
}

func (self *mailStoreTestCountingSource) Size() int64 {
	return self.size
}

// An i/ segment past the 1 MiB every reader takes, which no writer makes, is refused unread (owner decision 815): a
// read of it is ErrMailStoreTooLarge, and the read's buffer, told the size evs reconstructed, refuses it without a
// byte copied, where one at the bound is read into a buffer of its own size.
func TestMailStoreRefusesASegmentPastOneMiBUnread(t *testing.T) {
	past := &mailStoreTestCountingSource{size: MailIndexSegmentMaxByteCount + 1}
	buffer := &mailBoundedBuffer{maxByteCount: mailIndexSegmentReadMaxByteCount}
	if read, err := buffer.ReadFrom(NewBlobReader(past)); !errors.Is(err, ErrMailStoreTooLarge) || read != 0 || past.reads != 0 || buffer.buffer.Cap() != 0 {
		t.Errorf("a source past the bound: %d bytes in %d reads, %v", read, past.reads, err)
	}
	at := &mailStoreTestCountingSource{size: MailIndexSegmentMaxByteCount}
	buffer = &mailBoundedBuffer{maxByteCount: mailIndexSegmentReadMaxByteCount}
	if read, err := buffer.ReadFrom(NewBlobReader(at)); err != nil || read != MailIndexSegmentMaxByteCount || MailIndexSegmentMaxByteCount+64*1024 < buffer.buffer.Cap() {
		t.Errorf("a source at the bound: %d bytes into %d, %v", read, buffer.buffer.Cap(), err)
	}

	writer := newEvsTestWriter(t)
	writer.seed(t)
	whole := evsTestContent("segment", MailIndexSegmentMaxByteCount)
	if _, err := writer.write(t, "i/202611/0", whole); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.write(t, "i/202611/1", append(bytes.Clone(whole), 'x')); err != nil {
		t.Fatal(err)
	}
	store := newMailEvsStore(writer.repo, nil, nil)
	ctx := context.Background()
	if content, _, err := store.Read(ctx, "i/202611/0", mailIndexSegmentReadMaxByteCount); err != nil || !bytes.Equal(content, whole) {
		t.Errorf("a segment of 1 MiB: %d bytes, %v", len(content), err)
	}
	if content, _, err := store.Read(ctx, "i/202611/1", mailIndexSegmentReadMaxByteCount); !errors.Is(err, ErrMailStoreTooLarge) || content != nil {
		t.Errorf("a segment past 1 MiB: %d bytes, %v", len(content), err)
	}
}

// mailEvsStore answers the versions of more paths than one round reads as Read answers each, an updated one's too, and
// leaves out what is no file.
func TestMailEvsStoreHeadVersionsAreItsReads(t *testing.T) {
	writer := newEvsTestWriter(t)
	store := newMailEvsStore(writer.repo, nil, nil)
	ctx := context.Background()
	paths := []string{}
	writes := []*mailStoreWrite{}
	for index := range DefaultEvsFormatSettings().ReadMaxPathCount + 2 {
		path := fmt.Sprintf("m/202611/00/%d", index)
		paths = append(paths, path)
		writes = append(writes, &mailStoreWrite{Path: path, Content: []byte(path)})
	}
	writer.server.know(paths...)
	written, err := store.Write(ctx, writes)
	if err != nil {
		t.Fatal(err)
	}
	last := len(paths) - 1
	if _, err := store.Write(ctx, []*mailStoreWrite{{Path: paths[last], Content: []byte("again"), IfVersion: written[last]}}); err != nil {
		t.Fatal(err)
	}
	versions, err := store.headVersions(ctx, append(slices.Clone(paths), "m/202611/00", "m/202611/00/absent"))
	if err != nil || len(versions) != len(paths) {
		t.Fatalf("the versions of %d of %d files: %v", len(versions), len(paths), err)
	}
	for _, path := range []string{paths[0], paths[last]} {
		if _, version, err := store.Read(ctx, path, 64); err != nil || versions[path] != version {
			t.Errorf("%s is at version %d and reads at %d: %v", path, versions[path], version, err)
		}
	}
	if versions[paths[last]] == written[last] {
		t.Error("an updated file kept its version")
	}
}

// A mailStore that runs beforeWrite once, at the start of its next write: a racing write landed between a writer's
// read and its write.
type mailTestRacingStore struct {
	mailStore
	stateLock   sync.Mutex
	beforeWrite func()
}

func (self *mailTestRacingStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	hook := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		hook := self.beforeWrite
		self.beforeWrite = nil
		return hook
	}()
	if hook != nil {
		hook()
	}
	return self.mailStore.Write(ctx, writes)
}

// mailEvsStore reads what EvsRepo wrote, verified, with its version, lists a directory and holds a read to its
// bound. Its write is evs's path CAS from the writer's read: a creation only of an absent path, an update only on the
// version read, a conflict naming the store's own paths and committing nothing of the push.
func TestMailEvsStoreReadsAndWritesByPathCas(t *testing.T) {
	writer := newEvsTestWriter(t)
	first := mailSegmentAppend(nil, []byte{0x0a, 0x01, 0x01})
	if _, err := writer.write(t, "i/202611/0", first); err != nil {
		t.Fatal(err)
	}
	second := mailSegmentAppend(first, []byte{0x0a, 0x01, 0x02})
	if _, err := writer.write(t, "i/202611/0", second); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.write(t, "i/202611/1", first); err != nil {
		t.Fatal(err)
	}
	device := writer.otherWriter(t, "mail store device")
	store := newMailEvsStore(device.repo, nil, nil)
	ctx := context.Background()

	content, version, err := store.Read(ctx, "i/202611/0", mailIndexSegmentReadMaxByteCount)
	if err != nil || !bytes.Equal(content, second) {
		t.Fatalf("read back %x, %v", content, err)
	}
	if version != writer.entry(t, "i/202611/0").GetVersion() || version < 2 {
		t.Errorf("version %d", version)
	}
	names, err := store.List(ctx, "i/202611")
	if slices.Sort(names); err != nil || !slices.Equal(names, []string{"0", "1"}) {
		t.Errorf("listed %v, %v", names, err)
	}
	if _, _, err := store.Read(ctx, "i/202611/0", len(second)-1); !errors.Is(err, ErrMailStoreTooLarge) {
		t.Errorf("past the bound: %v", err)
	}
	if _, _, err := store.Read(ctx, "i/202611/9", mailIndexSegmentReadMaxByteCount); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("an absent segment: %v", err)
	}

	// a creation of an absent path, and an update on the version read, in one push
	writer.server.know("i/202611/2", "m/202611/00/x")
	third := mailSegmentAppend(second, []byte{0x0a, 0x01, 0x03})
	versions, err := store.Write(ctx, []*mailStoreWrite{{Path: "i/202611/2", Content: first}, {Path: "i/202611/0", Content: third, IfVersion: version}})
	if err != nil || len(versions) != 2 || versions[1] != version+1 {
		t.Fatalf("a write: %v, %v", versions, err)
	}
	if content, readVersion, err := store.Read(ctx, "i/202611/2", mailIndexSegmentReadMaxByteCount); err != nil || !bytes.Equal(content, first) || readVersion != versions[0] {
		t.Errorf("the created segment: %x at %d, %v", content, readVersion, err)
	}
	if content, readVersion, err := store.Read(ctx, "i/202611/0", mailIndexSegmentReadMaxByteCount); err != nil || !bytes.Equal(content, third) || readVersion != versions[1] {
		t.Errorf("the updated segment: %x at %d, %v", content, readVersion, err)
	}

	// a creation over a standing path and an update on a version since replaced conflict, naming their paths, and
	// the push's third path is not created
	posted, uploads := writer.server.sentCounts()
	_, err = store.Write(ctx, []*mailStoreWrite{
		{Path: "m/202611/00/x", Content: []byte("message")},
		{Path: "i/202611/2", Content: second},
		{Path: "i/202611/0", Content: second, IfVersion: version},
	})
	var conflict *MailStoreConflictError
	if !errors.As(err, &conflict) || !slices.Equal(conflict.Paths, []string{"i/202611/2", "i/202611/0"}) || !errors.Is(err, ErrMailStoreConflict) {
		t.Fatalf("a stale write: %v", err)
	}
	if strings.Contains(err.Error(), "202611") {
		t.Error("a conflict's error names a path")
	}
	if nowPosted, nowUploads := writer.server.sentCounts(); nowPosted != posted || nowUploads != uploads {
		t.Error("a refused write sent something")
	}
	if _, _, err := store.Read(ctx, "m/202611/00/x", 64); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("a refused push committed part of itself: %v", err)
	}
	if content, _, err := store.Read(ctx, "i/202611/0", mailIndexSegmentReadMaxByteCount); err != nil || !bytes.Equal(content, third) {
		t.Errorf("a refused push changed a segment: %x, %v", content, err)
	}
}

// Two devices' writers racing one i/ segment keep both entries (§15.7's "a racing i/ write gets a path 409 and
// re-reads"): the other's append lands between this writer's read and its write, at the segment's creation and then
// on a standing segment, and then between its plan and its push, where evs's own 5g refuses it; each time the writer
// gets a conflict on its segment, reads again and appends to what the other committed.
func TestMailEvsStoreRacingAppendsKeepBothEntries(t *testing.T) {
	phone := newEvsTestWriter(t)
	laptop := phone.otherWriter(t, "mail laptop")
	phone.server.know("i/202611/0")
	phoneStore := &mailTestRacingStore{mailStore: newMailEvsStore(phone.repo, nil, nil)}
	phoneWriter := NewMailIndexWriter(phoneStore, DefaultMailStoreSettings())
	laptopWriter := NewMailIndexWriter(newMailEvsStore(laptop.repo, nil, nil), DefaultMailStoreSettings())
	ctx := context.Background()
	day := testMailDayMillis(202611, 5)
	race := func(n uint64) func() {
		return func() {
			if _, err := laptopWriter.Append(ctx, testMailIndexEntry(n, day)); err != nil {
				t.Errorf("the racing append of %d: %v", n, err)
			}
		}
	}

	// both read no segment and create the month's first: the phone's creation meets the laptop's
	phoneStore.beforeWrite = race(2)
	appended, err := phoneWriter.Append(ctx, testMailIndexEntry(1, day))
	if err != nil || appended.Path != "i/202611/0" || appended.Present {
		t.Fatalf("an append racing the segment's creation: %+v %v", appended, err)
	}
	// both read the same standing version
	phoneStore.beforeWrite = race(4)
	if _, err := phoneWriter.Append(ctx, testMailIndexEntry(3, day)); err != nil {
		t.Fatalf("an append racing an append: %v", err)
	}
	// the laptop commits after the phone's plan read the segment and before its push arrives
	phone.server.raceNextPush(race(6))
	appended, err = phoneWriter.Append(ctx, testMailIndexEntry(5, day))
	if err != nil {
		t.Fatalf("an append racing a commit: %v", err)
	}

	segment, version, err := newMailEvsStore(laptop.repo, nil, nil).Read(ctx, "i/202611/0", mailIndexSegmentReadMaxByteCount)
	if err != nil || version != appended.Version {
		t.Fatalf("the segment at %d, the last append's %d: %v", version, appended.Version, err)
	}
	want := []Id{testMailId(2), testMailId(1), testMailId(4), testMailId(3), testMailId(6), testMailId(5)}
	if ids := testMailSegmentIds(t, segment); !slices.Equal(ids, want) {
		t.Errorf("the segment holds %d entries %v, not both writers' six", len(ids), ids)
	}
	if names, err := phoneStore.List(ctx, "i/202611"); err != nil || !slices.Equal(names, []string{"0"}) {
		t.Errorf("the month's segments: %v %v", names, err)
	}
}

// A creation racing another device's creation of its directory lands beside it, both files standing: evs refuses the
// directory's second creation alone, and Write plans the write again on the directory that now stands (evs_write.go).
// A 409 that still names a parent directory alone, to the push and to Write's plan made again, is no conflict on a
// path the writer read: the store plans the write again, still create-only. With no retry left the store gives evs's
// answer back, which is not ErrMailStoreConflict, since no path of the write moved.
func TestMailEvsStorePlansAgainOverARacedDirectory(t *testing.T) {
	phone := newEvsTestWriter(t)
	phone.seed(t)
	laptop := phone.otherWriter(t, "mail laptop")
	phone.server.know("m/202611/00/a", "m/202611/00/b", "m/202611/01/a", "m/202611/01/b")
	ctx := context.Background()
	laptopStore := newMailEvsStore(laptop.repo, nil, nil)
	race := func(path string) func() {
		return func() {
			if _, err := laptopStore.Write(ctx, []*mailStoreWrite{{Path: path, Content: []byte("theirs")}}); err != nil {
				t.Errorf("the racing creation: %v", err)
			}
		}
	}

	phone.server.raceNextPush(race("m/202611/00/b"))
	phoneStore := newMailEvsStore(phone.repo, nil, nil)
	if _, err := phoneStore.Write(ctx, []*mailStoreWrite{{Path: "m/202611/00/a", Content: []byte("mine")}}); err != nil {
		t.Fatalf("a creation beside a racing one: %v", err)
	}
	for path, want := range map[string]string{"m/202611/00/a": "mine", "m/202611/00/b": "theirs"} {
		if content, _, err := phoneStore.Read(ctx, path, 64); err != nil || string(content) != want {
			t.Errorf("%s reads %q %v", path, content, err)
		}
	}

	// evs naming the parent alone to the push and to Write's plan made again
	refuseParent := func() {
		parent := phone.world.tokens("m/202611/01")
		for range 2 {
			phone.server.pushRefusals = append(phone.server.pushRefusals, &evsTestRefusal{status: 409, reply: &protocol.EvsRefusalReply{
				Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{parent.Proto()},
			}})
		}
	}
	refuseParent()
	if _, err := phoneStore.Write(ctx, []*mailStoreWrite{{Path: "m/202611/01/a", Content: []byte("mine")}}); err != nil {
		t.Fatalf("a creation evs refused on its parent alone: %v", err)
	}
	if content, _, err := phoneStore.Read(ctx, "m/202611/01/a", 64); err != nil || string(content) != "mine" {
		t.Errorf("m/202611/01/a reads %q %v", content, err)
	}

	settings := DefaultMailStoreSettings()
	settings.DirectoryRetryCount = 0
	refuseParent()
	_, err := newMailEvsStore(phone.repo, nil, settings).Write(ctx, []*mailStoreWrite{{Path: "m/202611/01/b", Content: []byte("mine")}})
	if errors.Is(err, ErrMailStoreConflict) || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT) {
		t.Fatalf("a parent's conflict with no retry left: %v", err)
	}
	if _, _, err := phoneStore.Read(ctx, "m/202611/01/b", 64); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("the refused creation: %v", err)
	}
}

// A message streams through the store over evs (R-EVS-14, owner decision 815). A write from a Source lands in one push
// beside a write from bytes, and one evs refused on a parent directory alone is planned again from the same Source.
// ReadBlob gives back the version Read gives, verified, in a blob that holds what passes its read's budget in the
// sealed store until it is closed, and refuses as Read refuses, past its bound or where nothing stands, with no blob
// left.
func TestMailEvsStoreStreamsAMessage(t *testing.T) {
	phone := newEvsTestWriter(t)
	phone.seed(t)
	phone.server.know("i/202611/0", "m/202611/00/a", "m/202611/01/a")
	// past a 64 KiB budget a blob goes to the sealed store, as a 50 MiB message's does past 1 MiB
	phone.test.client.settings.DeltaBaseMemoryByteCount = 64 * 1024
	sealed := phone.test.client.args.Store
	blobFileCount := func() int {
		entries, err := blobStoreOf(sealed).List(blobDirectory)
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	store := newMailEvsStore(phone.repo, nil, nil)
	ctx := context.Background()
	message := evsTestContent("message", 300*1024)
	source := io.NewSectionReader(bytes.NewReader(message), 0, int64(len(message)))
	segment := mailSegmentAppend(nil, []byte{0x0a, 0x01, 0x01})
	versions, err := store.Write(ctx, []*mailStoreWrite{{Path: "i/202611/0", Content: segment}, {Path: "m/202611/00/a", Source: source}})
	if err != nil || len(versions) != 2 {
		t.Fatalf("a write from a source: %v, %v", versions, err)
	}
	if content, version, err := store.Read(ctx, "i/202611/0", mailIndexSegmentReadMaxByteCount); err != nil || !bytes.Equal(content, segment) || version != versions[0] {
		t.Errorf("the segment of the push: %x at %d, %v", content, version, err)
	}

	before := blobFileCount()
	content, version, err := store.ReadBlob(ctx, "m/202611/00/a", int64(len(message)))
	if err != nil || version != versions[1] {
		t.Fatalf("read back at %d, written at %d: %v", version, versions[1], err)
	}
	if blobFileCount() <= before {
		t.Error("a 300 KiB read held whole in memory past its 64 KiB budget")
	}
	if read, err := io.ReadAll(content.Reader()); err != nil || content.Size() != int64(len(message)) || !bytes.Equal(read, message) {
		t.Errorf("read back %d bytes of %d: %v", len(read), len(message), err)
	}
	content.Close()
	if _, _, err := store.ReadBlob(ctx, "m/202611/00/a", int64(len(message))-1); !errors.Is(err, ErrMailStoreTooLarge) {
		t.Errorf("past the bound: %v", err)
	}
	if _, _, err := store.ReadBlob(ctx, "m/202611/00/b", int64(len(message))); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("an absent message: %v", err)
	}
	if left := blobFileCount() - before; left != 0 {
		t.Errorf("closed and refused reads left %d blob files", left)
	}

	// evs naming the parent alone to the push and to Write's plan made again: the store plans the write again, and
	// each plan reads the same source from its start
	parent := phone.world.tokens("m/202611/01")
	for range 2 {
		phone.server.pushRefusals = append(phone.server.pushRefusals, &evsTestRefusal{status: 409, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{parent.Proto()},
		}})
	}
	if _, err := store.Write(ctx, []*mailStoreWrite{{Path: "m/202611/01/a", Source: source}}); err != nil {
		t.Fatalf("a write from a source planned again: %v", err)
	}
	phone.server.stateLock.Lock()
	unmet := len(phone.server.pushRefusals)
	phone.server.stateLock.Unlock()
	if unmet != 0 {
		t.Errorf("%d of evs's refusals were never met: the write was not planned again", unmet)
	}
	if content, _, err := store.Read(ctx, "m/202611/01/a", len(message)); err != nil || !bytes.Equal(content, message) {
		t.Errorf("the write planned again read back %d bytes: %v", len(content), err)
	}
}
