//go:build !sidecar_http && !js

// Owner decision 815's whole-file reads on T2, against an evsservice.EvsEngine on record_evs_test.go's world (R-EVS-14;
// §11's evs working set row: never a whole file over 1 MiB in RAM), each measured in the probe's stopped-world child
// (EvsTestHeapProbeInChild, evs_heap_probe_test.go). A stream file, which nothing bounds, comes back as the blob its
// read made, so a 64 MiB one leaves the answer holding under 1 MiB, its bytes all there; a card past its 16 KiB, a file
// of a kind the design bounds, 16 MiB of it, is refused by its sealed size before a byte of it is fetched, on a
// desktop's read and a phone's open alike, the heap growing under 1 MiB; and a deposit ref's standing batches are lent
// one at a time, so a visit of 16 of 2 MiB finds the heap holding none whole. Each reader's sealed store is a
// directory on disk, so what it spills leaves the heap.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// §11's evs working set in the iOS app process (§18.4), as evs_heap_probe_test.go holds it.
const smallReadsWorkingSetByteCount = 4 * 1024 * 1024

// A SidecarStore on a directory, unsealed, so what a client spills is on disk and off the heap.
type smallReadsDiskStore struct {
	root string
}

func newSmallReadsDiskStore(t *testing.T) *smallReadsDiskStore {
	return &smallReadsDiskStore{root: t.TempDir()}
}

func (self *smallReadsDiskStore) path(name string) string {
	return filepath.Join(self.root, filepath.FromSlash(name))
}

func (self *smallReadsDiskStore) Open(name string) (io.ReadCloser, error) {
	file, err := os.Open(self.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return file, err
}

func (self *smallReadsDiskStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	path := self.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".partial-*")
	if err != nil {
		return nil, err
	}
	return &smallReadsDiskWriter{file: file, path: path}, nil
}

func (self *smallReadsDiskStore) Remove(name string) error {
	if err := os.Remove(self.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (self *smallReadsDiskStore) List(prefix string) ([]sidecar.SidecarStoreEntry, error) {
	entries := []sidecar.SidecarStoreEntry{}
	err := filepath.WalkDir(self.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".partial-") {
			return nil
		}
		relative, err := filepath.Rel(self.root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		if !strings.HasPrefix(name, prefix) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		entries = append(entries, sidecar.SidecarStoreEntry{Name: name, ByteCount: info.Size()})
		return nil
	})
	slices.SortFunc(entries, func(a sidecar.SidecarStoreEntry, b sidecar.SidecarStoreEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return entries, err
}

func (self *smallReadsDiskStore) Directory(name string, class string) (sidecar.SidecarStore, error) {
	return &smallReadsDiskStore{root: self.path(name)}, nil
}

// A file on its way in: a temporary file renamed into place at Commit.
type smallReadsDiskWriter struct {
	file      *os.File
	path      string
	committed bool
}

func (self *smallReadsDiskWriter) Write(p []byte) (int, error) {
	return self.file.Write(p)
}

func (self *smallReadsDiskWriter) Commit() error {
	if err := self.file.Close(); err != nil {
		return err
	}
	if err := os.Rename(self.file.Name(), self.path); err != nil {
		return err
	}
	self.committed = true
	return nil
}

func (self *smallReadsDiskWriter) Close() error {
	if !self.committed {
		self.file.Close()
		os.Remove(self.file.Name())
	}
	return nil
}

// The heap a collection just marked live, what is reachable with garbage gone: evs_heap_probe_test.go's sample,
// exact in its stopped-world child.
func smallReadsHeapLive() uint64 {
	runtime.GC()
	runtime.GC()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(samples)
	return samples[0].Value.Uint64()
}

// The heap held past baseline, a live reading: what the caller's values hold since.
func smallReadsHeapHeld(baseline uint64) uint64 {
	live := smallReadsHeapLive()
	return live - min(live, baseline)
}

// size bytes of a pattern seeded by seed, made as they are read and never held.
type smallReadsPattern struct {
	seed byte
	at   int64
	size int64
}

func (self *smallReadsPattern) Read(p []byte) (int, error) {
	if self.size <= self.at {
		return 0, io.EOF
	}
	count := int(min(int64(len(p)), self.size-self.at))
	for i := range count {
		at := self.at + int64(i)
		p[i] = byte(at) ^ byte(at>>13) ^ self.seed
	}
	self.at += int64(count)
	return count, nil
}

// The SHA-256 of size bytes of seed's pattern.
func smallReadsPatternSha256(seed byte, size int64) []byte {
	digest := sha256.New()
	io.Copy(digest, &smallReadsPattern{seed: seed, size: size})
	return digest.Sum(nil)
}

// A 64 MiB stream file, appended from a reader that never holds it, comes back in the read's disk-backed buffer: the
// answer holds under 1 MiB once the read returns, and its content reads back whole and equal from that buffer.
func TestEvsReadStreamsHoldsAStreamFileOnDisk(t *testing.T) {
	if sidecar.EvsTestHeapProbeInChild(t) {
		return
	}
	const fileByteCount = 64 * 1024 * 1024
	ctx := t.Context()
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writerId, readerId := sidecar.NewId(), sidecar.NewId()
	for _, sidecarId := range []sidecar.Id{writerId, readerId} {
		if err := world.Grant(repoId, sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
			t.Fatal(err)
		}
	}
	writer := world.newClient(writerId, newSmallReadsDiskStore(t)).Repo(repoId)
	reader := world.newClient(readerId, newSmallReadsDiskStore(t)).Repo(repoId)
	row, _, _ := recordEvsWorldRow(world)
	path, err := sidecar.RecordStreamPath(1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = writer.AppendStream(ctx, &sidecar.EvsStreamPushArgs{
		RefName: sidecar.RecordStreamRefName(writerId),
		PushId:  sidecar.NewEvsPushId(),
		SlotId:  sidecar.NewEvsSlotId(),
		SlotKeys: func(fek *sidecar.EvsFekKey) ([]*protocol.EvsSlotKey, error) {
			wrapped, err := sidecar.EvsWrapRecordSlotRow(fek, row)
			if err != nil {
				return nil, err
			}
			return []*protocol.EvsSlotKey{{KeyIndex: 0, Generation: fek.Generation(), Wrapped: wrapped}}, nil
		},
		Files:   []*sidecar.EvsStreamFile{{Path: path, Content: &smallReadsPattern{size: fileByteCount}, Size: fileByteCount}},
		AuthPin: world.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	baseline := smallReadsHeapLive()
	answers, err := reader.ReadStreams(ctx, []*sidecar.EvsStreamRead{{RefName: sidecar.RecordStreamRefName(writerId)}})
	if err != nil {
		t.Fatal(err)
	}
	held := smallReadsHeapHeld(baseline)
	if len(answers) != 1 || len(answers[0].Versions) != 1 || len(answers[0].Versions[0].Files) != 1 {
		t.Fatalf("the read answered %+v", answers)
	}
	file := answers[0].Versions[0].Files[0]
	if file.Erased || file.Content == nil || file.Content.Size() != fileByteCount {
		t.Fatalf("the file came back erased %t, of %v", file.Erased, file.Content)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file.Content.Reader()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(digest.Sum(nil), smallReadsPatternSha256(0, fileByteCount)) {
		t.Fatal("the stream file read back as other bytes")
	}
	t.Logf("a stream file of %d bytes read, the answer holding %d bytes of heap", fileByteCount, held)
	if 1024*1024 <= held {
		t.Errorf("the answer holds %d bytes of heap", held)
	}
	for _, answer := range answers {
		answer.Close()
	}
	if _, err := io.ReadAll(file.Content.Reader()); err == nil {
		t.Error("a closed answer's file still reads")
	}
}

// evs's reply to each request a reader makes, rendered once through the world and kept, then given from its bytes, as
// evs_read_working_set_test.go's evsReadWorkingSetReplies gives them: what the in-process evs service holds while it
// streams a reply, a frame buffer an object among it, is the harness's memory and not the reader's, and the kept
// replies sit in the baseline as evs's own copies would. A request with no reply kept while rendering is off, as during
// a measured read, is an error, since rendering it would count against the read.
type directoryEvsKeptReplies struct {
	t     *testing.T
	world *recordEvsWorld

	stateLock sync.Mutex
	replies   map[string]*directoryEvsKeptReply
	rendering bool
}

// One reply as the world gave it.
type directoryEvsKeptReply struct {
	status int
	header http.Header
	body   []byte
}

// The replies of world's evs, rendering on.
func newDirectoryEvsKeptReplies(t *testing.T, world *recordEvsWorld) *directoryEvsKeptReplies {
	return &directoryEvsKeptReplies{t: t, world: world, replies: map[string]*directoryEvsKeptReply{}, rendering: true}
}

// Whether a request with no reply kept is rendered: on for a warm-up read, off for a measured one.
func (self *directoryEvsKeptReplies) render(rendering bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rendering = rendering
}

// The reply kept for the same method, url and body, rendered through the world first while rendering is on.
func (self *directoryEvsKeptReplies) RoundTrip(request *http.Request) (*http.Response, error) {
	body := []byte{}
	if request.Body != nil {
		var err error
		if body, err = io.ReadAll(request.Body); err != nil {
			return nil, err
		}
		request.Body.Close()
	}
	key := request.Method + " " + request.URL.String() + "\n" + string(body)
	self.stateLock.Lock()
	reply, ok := self.replies[key]
	rendering := self.rendering
	self.stateLock.Unlock()
	if !ok {
		if !rendering {
			self.t.Errorf("%s %s rendered during a measured read", request.Method, request.URL.Path)
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		response, err := self.world.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		responseBody, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return nil, err
		}
		reply = &directoryEvsKeptReply{status: response.StatusCode, header: response.Header.Clone(), body: responseBody}
		self.stateLock.Lock()
		self.replies[key] = reply
		self.stateLock.Unlock()
	}
	return &http.Response{
		Status: http.StatusText(reply.status), StatusCode: reply.status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: reply.header.Clone(), Body: io.NopCloser(bytes.NewReader(reply.body)), ContentLength: int64(len(reply.body)),
		Request: request,
	}, nil
}

// A card past its kind's 16 KiB, 16 MiB of it, beside one within it: a desktop's ReadCards gives its version with no
// content, which the copy refuses as past its bound, and a phone's open of the version answers no bytes, each read
// not at all, the heap growing under 1 MiB; the card within its limit reads whole. evs's replies are rendered by a
// warm-up reader and the measured one is served them (directoryEvsKeptReplies), so the in-process evs service's own
// buffers, a 1 MiB frame buffer an object among them, count against the harness and never the reader.
func TestDirectoryEvsCardsReadNoCardPastItsLimit(t *testing.T) {
	if sidecar.EvsTestHeapProbeInChild(t) {
		return
	}
	const cardByteCount = 16 * 1024 * 1024
	ctx := t.Context()
	directory := newDirectoryEvsWorld(t, 2)
	large, small := directory.writers[0], directory.writers[1]
	largePath, smallPath := sidecar.DirectoryCardPath(large), sidecar.DirectoryCardPath(small)
	_, err := directory.binding(t, directory.client(large), nil).PutCard(ctx, directory.directoryId, &sidecar.DirectoryCardWrite{
		PushId: sidecar.NewId(), Path: largePath, Content: bytes.Repeat([]byte{0x5a}, cardByteCount), AuthPin: directory.world.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	directory.put(t, small, smallPath, 0, "a card within its limit")
	// a reader new to the directory, twice: one renders evs's replies and the other reads from them, the two made before
	// either reads, so each asks the same requests, its sealed store a directory on disk
	replies := newDirectoryEvsKeptReplies(t, directory.world)
	readerId := directory.member(t, sidecartest.RecordStreamsScope{Read: true, Write: true})
	newReader := func() *sidecar.DirectoryEvsCards {
		client := directory.world.newClient(readerId, newSmallReadsDiskStore(t), func(args *sidecar.EvsClientArgs) {
			args.Transport = replies
		})
		return directory.binding(t, client, nil)
	}
	warm, reader := newReader(), newReader()
	if _, err := warm.ReadCards(ctx, directory.directoryId, 0); err != nil {
		t.Fatal(err)
	}
	warmPlan, err := warm.PlanCards(ctx, directory.directoryId, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range warmPlan.Files {
		if file.Path == largePath {
			if _, err := warm.ReadPlannedCard(ctx, directory.directoryId, file); err != nil {
				t.Fatal(err)
			}
		}
	}
	replies.render(false)
	var changes *sidecar.DirectoryCardsChanges
	growth := sidecar.EvsTestHeapGrowthWhile(t, func() {
		changes, err = reader.ReadCards(ctx, directory.directoryId, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]*sidecar.DirectoryCardFile{}
	for _, file := range changes.Files {
		read[file.Path] = file
	}
	if file := read[largePath]; file == nil || file.Removed || file.Version == 0 || file.Content != nil {
		t.Fatalf("the card past its limit read as %+v", file)
	}
	if file := read[smallPath]; file == nil || string(file.Content) != "a card within its limit" {
		t.Fatalf("the card within its limit read as %+v", file)
	}
	t.Logf("a %d byte card refused by its sealed size, the heap growing %d bytes", cardByteCount, growth)
	if 1024*1024 <= growth {
		t.Errorf("the read grew the heap %d bytes", growth)
	}
	plan, err := reader.PlanCards(ctx, directory.directoryId, 0)
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(plan.Files, func(file *sidecar.DirectoryCardFile) bool { return file.Path == largePath })
	if index < 0 {
		t.Fatal("the plan holds no card past its limit")
	}
	var body []byte
	growth = sidecar.EvsTestHeapGrowthWhile(t, func() {
		body, err = reader.ReadPlannedCard(ctx, directory.directoryId, plan.Files[index])
	})
	if err != nil || body != nil {
		t.Fatalf("the phone's open of the card past its limit: %d bytes, %v", len(body), err)
	}
	t.Logf("a phone's open of it answered no bytes, the heap growing %d bytes", growth)
	if 1024*1024 <= growth {
		t.Errorf("the open grew the heap %d bytes", growth)
	}
	// what was set up before the reads stays live through them, so none of it freed meanwhile hides growth
	runtime.KeepAlive(replies)
	runtime.KeepAlive(warm)
}

// A deposit ref's 16 standing batches of 2 MiB, read for an ingester: each is lent to its visit in version order, its
// bytes all there, and no visit finds the working set held, where every batch at once is 32 MiB.
func TestRecordEvsStreamsReadsDepositsOneBatchAtATime(t *testing.T) {
	if sidecar.EvsTestHeapProbeInChild(t) {
		return
	}
	const depositCount = 16
	const batchByteCount = 2 * 1024 * 1024
	ctx := t.Context()
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	depositorId, ingesterId := sidecar.NewId(), sidecar.NewId()
	if err := world.Grant(repoId, depositorId, sidecartest.RecordStreamsScope{Deposit: true}); err != nil {
		t.Fatal(err)
	}
	if err := world.Grant(repoId, ingesterId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	depositor := world.For(depositorId)
	for i := range depositCount {
		deposit := &sidecar.RecordStreamDeposit{
			PushId: sidecar.NewEvsPushId(), DepositorSidecarId: depositorId, DepositId: sidecar.Id(sidecar.NewEvsRandomToken()),
			Batch: sidecar.BlobOf(bytes.Repeat([]byte{byte(i)}, batchByteCount)), AuthPin: world.Pin(),
		}
		if _, err := depositor.Deposit(ctx, repoId, deposit); err != nil {
			t.Fatal(err)
		}
	}
	store := newSmallReadsDiskStore(t)
	ingester := world.streamsOn(ingesterId, world.newClient(ingesterId, store), store)
	baseline := smallReadsHeapLive()
	visits := 0
	peak := uint64(0)
	err = ingester.ReadDeposits(ctx, repoId, depositorId, nil, func(deposit *sidecar.RecordStreamDepositVersion) error {
		// the batch, lent: its first and last bytes read where they sit, nothing else of it
		ends := make([]byte, 2)
		if _, err := deposit.Batch.ReadAt(ends[:1], 0); err != nil {
			return err
		}
		if _, err := deposit.Batch.ReadAt(ends[1:], batchByteCount-1); err != nil {
			return err
		}
		if deposit.Batch.Size() != batchByteCount || ends[0] != byte(visits) || ends[1] != byte(visits) {
			return fmt.Errorf("visit %d took a batch of %d bytes", visits, deposit.Batch.Size())
		}
		visits += 1
		peak = max(peak, smallReadsHeapHeld(baseline))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d deposits of %d bytes visited, at most %d bytes of heap held at a visit", visits, batchByteCount, peak)
	if visits != depositCount {
		t.Fatalf("%d deposits visited", visits)
	}
	// every batch held at once is 32 MiB; one is lent from the sealed store, the read's own blobs within its budget
	if smallReadsWorkingSetByteCount <= peak {
		t.Errorf("a visit found %d bytes of heap held", peak)
	}
}
