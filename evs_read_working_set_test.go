//go:build !js && !ios_extension

// The memory use of decryption on the read path (owner decision 814; R-EVS-14; §11.15's evs working set row: at most
// 4 MiB in the iOS app process, never a whole file, segment or delta base over 1 MiB in RAM): ReadHead, and
// ReadVersion, reconstructing a file from evs's reply into a SHA-256, never a buffer, on a sealed store on disk, each
// read's heap growth held under evsTestWorkingSetByteCount, as the probe samples it in a stopped-world child
// (evs_heap_probe_test.go), and its allocation per MiB read logged. Three files: 4 MiB chunk records past 32 MiB, where
// holding the file whole would show eight times over; one record just under 8 MiB, the largest a file is before it is
// chunks; and a checkpoint of several MiB under a chain of diffs that carry as much as the checkpoint rules allow, each
// applied against its spilled base. ReadVersion reads the chain by its number.
//
// evs is the stand-in (evs_world_test.go), its replies rendered by a warm-up read before the measured one and served
// from there (evsReadWorkingSetReplies): the stand-in's own transport holds each reply whole in a recorder, which
// would be the harness's memory and not the reader's.
//
// And a piece the bound leans on: the reply's frames lend each object's body from the one buffer they are read into;
// the blobs that hold a read's objects and results have their own tests (blob_test.go, blob_working_set_test.go). Not
// on js, which has no disk store and no child process for the probe.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// evs's reply to each request a test's reads make, rendered once by the stand-in's handler and kept, as evs keeps
// what it serves, then streamed from its bytes with nothing allocated: the baseline holds them as it holds the
// world's segments. A request with no reply kept while rendering is off, as it is during a measured read, is an
// error, since rendering it would count against the read.
type evsReadWorkingSetReplies struct {
	t       *testing.T
	handler http.Handler

	stateLock sync.Mutex
	replies   map[string]*httptest.ResponseRecorder
	rendering bool
}

// Replies of handler, rendering on.
func newEvsReadWorkingSetReplies(t *testing.T, handler http.Handler) *evsReadWorkingSetReplies {
	return &evsReadWorkingSetReplies{t: t, handler: handler, replies: map[string]*httptest.ResponseRecorder{}, rendering: true}
}

// Whether a request with no reply kept is rendered: on for a warm-up read, off for a measured one.
func (self *evsReadWorkingSetReplies) render(rendering bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rendering = rendering
}

// The reply kept for the same method, url and body.
func (self *evsReadWorkingSetReplies) RoundTrip(request *http.Request) (*http.Response, error) {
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
		reply = httptest.NewRecorder()
		self.handler.ServeHTTP(reply, request)
		self.stateLock.Lock()
		self.replies[key] = reply
		self.stateLock.Unlock()
	}
	return &http.Response{
		Status: http.StatusText(reply.Code), StatusCode: reply.Code, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: reply.Header().Clone(), Body: io.NopCloser(bytes.NewReader(reply.Body.Bytes())),
		ContentLength: int64(reply.Body.Len()), Request: request,
	}, nil
}

// A sealed store on disk, as an app's is, so what a reader spills leaves the heap; newEvsTestStore's keeps its files
// in a map.
func evsReadWorkingSetDiskStore(t *testing.T) SidecarStore {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return evsReadWorkingSetStoreOn(t, backend)
}

// evsReadWorkingSetDiskStore with no flush of the drive, for a test that writes many small records. A flush decides
// what a power cut leaves, not what the heap holds, and each write asks for two: on a drive that takes 15 ms for one, a
// log of 65,536 entries waits half an hour for them.
func evsReadWorkingSetUnflushedStore(t *testing.T) SidecarStore {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return evsReadWorkingSetStoreOn(t, &evsTestUnflushedBackend{SidecarStoreBackend: backend})
}

// A backend whose files and directories are written and swapped in as the one below does, and never flushed.
type evsTestUnflushedBackend struct {
	SidecarStoreBackend
}

// A file that is never flushed.
func (self *evsTestUnflushedBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &evsTestUnflushedFile{SidecarStoreBackendFile: file}, nil
}

// Nothing: the test reads no disk after a loss of power.
func (self *evsTestUnflushedBackend) SyncDirectory(path string) error {
	return nil
}

// A file whose Sync does nothing: the test reads what was written, never after a power loss.
type evsTestUnflushedFile struct {
	SidecarStoreBackendFile
}

// Nothing, for the same reason.
func (self *evsTestUnflushedFile) Sync() error {
	return nil
}

// The evs store of an enrolled device whose files are on backend.
func evsReadWorkingSetStoreOn(t *testing.T, backend SidecarStoreBackend) SidecarStore {
	t.Helper()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return storeOf(t, instance, testNetworkId, evsComponentName)
}

// A reader of the world as world.reader makes one, on store, calling evs through replies: every reader it makes
// asks the same requests for the same reads.
func evsReadWorkingSetReader(t *testing.T, world *evsTestWorld, replies *evsReadWorkingSetReplies, store SidecarStore) *evsTestClient {
	t.Helper()
	test := newEvsTestClient(t, world, store)
	test.client.http.transport = wrapSidecarApiTransport(replies)
	test.client.args.Gkm = world.gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("reader"), ClientId: evsTestId("reader client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	return test
}

// One file the test reads: its path, the content build pushed there, and whether ReadVersion reads it by its number
// after ReadHead does.
type evsReadWorkingSetFile struct {
	name     string
	path     string
	byNumber bool
	build    func(t *testing.T, world *evsTestWorld, path string) []byte
}

// The files the test reads.
func evsReadWorkingSetFiles() []*evsReadWorkingSetFile {
	return []*evsReadWorkingSetFile{
		{name: "chunks past 32 MiB", path: "chunks.bin", build: func(t *testing.T, world *evsTestWorld, path string) []byte {
			// 4 MiB chunk records, one a segment as a writer packs them (EvsSegmentMaxByteCount), the last short
			content := evsReadWorkingSetContent("chunks", 32*1024*1024+100*1000)
			fileId := NewEvsSlotId()
			keys := evsTestKeys(t, world.repoId, 1)
			chain := []*protocol.EvsLocator{}
			for _, chunk := range evsChunkBounds(int64(len(content))) {
				body := content[chunk.Offset : chunk.Offset+chunk.Length]
				chain = append(chain, world.segmentRecord(keys, fileId, evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHUNK, 1, body), body))
			}
			world.pushEntry(path, func(pushId Id, baseVersion uint64, version uint64) []byte {
				return world.chainEntry(content, fileId, chain, pushId, baseVersion, version)
			})
			return content
		}},
		{name: "one record just under 8 MiB", path: "record.bin", build: func(t *testing.T, world *evsTestWorld, path string) []byte {
			// the largest file that is still one checkpoint beside its segment's header and key block
			byteCount := EvsChunkThresholdByteCount
			for EvsChunked(uint64(byteCount)) {
				byteCount -= 1
			}
			content := evsReadWorkingSetContent("record", byteCount)
			world.push(&evsTestChange{path: path, content: content, segment: true})
			return content
		}},
		{name: "a checkpoint under a chain of diffs", path: "chain.bin", byNumber: true, build: func(t *testing.T, world *evsTestWorld, path string) []byte {
			// each diff rewrites 700 KiB and inserts 1000 bytes, so the four come to just under half the file, as much
			// as checkpoint rule (2) lets a chain carry (§11.7), and each is under the 1 MiB a spill holds in memory;
			// each record is in a segment of its own push's
			base := evsReadWorkingSetContent("chain", 6*1024*1024)
			fileId := NewEvsSlotId()
			keys := evsTestKeys(t, world.repoId, 1)
			checkpoint := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT, 1, base)
			chain := []*protocol.EvsLocator{world.segmentRecord(keys, fileId, checkpoint, base)}
			content, recordId := base, checkpoint.RecordId
			diffByteCount := 0
			for edit := range 4 {
				target := bytes.Clone(content)
				copy(target[(2*edit+1)*len(target)/10:], evsReadWorkingSetContent(fmt.Sprint("chain edit ", edit), 700*1024))
				target = slices.Insert(target, (2*edit+2)*len(target)/10, evsReadWorkingSetContent(fmt.Sprint("chain insert ", edit), 1000)...)
				delta := &bytes.Buffer{}
				if err := EvsGitDeltaEncode(bytes.NewReader(content), bytes.NewReader(target), delta, DefaultEvsGitDeltaSettings()); err != nil {
					t.Fatal(err)
				}
				diff := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_DIFF, 1, target)
				diff.BaseRecordId = recordId
				chain = append(chain, world.segmentRecord(keys, fileId, diff, delta.Bytes()))
				content, recordId = target, diff.RecordId
				diffByteCount += delta.Len()
			}
			if len(content)/2 <= diffByteCount {
				t.Fatalf("diffs of %d bytes, which checkpoint rule (2) would not leave on a file of %d", diffByteCount, len(content))
			}
			world.pushEntry(path, func(pushId Id, baseVersion uint64, version uint64) []byte {
				return world.chainEntry(content, fileId, chain, pushId, baseVersion, version)
			})
			return content
		}},
	}
}

// R-EVS-14 on the read path (owner decision 814): a file read through ReadHead, and through ReadVersion, from evs's
// reply into its caller's writer never grows the heap by 4 MiB, whatever the file's size or chain.
func TestEvsReadWorkingSetStaysUnder4MiB(t *testing.T) {
	files := evsReadWorkingSetFiles()
	names := []string{}
	for _, file := range files {
		names = append(names, file.name)
	}
	name, ran := evsHeapProbeCaseInChild(t, names)
	if ran {
		return
	}
	file := files[slices.Index(names, name)]
	world := newEvsTestWorld(t)
	content := file.build(t, world, file.path)
	byteCount, want := len(content), sha256.Sum256(content)
	content = nil
	version, _ := world.head()
	replies := newEvsReadWorkingSetReplies(t, world)
	// ReadHead, then ReadVersion of the same version by its number: one reconstruction (readFile) behind a
	// request of its own
	type readCall struct {
		name string
		read func(repo *EvsRepo, out io.Writer) (*EvsFileInfo, error)
	}
	calls := []*readCall{{name: "ReadHead", read: func(repo *EvsRepo, out io.Writer) (*EvsFileInfo, error) {
		return repo.ReadHead(context.Background(), &EvsReadArgs{Path: file.path}, out)
	}}}
	if file.byNumber {
		calls = append(calls, &readCall{name: "ReadVersion", read: func(repo *EvsRepo, out io.Writer) (*EvsFileInfo, error) {
			return repo.ReadVersion(context.Background(), &EvsReadArgs{Path: file.path, Version: version}, out)
		}})
	}
	// a warm-up reader renders every reply and runs each call once, so that nothing the process sets up once
	// counts against the measured reader, which makes the same requests; it spills to a store in memory, which
	// only saves the warm-up its disk's time
	warm := evsReadWorkingSetReader(t, world, replies, newEvsTestStore(t))
	for _, call := range calls {
		digest := sha256.New()
		if info, err := call.read(warm.client.Repo(world.repoId), digest); err != nil || info.Size != uint64(byteCount) {
			t.Fatalf("%s warming up: %v", call.name, err)
		}
		if !bytes.Equal(digest.Sum(nil), want[:]) {
			t.Fatalf("%s warming up read other bytes", call.name)
		}
	}
	warm.client.Close()
	replies.render(false)
	measured := evsReadWorkingSetReader(t, world, replies, evsReadWorkingSetDiskStore(t))
	stats := &runtime.MemStats{}
	for _, call := range calls {
		digest := sha256.New()
		var err error
		var allocated uint64
		start := time.Now()
		growth := evsHeapGrowthWhile(t, func() {
			runtime.ReadMemStats(stats)
			before := stats.TotalAlloc
			_, err = call.read(measured.client.Repo(world.repoId), digest)
			runtime.ReadMemStats(stats)
			allocated = stats.TotalAlloc - before
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("%s: %v", call.name, err)
		}
		if !bytes.Equal(digest.Sum(nil), want[:]) {
			t.Fatalf("%s read other bytes", call.name)
		}
		t.Logf("%s of %d bytes: the heap grew %d bytes at most; %d bytes allocated, %d a MiB read, in %v",
			call.name, byteCount, growth, allocated, allocated*1024*1024/uint64(byteCount), elapsed.Round(time.Millisecond))
		if evsTestWorkingSetByteCount <= growth {
			t.Errorf("%s of %d bytes grew the heap %d bytes", call.name, byteCount, growth)
		}
	}
	// what was set up before the reads stays live through them, so none of it freed meanwhile hides growth
	runtime.KeepAlive(world)
	runtime.KeepAlive(replies)
	runtime.KeepAlive(warm)
}

// postRead's frames lend each object's body from the one buffer they read every frame into (owner decision 814):
// every frame unmarshals as proto.Unmarshal has it, an object's fields in any order and its last body taken, and a
// body holds only until the next frame is read; a reader that does not ask keeps its own copies.
func TestEvsReadFramesLendObjectBodies(t *testing.T) {
	encode := func(frames ...[]byte) []byte {
		encoded := []byte{}
		for _, frame := range frames {
			encoded = append(binary.BigEndian.AppendUint32(encoded, uint32(len(frame))), frame...)
		}
		return encoded
	}
	marshal := func(frame *protocol.EvsReadFrame) []byte {
		frameBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		return frameBytes
	}
	first, second := evsReadWorkingSetContent("first body", 70*1024), evsReadWorkingSetContent("second body", 70*1024)
	object := func(body []byte, offset uint32) *protocol.EvsReadFrame {
		return &protocol.EvsReadFrame{Object: &protocol.EvsReadObject{
			Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: evsTestBytes("segment", 32), Offset: offset, Body: body,
		}}
	}
	// an object's body before its other fields, and a stale body before the one that stands
	reordered := protowire.AppendTag(nil, 5, protowire.BytesType)
	reordered = protowire.AppendBytes(reordered, []byte("a body proto drops"))
	reordered = protowire.AppendTag(reordered, 5, protowire.BytesType)
	reordered = protowire.AppendBytes(reordered, second)
	reordered = protowire.AppendTag(reordered, 2, protowire.BytesType)
	reordered = protowire.AppendBytes(reordered, evsTestBytes("segment", 32))
	reordered = protowire.AppendTag(reordered, 4, protowire.VarintType)
	reordered = protowire.AppendVarint(reordered, 7)
	reorderedFrame := protowire.AppendBytes(protowire.AppendTag(nil, 6, protowire.BytesType), reordered)
	frames := [][]byte{
		marshal(&protocol.EvsReadFrame{Head: &protocol.EvsHeadSummary{Version: 3, Chain: evsTestBytes("chain", 32)}}),
		marshal(&protocol.EvsReadFrame{Path: &protocol.EvsReadPathReply{TokenPath: [][]byte{evsTestToken("a").Bytes()}}}),
		marshal(object(first, 0)),
		// the same length as the frame before, so read into the same buffer
		marshal(object(second, 0)),
		marshal(&protocol.EvsReadFrame{Object: &protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: evsTestBytes("gone", 32), Missing: true}}),
		reorderedFrame,
		marshal(&protocol.EvsReadFrame{End: true}),
	}
	for _, borrow := range []bool{true, false} {
		reader := NewEvsReadFrames(bytes.NewReader(encode(frames...)))
		reader.borrowBodies = borrow
		var firstBody []byte
		for index, frameBytes := range frames {
			frame, err := reader.Next()
			if err != nil {
				t.Fatalf("frame %d: %v", index, err)
			}
			want := &protocol.EvsReadFrame{}
			if err := proto.Unmarshal(frameBytes, want); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(frame, want) {
				t.Fatalf("lending %t, frame %d: %v, want %v", borrow, index, frame, want)
			}
			if index == 2 {
				firstBody = frame.GetObject().GetBody()
			}
		}
		if _, err := reader.Next(); err != io.EOF {
			t.Fatalf("past the end: %v", err)
		}
		// a lent body held only until the next frame, which took its place
		if want := map[bool][]byte{true: second, false: first}[borrow]; !bytes.Equal(firstBody, want) {
			t.Errorf("lending %t: the first body changed as it should not have", borrow)
		}
	}
	// a frame that does not parse is refused as it was
	reader := NewEvsReadFrames(bytes.NewReader(encode(append(protowire.AppendTag(nil, 6, protowire.BytesType), 0x80))))
	reader.borrowBodies = true
	if _, err := reader.Next(); !errors.Is(err, ErrEvsReplyInvalid) {
		t.Errorf("a cut frame: %v", err)
	}
}
