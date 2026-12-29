//go:build !js && !ios_extension

// The memory use of encryption on the write path (owner decision 814; R-EVS-14; §11's evs working set row: at most
// 4 MiB in the iOS app process, never a whole file, segment or delta base over 1 MiB in RAM): EvsRepo.Write sealing a
// file's records into segments and uploading them, UploadConcurrency at a time, every body streamed through the sealed
// store on disk, its heap growth held under evsTestWorkingSetByteCount. Two files: one record just under 8 MiB, the
// largest a file is before it is chunks, in one segment; and 4 MiB chunk records past 40 MiB, a segment each. A segment
// PUT answered 503 or 401 goes again with the same bytes, its Content-Length exact on the wire and no copy of it in
// memory; a local read failure mid-upload, a spill that fails its seal or a source not its length, ends the call after
// that one attempt; and a re-seed's segment streams from the mirror the same way.
//
// Each memory test runs again in a child whose collector stops the world (evsHeapProbeInChild), so what is measured is
// what the write holds, not what it churns. evs is the write tests' stand-in (evs_plan_test.go) with its segment PUT
// replaced (evsWriteWorkingSetEvs): each body read into a SHA-256 as it arrives and held to the id its url names, its
// bytes kept nowhere, where the stand-in's world would keep them in memory. Content is drawn from its offsets, never
// held. Not on js, which has no files to spill to and no child to run.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The OS backend with no fsync: a spill's chunk files leave the heap once written, synced or not, and macOS's
// F_FULLFSYNC takes some 20 ms a file, half a minute over a 48 MiB write's 1,500 chunk files.
type evsWriteWorkingSetBackend struct {
	SidecarStoreBackend
}

// Passes the bounded directory count to the same OS backend as a migration on disk.
func (self evsWriteWorkingSetBackend) CountFlatFiles(ctx context.Context, directory string, pageCount int) (int, error) {
	return self.SidecarStoreBackend.(sidecarFlatFileCounter).CountFlatFiles(ctx, directory, pageCount)
}

// A temp file whose Sync does nothing.
func (self evsWriteWorkingSetBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return evsWriteWorkingSetFile{SidecarStoreBackendFile: file}, nil
}

// Nothing to sync.
func (self evsWriteWorkingSetBackend) SyncDirectory(path string) error {
	return nil
}

// A backend file whose Sync does nothing.
type evsWriteWorkingSetFile struct {
	SidecarStoreBackendFile
}

// Nothing to sync.
func (self evsWriteWorkingSetFile) Sync() error {
	return nil
}

// A sealed store on disk: the evs component's of an enrolled test network, so what spills leaves the heap.
type evsWriteWorkingSetStore struct {
	store     SidecarStore
	backend   SidecarStoreBackend
	directory string
}

func newEvsWriteWorkingSetStore(t *testing.T) *evsWriteWorkingSetStore {
	t.Helper()
	directory := t.TempDir()
	osBackend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	backend := evsWriteWorkingSetBackend{SidecarStoreBackend: osBackend}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return &evsWriteWorkingSetStore{store: storeOf(t, instance, testNetworkId, evsComponentName), backend: backend, directory: directory}
}

// Flips one byte halfway through the one sealed file whose name ends with suffix, in place, so it fails its seal there
// and reads as it was up to it.
func (self *evsWriteWorkingSetStore) damage(t *testing.T, suffix string) {
	t.Helper()
	entries, err := self.backend.List("")
	if err != nil {
		t.Fatal(err)
	}
	matches := slices.DeleteFunc(entries, func(entry SidecarStoreEntry) bool { return !strings.HasSuffix(entry.Name, suffix) })
	if len(matches) != 1 {
		t.Fatalf("%d files end with %s", len(matches), suffix)
	}
	file, err := os.OpenFile(filepath.Join(self.directory, filepath.FromSlash(matches[0].Name)), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	at := matches[0].ByteCount / 2
	flipped := [1]byte{}
	if _, err := file.ReadAt(flipped[:], at); err != nil {
		t.Fatal(err)
	}
	flipped[0] ^= 0x5a
	if _, err := file.WriteAt(flipped[:], at); err != nil {
		t.Fatal(err)
	}
}

// Content drawn from its offsets under a label, never held: a source at any offset, as a spill is.
type evsWriteWorkingSetContent struct {
	seed uint64
	size int64
}

func newEvsWriteWorkingSetContent(label string, size int64) *evsWriteWorkingSetContent {
	digest := sha256.Sum256([]byte("evs write working set " + label))
	return &evsWriteWorkingSetContent{seed: binary.BigEndian.Uint64(digest[:8]), size: size}
}

func (self *evsWriteWorkingSetContent) Size() int64 {
	return self.size
}

// Each byte a splitmix64 of its offset and the label's seed.
func (self *evsWriteWorkingSetContent) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || self.size <= off {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), self.size-off))
	for i := range n {
		x := self.seed + uint64(off+int64(i))*0x9e3779b97f4a7c15
		x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
		x = (x ^ (x >> 27)) * 0x94d049bb133111eb
		p[i] = byte(x ^ (x >> 31))
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// The whole content from its first byte.
func (self *evsWriteWorkingSetContent) reader() io.Reader {
	return io.NewSectionReader(self, 0, self.size)
}

// The content's SHA-256, a piece at a time.
func (self *evsWriteWorkingSetContent) sha256(t *testing.T) [sha256.Size]byte {
	t.Helper()
	digest := sha256.New()
	if _, err := io.Copy(digest, self.reader()); err != nil {
		t.Fatal(err)
	}
	return [sha256.Size]byte(digest.Sum(nil))
}

// One segment PUT as the stand-in took it.
type evsWriteWorkingSetPut struct {
	segmentId string
	target    string
	// what the request's Content-Length said and whether it came in chunks; what its body held, and its SHA-256
	contentLength int64
	chunked       bool
	byteCount     int64
	sha256        string
	// whether the body could not be read, and the status answered
	cut    bool
	status int
}

// The write tests' stand-in evs (evsTestPushServer), its segment PUT replaced: each body read into a SHA-256 as it
// arrives, held to the id its url names and to its Content-Length, its bytes kept nowhere, and answered with a receipt
// as the stand-in's own is, or 400 when it is not that id. refusals[k] are the answers the k-th segment to arrive gets
// first, in order; a body that cannot be read is answered 503 refusing nothing, which a retry would send again.
type evsWriteWorkingSetEvs struct {
	t      *testing.T
	server *evsTestPushServer

	stateLock sync.Mutex
	puts      []*evsWriteWorkingSetPut
	// segment ids in the order they first arrived
	arrived     []string
	refusals    [][]*evsTestRefusal
	inFlight    int
	maxInFlight int
	// closed as the first segment PUT reaches the handler
	came     chan struct{}
	cameOnce sync.Once
}

func (self *evsWriteWorkingSetEvs) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPut || !strings.Contains(request.URL.Path, "/segments/") {
		self.server.ServeHTTP(writer, request)
		return
	}
	self.cameOnce.Do(func() { close(self.came) })
	self.stateLock.Lock()
	self.inFlight += 1
	self.maxInFlight = max(self.maxInFlight, self.inFlight)
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.inFlight -= 1
	}()
	digest := sha256.New()
	byteCount, err := io.Copy(digest, request.Body)
	put := &evsWriteWorkingSetPut{
		segmentId: request.URL.Path[strings.LastIndex(request.URL.Path, "/")+1:], target: request.URL.RequestURI(),
		contentLength: request.ContentLength, chunked: slices.Contains(request.TransferEncoding, "chunked"),
		byteCount: byteCount, sha256: hex.EncodeToString(digest.Sum(nil)), cut: err != nil,
	}
	var refusal *evsTestRefusal
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.puts = append(self.puts, put)
		if put.cut {
			refusal = &evsTestRefusal{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}}
			return
		}
		arrival := slices.Index(self.arrived, put.segmentId)
		if arrival < 0 {
			arrival = len(self.arrived)
			self.arrived = append(self.arrived, put.segmentId)
		}
		if arrival < len(self.refusals) && 0 < len(self.refusals[arrival]) {
			refusal = self.refusals[arrival][0]
			self.refusals[arrival] = self.refusals[arrival][1:]
		}
	}()
	if refusal == nil && (put.sha256 != put.segmentId || put.contentLength != put.byteCount || put.chunked) {
		// as evs refuses bytes that are not the id they name, which each test holds its PUTs to
		refusal = &evsTestRefusal{status: http.StatusBadRequest, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID}}
	}
	if refusal != nil {
		put.status = refusal.status
		evsTestRefuse(writer, refusal)
		return
	}
	put.status = http.StatusOK
	world := self.server.world
	receipt := &protocol.EvsUploadReceipt{
		RepoId: world.repoId.Bytes(), SegmentId: digest.Sum(nil), PaddedSize: uint64(byteCount), UploadMs: 1767225600000,
		UploaderSidecarId: world.signer.sidecarId.Bytes(), KeyId: 1, Mac: make([]byte, 16),
	}
	reply, _ := proto.Marshal(receipt)
	writer.WriteHeader(http.StatusOK)
	writer.Write(reply)
}

// The PUTs of segmentId, in the order they came.
func (self *evsWriteWorkingSetEvs) putsOf(segmentId string) []*evsWriteWorkingSetPut {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.puts), func(put *evsWriteWorkingSetPut) bool { return put.segmentId != segmentId })
}

// Every PUT so far, and the most that were under way at once.
func (self *evsWriteWorkingSetEvs) taken() ([]*evsWriteWorkingSetPut, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.puts), self.maxInFlight
}

// A writer of the world as newEvsTestWriter makes one, but on a sealed store on disk, calling evs through the stand-in
// whose segment PUTs stream (evsWriteWorkingSetEvs).
func newEvsWriteWorkingSetWriter(t *testing.T) (*evsTestWriter, *evsWriteWorkingSetEvs, *evsWriteWorkingSetStore) {
	t.Helper()
	world := newEvsTestWorld(t)
	server := newEvsTestPushServer(t, world)
	evs := &evsWriteWorkingSetEvs{t: t, server: server, came: make(chan struct{})}
	gkm := newEvsTestWriteGkm()
	store := newEvsWriteWorkingSetStore(t)
	test := newEvsTestClient(t, evs, store.store)
	test.client.args.Gkm = gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	test.client.args.Sign = world.signer.sign
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: world.signer.sidecarId, ClientId: evsTestId("world client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	return &evsTestWriter{world: world, server: server, gkm: gkm, test: test, repo: test.client.Repo(world.repoId)}, evs, store
}

// Moves writer's calls onto a socket: evs served by an httptest server, reached through net/http's own transport, so
// the stand-in sees what goes on the wire, a Content-Length or chunks. Close waits for its handlers.
func (self *evsWriteWorkingSetEvs) overSocket(t *testing.T, writer *evsTestWriter) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(self)
	t.Cleanup(server.Close)
	writer.test.client.http.baseUrl = server.URL
	writer.test.client.http.transport = wrapSidecarApiTransport(server.Client().Transport)
	return server
}

// Writes content to path through EvsRepo.Write, streamed from its offsets, the heap's growth meanwhile measured.
func evsWriteWorkingSetWrite(t *testing.T, writer *evsTestWriter, path string, content *evsWriteWorkingSetContent) (*EvsWriteResult, uint64, time.Duration) {
	t.Helper()
	writer.server.know(path)
	var result *EvsWriteResult
	var err error
	start := time.Now()
	growth := evsHeapGrowthWhile(t, func() {
		result, err = writer.repo.Write(context.Background(), &EvsWriteArgs{Path: path, Content: content.reader(), Size: content.Size()})
	})
	// what was made before the call stays live through it, so nothing it frees hides the call's growth
	runtime.KeepAlive(writer)
	runtime.KeepAlive(content)
	if err != nil {
		t.Fatalf("writing %d bytes: %v", content.Size(), err)
	}
	return result, growth, time.Since(start)
}

// The segments path's committed entry names, each once, in chain order.
func evsWriteWorkingSetSegmentIds(t *testing.T, writer *evsTestWriter, path string) []string {
	t.Helper()
	segmentIds := []string{}
	for _, locator := range writer.entry(t, path).GetChain() {
		if segmentId := hex.EncodeToString(locator.GetId()); !slices.Contains(segmentIds, segmentId) {
			segmentIds = append(segmentIds, segmentId)
		}
	}
	return segmentIds
}

// R-EVS-14 on the write path (owner decision 814): a file written through EvsRepo.Write, its records sealed into
// segments in spills on disk and the segments uploaded UploadConcurrency at a time, never grows the heap by 4 MiB:
// one record just under 8 MiB, in one segment, where reading the record or the segment whole would show twice over;
// and 4 MiB chunks past 40 MiB, a segment each, where four uploads held whole would show eight times over.
func TestEvsWriteWorkingSetStaysUnder4MiB(t *testing.T) {
	// the largest file that is still one checkpoint beside its segment's header and key block
	recordByteCount := int64(EvsChunkThresholdByteCount)
	for EvsChunked(uint64(recordByteCount)) {
		recordByteCount -= 1
	}
	files := []struct {
		name string
		path string
		size int64
	}{
		{name: "one record just under 8 MiB", path: "record.bin", size: recordByteCount},
		{name: "chunks past 40 MiB", path: "chunks.bin", size: 48*1024*1024 + 4321},
	}
	names := []string{}
	for _, file := range files {
		names = append(names, file.name)
	}
	name, ran := evsHeapProbeCaseInChild(t, names)
	if ran {
		return
	}
	file := files[slices.Index(names, name)]
	writer, evs, _ := newEvsWriteWorkingSetWriter(t)
	content := newEvsWriteWorkingSetContent(file.name, file.size)
	result, growth, took := evsWriteWorkingSetWrite(t, writer, file.path, content)
	if result.Version != 1 {
		t.Errorf("committed at %d", result.Version)
	}
	// every segment the entry names went up once, its bytes its id (the stand-in's check)
	segmentIds := evsWriteWorkingSetSegmentIds(t, writer, file.path)
	puts, maxInFlight := evs.taken()
	if len(puts) != len(segmentIds) {
		t.Errorf("%d PUTs for %d segments", len(puts), len(segmentIds))
	}
	uploaded := int64(0)
	for _, segmentId := range segmentIds {
		if segmentPuts := evs.putsOf(segmentId); len(segmentPuts) != 1 || segmentPuts[0].status != http.StatusOK {
			t.Errorf("segment %s: %d PUTs", segmentId[:8], len(segmentPuts))
		} else {
			uploaded += segmentPuts[0].byteCount
		}
	}
	if concurrency := writer.test.client.settings.UploadConcurrency; concurrency < maxInFlight {
		t.Errorf("%d uploads at once, past %d", maxInFlight, concurrency)
	}
	t.Logf("%d bytes in %d segments of %d bytes, at most %d uploads at once: the heap grew %d bytes at most, in %v",
		file.size, len(segmentIds), uploaded, maxInFlight, growth, took)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("writing %d bytes grew the heap %d bytes", file.size, growth)
	}
}

// A segment PUT answered 503, refusing nothing, goes again after ReadRetryWait, and one answered 401 goes again at once
// under a new token: each attempt its segment's same bytes streamed from its spill, its exact Content-Length on the
// wire, never chunked, the same SHA-256 every time, and no copy of the segment in memory, each segment past 4 MiB
// (owner decision 814). The write commits on their receipts.
func TestEvsSegmentUploadRetriesSendTheSameBytes(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	writer, evs, _ := newEvsWriteWorkingSetWriter(t)
	evs.overSocket(t, writer)
	evs.refusals = [][]*evsTestRefusal{
		{{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}}},
		{{status: http.StatusUnauthorized, reply: &protocol.EvsRefusalReply{}}},
	}
	// two 4 MiB chunks and a short one: a segment of the first, and one of the second with the short one
	content := newEvsWriteWorkingSetContent("retried", 9*1024*1024+123)
	result, growth, took := evsWriteWorkingSetWrite(t, writer, "retried.bin", content)
	if result.Version != 1 {
		t.Errorf("committed at %d", result.Version)
	}
	segmentIds := evsWriteWorkingSetSegmentIds(t, writer, "retried.bin")
	evs.stateLock.Lock()
	arrived := slices.Clone(evs.arrived)
	evs.stateLock.Unlock()
	if len(segmentIds) != 2 || len(arrived) != 2 || !slices.Contains(segmentIds, arrived[0]) || !slices.Contains(segmentIds, arrived[1]) {
		t.Fatalf("%d segments named, %d uploaded", len(segmentIds), len(arrived))
	}
	for k, refused := range []int{http.StatusServiceUnavailable, http.StatusUnauthorized} {
		puts := evs.putsOf(arrived[k])
		if len(puts) != 2 || puts[0].status != refused || puts[1].status != http.StatusOK {
			t.Errorf("segment %d: %d PUTs", k, len(puts))
			continue
		}
		for attempt, put := range puts {
			if put.contentLength != put.byteCount || put.chunked || put.sha256 != put.segmentId || put.target != puts[0].target ||
				put.byteCount != puts[0].byteCount || put.byteCount <= 4*1024*1024 {
				t.Errorf("segment %d's attempt %d: %d bytes, Content-Length %d, chunked %t, its id %t, its target %t",
					k, attempt, put.byteCount, put.contentLength, put.chunked, put.sha256 == put.segmentId, put.target == puts[0].target)
			}
		}
	}
	if waits := writer.test.clock.waited(); len(waits) != 1 || waits[0] != writer.test.client.settings.ReadRetryWait {
		t.Errorf("waits %v, not ReadRetryWait once", waits)
	}
	t.Logf("%d bytes in 2 segments, each sent twice: the heap grew %d bytes at most, in %v", content.Size(), growth, took)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the uploads grew the heap %d bytes", growth)
	}
}

// A local read failure mid-upload, a spill whose chunk fails its seal or a source that is not its Content-Length, is
// no answer of evs's and no lost one: the call ends after that one attempt with the source's error, nothing waited and
// nothing sent again, whether net/http fails the request with it (over a socket) or evs answers a cut body 503 (in
// process).
func TestEvsSegmentUploadEndsOnALocalReadFailure(t *testing.T) {
	const byteCount = 2 * 1024 * 1024
	cases := []struct {
		name string
		// what the error says beside errEvsRawBodyUnread
		want  error
		words string
		// uploads a segment of byteCount bytes whose read fails, answering the segment's id and the call's error
		upload func(t *testing.T, writer *evsTestWriter, store *evsWriteWorkingSetStore) (string, error)
	}{
		{name: "a blob that fails its seal", want: ErrSidecarStoreFailed, upload: func(t *testing.T, writer *evsTestWriter, store *evsWriteWorkingSetStore) (string, error) {
			content := newEvsWriteWorkingSetContent("damaged blob", byteCount)
			blob, err := CopyToBlob(store.store, writer.test.client.newBlobBudget(), content.reader(), -1)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { blob.Close() })
			// the 17th of its 32 sealed chunks, past a megabyte already on its way
			store.damage(t, blobChunkName(blob.name, 16))
			segment := &EvsSealedSegment{Id: content.sha256(t), PaddedSize: byteCount, content: blob}
			return hex.EncodeToString(segment.Id[:]), writer.repo.uploadSegment(context.Background(), segment, NewEvsPushId(), "", false)
		}},
		{name: "a source short of its count", words: "short of its", upload: func(t *testing.T, writer *evsTestWriter, store *evsWriteWorkingSetStore) (string, error) {
			content := newEvsWriteWorkingSetContent("short", byteCount-1000)
			return evsWriteWorkingSetPutRaw(writer, &evsRawBody{byteCount: byteCount, open: func() (io.ReadCloser, error) {
				return io.NopCloser(content.reader()), nil
			}})
		}},
		{name: "a source past its count", words: "past its", upload: func(t *testing.T, writer *evsTestWriter, store *evsWriteWorkingSetStore) (string, error) {
			content := newEvsWriteWorkingSetContent("long", byteCount+1000)
			return evsWriteWorkingSetPutRaw(writer, &evsRawBody{byteCount: byteCount, open: func() (io.ReadCloser, error) {
				return io.NopCloser(content.reader()), nil
			}})
		}},
	}
	for _, socket := range []bool{true, false} {
		for _, c := range cases {
			name := c.name + " in process"
			if socket {
				name = c.name + " over a socket"
			}
			writer, evs, store := newEvsWriteWorkingSetWriter(t)
			var server *httptest.Server
			if socket {
				server = evs.overSocket(t, writer)
			}
			segmentId, err := c.upload(t, writer, store)
			if server != nil {
				// where the socket holds the whole body (linux), the call can end before the server has read the
				// request, and Close drops a connection that has sent it none. The handler of a request cut short
				// finishes on its own
				select {
				case <-evs.came:
				case <-time.After(testScaled(30 * time.Second)):
					t.Fatalf("%s: the PUT never came", name)
				}
				server.Close()
			}
			if !errors.Is(err, errEvsRawBodyUnread) || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(fmt.Sprint(err), c.words) {
				t.Errorf("%s: the upload ended %v", name, err)
			}
			if _, ok := EvsErrorOf(err); ok {
				t.Errorf("%s: a local failure read as evs's answer: %v", name, err)
			}
			if puts := evs.putsOf(segmentId); len(puts) != 1 || puts[0].status == http.StatusOK {
				t.Errorf("%s: %d PUTs", name, len(puts))
			}
			if waits := writer.test.clock.waited(); len(waits) != 0 {
				t.Errorf("%s: waits %v", name, waits)
			}
		}
	}
}

// A segment PUT of body under a new push id, as uploadSegment sends one, answering the id its url names and its error.
func evsWriteWorkingSetPutRaw(writer *evsTestWriter, body *evsRawBody) (string, error) {
	client, repoId := writer.test.client, writer.world.repoId
	segmentId := hex.EncodeToString(evsTestBytes("raw segment", sha256.Size))
	call := &evsCall{
		route:   "PUT /evs/v1/repos/{repo_id}/segments/{segment_id}",
		method:  http.MethodPut,
		path:    "/evs/v1/repos/" + evsUrlId(repoId) + "/segments/" + segmentId + "?push=" + evsUrlId(NewEvsPushId()),
		repoId:  repoId,
		role:    evsScopeWrite,
		rawBody: body,
	}
	return segmentId, client.retryRefusingNothing(context.Background(), func() error {
		return client.http.callMessage(context.Background(), call, &protocol.EvsUploadReceipt{})
	})
}

// A re-seed's segment goes from the mirror's seg/ to evs as each attempt reads it, its padded size its count, never
// held (owner decision 814): an 8 MiB segment answered 503 and then taken, each attempt its exact Content-Length and
// the same SHA-256, grows the heap by less than 4 MiB. One the mirror lacks is ErrEvsReseedMirrorPartial with nothing
// sent and no token asked for; and one whose mirror file fails its seal mid-upload ends the call after that attempt.
func TestEvsReseedSegmentStreamsFromTheMirror(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	writer, evs, store := newEvsWriteWorkingSetWriter(t)
	client := writer.test.client
	mirror, err := client.Mirror(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	content := newEvsWriteWorkingSetContent("mirrored segment", EvsSegmentMaxByteCount)
	segmentId := content.sha256(t)
	if err := mirror.Put(EvsMirrorSegmentKey(segmentId[:]), content.reader()); err != nil {
		t.Fatal(err)
	}
	run := &evsReseedRun{repo: writer.repo, store: mirror, result: &EvsReseedResult{}, slotStatements: map[string][]byte{}}
	object := &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: segmentId[:], PaddedSize: uint64(content.Size()), UploadDay: 1}
	pushId := NewEvsPushId()
	evs.refusals = [][]*evsTestRefusal{
		{{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}}},
	}
	growth := evsHeapGrowthWhile(t, func() {
		err = run.sendSegment(context.Background(), object, pushId)
	})
	runtime.KeepAlive(mirror)
	runtime.KeepAlive(content)
	if err != nil {
		t.Fatal(err)
	}
	puts := evs.putsOf(hex.EncodeToString(segmentId[:]))
	if len(puts) != 2 || puts[0].status != http.StatusServiceUnavailable || puts[1].status != http.StatusOK || run.result.SegmentCount != 1 {
		t.Fatalf("%d PUTs, %d segments counted", len(puts), run.result.SegmentCount)
	}
	for attempt, put := range puts {
		if put.contentLength != content.Size() || put.byteCount != content.Size() || put.sha256 != put.segmentId ||
			!strings.Contains(put.target, "push="+evsUrlId(pushId)) {
			t.Errorf("attempt %d: %d bytes, Content-Length %d, its id %t", attempt, put.byteCount, put.contentLength, put.sha256 == put.segmentId)
		}
	}
	t.Logf("an %d-byte segment from the mirror, sent twice: the heap grew %d bytes at most", content.Size(), growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the re-seed's upload grew the heap %d bytes", growth)
	}

	// a segment the mirror lacks: nothing sent, no token asked for
	writer.test.tokens.stateLock.Lock()
	tokens := len(writer.test.tokens.scopes)
	writer.test.tokens.stateLock.Unlock()
	absent := sha256.Sum256([]byte("a segment the mirror lacks"))
	err = run.sendSegment(context.Background(), &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: absent[:], PaddedSize: 4096, UploadDay: 1}, pushId)
	writer.test.tokens.stateLock.Lock()
	tokensAfter := len(writer.test.tokens.scopes)
	writer.test.tokens.stateLock.Unlock()
	if all, _ := evs.taken(); !errors.Is(err, ErrEvsReseedMirrorPartial) || len(all) != 2 || tokensAfter != tokens {
		t.Errorf("a segment the mirror lacks: %v, after %d PUTs and %d tokens", err, len(all)-2, tokensAfter-tokens)
	}

	// a mirror file that fails its seal halfway: one attempt, its error the call's
	store.damage(t, "seg/"+hex.EncodeToString(segmentId[:]))
	waits := len(writer.test.clock.waited())
	err = run.sendSegment(context.Background(), object, pushId)
	if !errors.Is(err, errEvsRawBodyUnread) || !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a mirror file failing its seal: %v", err)
	}
	if puts := evs.putsOf(hex.EncodeToString(segmentId[:])); len(puts) != 3 || puts[2].status == http.StatusOK || len(writer.test.clock.waited()) != waits {
		t.Errorf("%d PUTs of a mirror file failing its seal, after %d waits", len(puts)-2, len(writer.test.clock.waited())-waits)
	}
	if run.result.SegmentCount != 1 {
		t.Errorf("%d segments counted", run.result.SegmentCount)
	}
}
