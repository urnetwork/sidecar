//go:build !js && !ios_extension && !sidecar_http

// WriteAtTip's working set (owner decision 815's item 14: WriteAtTip takes a reader and a size; R-EVS-14, §11.15's
// evs working set row: never a whole file over 1 MiB in RAM, and at most 4 MiB in the iOS app process): a commit of a
// 40 MiB Blob in the sealed store on disk through the bundled git, its oid taken, its blob streamed into the scratch
// repository, the push's records sealed and uploaded and the version read back by Lookup, grows the heap by less than
// evsTestWorkingSetByteCount, where the bytes the API took before held the whole file.
//
// evs is the write tests' stand-in (evsWriteWorkingSetEvs) on a socket, so no reply is held whole in a recorder, each
// segment it takes also kept, for Lookup's read back, in an arena the test makes before it measures
// (evsWriteAtTipSegments): the stand-in's own copy of the file grows the heap by nothing, as evs's is in no device's.
// Not on js, whose sealed store has no files to spill to.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The write stand-in (evsWriteWorkingSetEvs), each segment it takes also copied into arena, which the test allocates
// before it measures, and named in the world's segments, so the world serves it back as any segment of its own and
// keeping it grows the heap by nothing.
type evsWriteAtTipSegments struct {
	*evsWriteWorkingSetEvs
	t *testing.T

	stateLock sync.Mutex
	arena     []byte
	used      int
}

func (self *evsWriteAtTipSegments) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPut || !strings.Contains(request.URL.Path, "/segments/") {
		self.evsWriteWorkingSetEvs.ServeHTTP(writer, request)
		return
	}
	length := int(request.ContentLength)
	self.stateLock.Lock()
	start := self.used
	if length < 0 || len(self.arena)-start < length {
		self.stateLock.Unlock()
		self.t.Errorf("a segment of %d bytes past the arena's %d left", request.ContentLength, len(self.arena)-start)
		writer.WriteHeader(http.StatusInsufficientStorage)
		return
	}
	self.used += length
	self.stateLock.Unlock()
	kept := &evsArenaCopy{into: self.arena[start : start+length : start+length]}
	body := request.Body
	request.Body = struct {
		io.Reader
		io.Closer
	}{Reader: io.TeeReader(body, kept), Closer: body}
	self.evsWriteWorkingSetEvs.ServeHTTP(writer, request)
	segmentId := request.URL.Path[strings.LastIndex(request.URL.Path, "/")+1:]
	puts := self.putsOf(segmentId)
	if len(puts) == 0 || puts[len(puts)-1].status != http.StatusOK || kept.n != length {
		return
	}
	id, err := hex.DecodeString(segmentId)
	if err != nil {
		self.t.Errorf("a segment id %q", segmentId)
		return
	}
	world := self.server.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	world.segments[string(id)] = kept.into
}

// A writer into a slice of fixed length, refusing what does not fit.
type evsArenaCopy struct {
	into []byte
	n    int
}

func (self *evsArenaCopy) Write(p []byte) (int, error) {
	if len(self.into)-self.n < len(p) {
		return 0, io.ErrShortWrite
	}
	self.n += copy(self.into[self.n:], p)
	return len(p), nil
}

// R-EVS-14 for WriteAtTip (owner decision 815's item 14): a 40 MiB Blob in the sealed store on disk, committed at a
// git-mode ref's tip through the bundled git, in 4 MiB chunk records a segment each, never grows the heap by 4 MiB
// while WriteAtTip takes its oid, streams it into the scratch repository, seals and uploads its records and reads the
// version back to find it; and the file reads back as the Blob's bytes.
func TestEvsWriteAtTipWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	writer, evs, store := newEvsWriteWorkingSetWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	const path = "large.bin"
	writer.server.know(path)
	content := newEvsWriteWorkingSetContent("write at tip", 40*1024*1024+4321)
	// the stand-in's segments, at most twice the file with their headers and padding, kept before the measure
	segments := &evsWriteAtTipSegments{evsWriteWorkingSetEvs: evs, t: t, arena: make([]byte, 2*content.Size())}
	server := httptest.NewServer(segments)
	t.Cleanup(server.Close)
	writer.test.client.http.baseUrl = server.URL
	writer.test.client.http.transport = wrapSidecarApiTransport(server.Client().Transport)
	// the file a Blob in the sealed store, none of it in memory
	blob, err := CopyToBlob(store.store, NewBlobBudget(0), content.reader(), content.Size())
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	var result *EvsWriteAtTipResult
	start := time.Now()
	growth := evsHeapGrowthWhile(t, func() {
		result, err = writer.repo.WriteAtTip(context.Background(), &EvsWriteAtTipArgs{
			Path: path, Content: blob, Message: "a large file", AgentLabel: "agent one",
		})
	})
	took := time.Since(start)
	if err != nil {
		t.Fatalf("WriteAtTip of %d bytes: %v", content.Size(), err)
	}
	puts, maxInFlight := evs.taken()
	uploaded := int64(0)
	for _, put := range puts {
		uploaded += put.byteCount
	}
	t.Logf("WriteAtTip of %d bytes, %d segment PUTs of %d bytes, at most %d at once: the heap grew %d bytes at most, in %v",
		content.Size(), len(puts), uploaded, maxInFlight, growth, took.Round(time.Millisecond))
	if result.PathVersion != 1 || result.Version != 1 {
		t.Errorf("committed %+v", result)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("WriteAtTip of %d bytes grew the heap %d bytes", content.Size(), growth)
	}
	digest := sha256.New()
	info, err := writer.repo.ReadHead(context.Background(), &EvsReadArgs{Path: path, Fresh: true}, digest)
	if err != nil || info.Size != uint64(content.Size()) {
		t.Fatalf("reading the file back: %+v, %v", info, err)
	}
	if want := content.sha256(t); [sha256.Size]byte(digest.Sum(nil)) != want {
		t.Errorf("the file reads back as other bytes than the Blob's")
	}
	runtime.KeepAlive(segments)
}
