//go:build !js && !ios_extension

// Export's working set (R-EVS-14; §11's evs working set row, owner decision 814): a git-mode history whose diff
// applies to a base blob of several MiB exports within the iOS app process's 4 MiB of heap, the base streamed from
// the export's repository into a spill rather than read whole; and that stream checks a loose blob as ReadGitObject
// does. The exporter's sealed store is on disk, and evs's replies are the stand-in's, rendered by a warm-up export
// and served from their bytes (evsTestKeptReplies), since the stand-in's own transport holds each reply whole in a
// recorder: the heap shows what export holds, not the stand-ins' work.

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evs's replies to an export, each rendered once by the stand-in's handler and kept, as evs keeps what it serves, then
// served from its bytes: a warm-up export renders them, and the measured one, asking the same requests, is served
// with nothing rendered or copied, so its heap holds what export holds and none of the stand-in's work. A request
// the warm-up did not make, once rendering is off, fails the test.
type evsTestKeptReplies struct {
	t       *testing.T
	handler http.Handler

	stateLock sync.Mutex
	replies   map[string]*httptest.ResponseRecorder
	rendering bool
}

// Replies of handler, rendering on.
func newEvsTestKeptReplies(t *testing.T, handler http.Handler) *evsTestKeptReplies {
	return &evsTestKeptReplies{t: t, handler: handler, replies: map[string]*httptest.ResponseRecorder{}, rendering: true}
}

// Whether a request with no reply kept is rendered: on for the warm-up, off for the measured export.
func (self *evsTestKeptReplies) render(rendering bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rendering = rendering
}

// The reply kept for the same method, url and body.
func (self *evsTestKeptReplies) RoundTrip(request *http.Request) (*http.Response, error) {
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
			self.t.Errorf("%s %s rendered during the measured export", request.Method, request.URL.Path)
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

// A reader of world as world.reader makes one, but calling evs through replies and on a sealed store over files,
// enrolled as enrolledInstance enrolls one on memory, so a spill's sealed chunks leave the heap.
func evsTestDiskReader(t *testing.T, world *evsTestWorld, replies *evsTestKeptReplies, readerId Id) *evsTestClient {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	reader := newEvsTestClient(t, world, storeOf(t, instance, testNetworkId, evsComponentName))
	reader.client.http.transport = wrapSidecarApiTransport(replies)
	reader.client.args.Gkm = world.gkm
	reader.client.args.Config = func() GkmAuthView { return world.config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: readerId, ClientId: evsTestId("reader client")}
	reader.client.args.Identity = func() *SidecarIdentity { return identity }
	return reader
}

// owner decision 814: main's c1 holds a 6 MiB file, under the 8 MiB chunk threshold, so its versions are one record
// with diffs; the next push carries c2a, whose version of it is a history diff on c1's blob, and c2. The export of
// main, measured in a stopped-world child (evsHeapProbeInChild), grows the heap by less than
// evsTestWorkingSetByteCount, the diff's base read from the repository into a spill, and writes c2a's blob, read back
// streamed, with its SHA-256. Before the base streamed, the export held it whole.
func TestEvsExportWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const fileByteCount = 6 * 1024 * 1024
	if EvsChunked(fileByteCount) {
		t.Fatal("the file is chunks, which take no diff")
	}
	ctx := context.Background()
	world := newEvsTestWorld(t)
	email := evsTestId("world client").String() + evsCommitterDomain
	// trees and commits only: each version's oid is hashed as it streams, so no store holds its bytes
	history := &evsTestGitHistory{t: t, store: newEvsTestGitStore(), email: email}
	base := make([]byte, fileByteCount)
	rand.NewChaCha8(sha256.Sum256([]byte("export working set"))).Read(base)
	middle := bytes.Clone(base)
	copy(middle[fileByteCount/2:], "the middle version")
	tip := bytes.Clone(middle)
	copy(tip[fileByteCount-64:], "the tip's version")
	oidOf := func(content []byte) EvsGitOid {
		oid, err := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			t.Fatal(err)
		}
		return oid
	}
	middleOid, middleSha256 := oidOf(middle), sha256.Sum256(middle)
	c1, sealed1 := history.commit(history.tree(map[string]EvsGitOid{"big.bin": oidOf(base)}, nil), email)
	world.pushGitUpdate(&evsTestGitUpdate{
		refName: EvsMainRefName, newTip: &c1, commits: []*protocol.EvsSealedCommit{sealed1},
		changes: []*evsTestChange{{path: "big.bin", content: base, segment: true}},
	})
	c2a, sealed2a := history.commit(history.tree(map[string]EvsGitOid{"big.bin": middleOid}, nil), email, c1)
	c2, sealed2 := history.commit(history.tree(map[string]EvsGitOid{"big.bin": oidOf(tip)}, nil), email, c2a)
	world.pushGitUpdate(&evsTestGitUpdate{
		oldTip: &c1, newTip: &c2, commits: []*protocol.EvsSealedCommit{sealed2a, sealed2},
		history: []*evsTestHistoryBlob{{content: middle, base: base}},
		changes: []*evsTestChange{{path: "big.bin", content: tip, segment: true}},
	})
	// the stand-in keeps its sealed segments; the plaintext goes before the heap's baseline is read
	base, middle, tip = nil, nil, nil

	replies := newEvsTestKeptReplies(t, world)
	// an export of main by a new reader into a new directory, and the heap's growth while it ran when measured
	exportOnce := func(measured bool) (string, uint64) {
		t.Helper()
		reader := evsTestDiskReader(t, world, replies, evsTestId("exporter"))
		dir := filepath.Join(t.TempDir(), "export.git")
		var result *EvsExportResult
		var exportErr error
		export := func() {
			result, exportErr = reader.client.Repo(world.repoId).Export(ctx, &EvsExportArgs{Dir: dir})
		}
		growth := uint64(0)
		if measured {
			growth = evsHeapGrowthWhile(t, export)
		} else {
			export()
		}
		if exportErr != nil {
			t.Fatal(exportErr)
		}
		if len(result.Refs) != 1 || result.Refs[0].Tip != c2 || len(result.Refs[0].Refused) != 0 {
			t.Fatalf("exported %+v", result.Refs)
		}
		if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
			t.Fatalf("alarms %v", alarms)
		}
		return dir, growth
	}
	// the warm-up renders evs's replies, and the measured export is served them
	exportOnce(false)
	replies.render(false)
	dir, growth := exportOnce(true)
	// what was set up before the export stays live through it, so none of it freed meanwhile hides growth
	runtime.KeepAlive(world)
	runtime.KeepAlive(replies)
	digest := sha256.New()
	if size, err := (&evsGitObjectWriter{files: &evsGitDirectoryFiles{dir: dir}, dir: dir}).CopyBlob(ctx, middleOid, digest); err != nil || size != fileByteCount || !bytes.Equal(digest.Sum(nil), middleSha256[:]) {
		t.Fatalf("the history diff's blob: %d bytes, %v", size, err)
	}
	t.Logf("the export's heap grew %d bytes past where it began", growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the export's working set reached %d bytes", growth)
	}
}

// CopyBlob streams a loose blob with the checks ReadGitObject makes of it whole: a blob's content and size; a tree
// refused as no blob and an oid not written as missing; and a loose file that does not inflate, has no header, spells
// its size otherwise, holds more or less than its size, or other content than its oid's, refused by both.
func TestEvsExportCopyBlobChecksAsReadGitObjectDoes(t *testing.T) {
	ctx := context.Background()
	writer, err := newEvsGitObjectWriter(filepath.Join(t.TempDir(), "export.git"))
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("a blob\n")
	oid, err := writer.write(evsGitBlobKind, content)
	if err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	if size, err := writer.CopyBlob(ctx, oid, out); err != nil || size != int64(len(content)) || !bytes.Equal(out.Bytes(), content) {
		t.Fatalf("the blob: %d bytes %q, %v", size, out.Bytes(), err)
	}
	tree, err := writer.writeTree(evsExportState{"a": {names: [][]byte{[]byte("a")}, mode: EvsGitModeFile, oid: oid}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CopyBlob(ctx, tree, io.Discard); !errors.Is(err, ErrEvsGitObjectInvalid) {
		t.Errorf("a tree: %v", err)
	}
	if _, err := writer.CopyBlob(ctx, EvsGitOid{1}, io.Discard); !errors.Is(err, ErrEvsGitObjectMissing) {
		t.Errorf("an oid not written: %v", err)
	}
	deflated := func(raw string) []byte {
		out := &bytes.Buffer{}
		compressor := zlib.NewWriter(out)
		compressor.Write([]byte(raw))
		compressor.Close()
		return out.Bytes()
	}
	hexOid := hex.EncodeToString(oid[:])
	path := filepath.Join(writer.dir, "objects", hexOid[:2], hexOid[2:])
	for label, raw := range map[string][]byte{
		"no zlib":         []byte("blob 7\x00a blob\n"),
		"no header":       deflated("blob 7"),
		"a padded size":   deflated("blob 07\x00a blob\n"),
		"past its size":   deflated("blob 6\x00a blob\n"),
		"short of it":     deflated("blob 8\x00a blob\n"),
		"another content": deflated("blob 7\x00a blab\n"),
	} {
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := writer.ReadGitObject(ctx, oid); !errors.Is(err, ErrEvsExport) {
			t.Errorf("%s: ReadGitObject: %v", label, err)
		}
		if _, err := writer.CopyBlob(ctx, oid, io.Discard); !errors.Is(err, ErrEvsExport) {
			t.Errorf("%s: CopyBlob: %v", label, err)
		}
	}
}
