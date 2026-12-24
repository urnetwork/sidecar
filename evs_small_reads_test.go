//go:build !js

// Owner decision 815's small reads on the stand-in evs (R-EVS-14; §11's evs working set row: never a whole file over
// 1 MiB in RAM). An index file, at most its path's cap by format (D-EVS-48), is refused by its sealed size: Read asks
// evs nothing for one of 16 MiB, the heap growing under 1 MiB; a listing reconstructs none of it and History reads it
// no further than its cap, both within the working set; and the view drops the file as malformed. The stand-in's
// answers reach the client as the stand-in writes them, not held whole first, and the client's sealed store is on
// disk (evsReadWorkingSetDiskStore), so what a read spills leaves the heap. Each test measures in the probe's
// stopped-world child (evs_heap_probe_test.go), which the world's tests in sidecar_test reach through
// EvsTestHeapProbeInChild and EvsTestHeapGrowthWhile.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evsHeapProbeInChild for the world's tests in sidecar_test, which reach no name of this package's tests.
func EvsTestHeapProbeInChild(t *testing.T) bool {
	t.Helper()
	return evsHeapProbeInChild(t)
}

// evsHeapGrowthWhile for the world's tests in sidecar_test.
func EvsTestHeapGrowthWhile(t *testing.T, f func()) uint64 {
	t.Helper()
	return evsHeapGrowthWhile(t, f)
}

// A transport that hands the client the handler's answer as the handler writes it, through a pipe, where
// evsTestTransport's recorder holds a whole answer before the client reads a byte.
type evsSmallReadsTransport struct {
	handler http.Handler
}

// The handler's side of one answer.
type evsSmallReadsAnswer struct {
	header  http.Header
	sent    http.Header
	status  int
	pipe    *io.PipeWriter
	started chan struct{}
	once    sync.Once
}

func (self *evsSmallReadsAnswer) Header() http.Header {
	return self.header
}

func (self *evsSmallReadsAnswer) WriteHeader(status int) {
	self.once.Do(func() {
		self.status, self.sent = status, self.header.Clone()
		close(self.started)
	})
}

func (self *evsSmallReadsAnswer) Write(p []byte) (int, error) {
	self.WriteHeader(http.StatusOK)
	return self.pipe.Write(p)
}

func (self *evsSmallReadsTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	reader, writer := io.Pipe()
	answer := &evsSmallReadsAnswer{header: http.Header{}, pipe: writer, started: make(chan struct{})}
	go func() {
		self.handler.ServeHTTP(answer, request)
		answer.WriteHeader(http.StatusOK)
		writer.Close()
	}()
	<-answer.started
	return &http.Response{StatusCode: answer.status, Header: answer.sent, Body: reader, ContentLength: -1, Request: request}, nil
}

// newEvsTestWriter's stand-in and writer, the writer's sealed store on disk and its answers streamed.
func newEvsSmallReadsWriter(t *testing.T) *evsTestWriter {
	t.Helper()
	world := newEvsTestWorld(t)
	server := newEvsTestPushServer(t, world)
	gkm := newEvsTestWriteGkm()
	test := newEvsTestClient(t, server, evsReadWorkingSetDiskStore(t))
	test.client.args.Transport = &evsSmallReadsTransport{handler: server}
	test.client.http.transport = wrapSidecarApiTransport(test.client.args.Transport)
	test.client.args.Gkm = gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	test.client.args.Sign = world.signer.sign
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: world.signer.sidecarId, ClientId: evsTestId("world client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	return &evsTestWriter{world: world, server: server, gkm: gkm, test: test, repo: test.client.Repo(world.repoId)}
}

// A 16 MiB index settings file, past an index file's 1 MiB: Read refuses it by the size its listing gave, asking evs
// nothing, the heap growing under 1 MiB; a listing names it with no hash, reconstructing none of it, and Settings reads
// it no further than its cap, giving it with no hash and a size past the cap, both within the working set; and the
// view drops it as malformed.
func TestEvsIndexStoreReadsNoFilePastItsCap(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const fileByteCount = 16 * 1024 * 1024
	ctx := context.Background()
	writer := newEvsSmallReadsWriter(t)
	store := newIndexEvsStore(writer.repo, nil, false)
	path := indexNewPaths(false, indexRootNumber).settings()
	writer.server.know(path)
	func() {
		push := &indexPush{signedTimeMs: writer.test.clock.Now().UnixMilli(), files: []*indexPushFile{{path: path, plaintext: evsTestContent("past its cap", fileByteCount)}}}
		if _, err := store.Commit(ctx, push); err != nil {
			t.Fatal(err)
		}
	}()
	maxByteCount := indexPathCap(indexPathSettings, DefaultIndexFormatSettings())
	var listing *indexListing
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		listing, err = store.List(ctx, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a %d byte index file listed by its sealed size, the heap growing %d bytes", fileByteCount, growth)
	var file *indexFileVersion
	for _, listed := range listing.files {
		if listed.path == path {
			file = listed
		}
	}
	if file == nil || file.byteCount != fileByteCount || file.contentSha256 != ([sha256.Size]byte{}) {
		t.Fatalf("the settings listed as %+v", file)
	}
	// the stand-in serves a path's ranges with its entry, which evs serves only when a read names them (§11.9's
	// round 2), so the listing's answer carries the file's bytes into the read's blobs: within the working set
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the listing grew the heap %d bytes", growth)
	}
	growth = evsHeapGrowthWhile(t, func() {
		_, err = store.Read(ctx, file)
	})
	t.Logf("its Read refused unread, the heap growing %d bytes", growth)
	if !errors.Is(err, errIndexPastCap) || !isIndexMalformed(err) {
		t.Fatalf("a read of the file past its cap: %v", err)
	}
	if 1024*1024 <= growth {
		t.Errorf("the read grew the heap %d bytes", growth)
	}
	versions := []*indexFileVersion{}
	growth = evsHeapGrowthWhile(t, func() {
		_, err = store.Settings(ctx, path, 0, func(*indexFileVersion) bool { return true }, func(file *indexFileVersion) (bool, error) {
			versions = append(versions, file)
			return false, nil
		})
	})
	t.Logf("the settings walk read it no further than its cap, the heap growing %d bytes", growth)
	if err != nil || len(versions) != 1 || versions[0].byteCount != maxByteCount+1 || versions[0].contentSha256 != ([sha256.Size]byte{}) {
		t.Fatalf("its settings: %d versions, %v", len(versions), err)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the walk grew the heap %d bytes", growth)
	}
	view := &indexView{store: store, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, settings: DefaultIndexFormatSettings()}
	root := &indexViewRoot{number: indexRootNumber, paths: indexNewPaths(false, indexRootNumber)}
	if err := view.loadSettings(ctx, root, 0, func(*indexFileVersion) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if root.settings != nil || len(view.alarms) != 1 || view.alarms[0].reason != indexViewAlarmMalformed {
		t.Fatalf("the view took settings %v, alarming %d times", root.settings, len(view.alarms))
	}
}
