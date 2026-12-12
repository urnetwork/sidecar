package evsservice

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// A store of objectCount generated objects of objectByteCount each, under one family's prefix, none held: a body is
// a pattern produced as read, sampling the heap as it goes.
type objectsProbeStore struct {
	sidecar.BlobStore
	sidecar.BlobCluster
	prefix          string
	objectCount     int
	objectByteCount int64
	readByteCount   int64
}

func (self *objectsProbeStore) FirstCluster() (sidecar.BlobCluster, error)   { return self, nil }
func (self *objectsProbeStore) SegmentCluster() (sidecar.BlobCluster, error) { return self, nil }
func (self *objectsProbeStore) ClusterId() string                            { return "probe" }

func (self *objectsProbeStore) key(index int) string {
	return self.prefix + strconv.FormatInt(int64(1_000_000+index), 10)
}

func (self *objectsProbeStore) List(ctx context.Context, prefix string, after string, limit int) ([]*sidecar.BlobInfo, bool, error) {
	if prefix != "" && prefix != self.prefix {
		return nil, false, nil
	}
	start := 0
	for start < self.objectCount && self.key(start) <= after {
		start += 1
	}
	end := min(start+limit, self.objectCount)
	page := []*sidecar.BlobInfo{}
	for index := start; index < end; index += 1 {
		page = append(page, &sidecar.BlobInfo{Key: self.key(index), ByteCount: self.objectByteCount})
	}
	return page, end < self.objectCount, nil
}

func (self *objectsProbeStore) Get(ctx context.Context, key string) (*sidecar.BlobObject, error) {
	return &sidecar.BlobObject{BlobInfo: sidecar.BlobInfo{Key: key, ByteCount: self.objectByteCount}, Body: io.NopCloser(&objectsProbeBody{store: self, remaining: self.objectByteCount})}, nil
}

// One generated body.
type objectsProbeBody struct {
	store     *objectsProbeStore
	remaining int64
	readCount int
}

func (self *objectsProbeBody) Read(p []byte) (int, error) {
	if self.remaining <= 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), self.remaining))
	for i := range n {
		p[i] = byte(i)
	}
	self.remaining -= int64(n)
	self.store.readByteCount += int64(n)
	self.readCount += 1
	if self.readCount%64 == 0 {
		heapprobe.Sample()
	}
	return n, nil
}

// The list route's hashes and the store routes' list and object stream through one chunk buffer: 64 MiB of objects,
// sixteen times §11.15's 4 MiB working set, listed, hashed and served, the heap's growth held under the bound.
func TestObjectsListAndStoreObjectStayWithinTheWorkingSet(t *testing.T) {
	repoId := testId("heap repo")
	settings := DefaultEvsSettings()
	settings.ObjectListPageCount = 4
	const objectCount, objectByteCount = 8, 8 * 1024 * 1024
	repoStore := &objectsProbeStore{prefix: "seg/" + sidecar.EvsKeyId(repoId) + "/", objectCount: objectCount, objectByteCount: objectByteCount}
	storeStore := &objectsProbeStore{prefix: "seg/x/", objectCount: objectCount, objectByteCount: objectByteCount}
	heapprobe.Run(t, "migration object list and store export", func() {
		engine := &EvsEngine{settings: settings, blobs: repoStore}
		listed := 0
		familyIndex, after := 0, ""
		for {
			reply, err := engine.listRepoObjects(t.Context(), repoStore, repoId, familyIndex, after)
			if err != nil {
				t.Fatal(err)
			}
			listed += len(reply.GetObjects())
			if reply.GetAfter() == "" {
				break
			}
			if familyIndex, after, _ = parseObjectsAfter(reply.GetAfter()); after == "" {
				t.Fatal("a page's after names no key")
			}
		}
		if listed != objectCount || repoStore.readByteCount != objectCount*objectByteCount {
			t.Fatalf("listed %d, hashed %d bytes", listed, repoStore.readByteCount)
		}

		storeEngine := &EvsEngine{settings: settings, blobs: storeStore}
		if _, err := storeEngine.listStoreObjects(t.Context(), []sidecar.BlobCluster{storeStore}, ""); err != nil {
			t.Fatal(err)
		}
		object, err := storeStore.Get(t.Context(), storeStore.key(0))
		if err != nil {
			t.Fatal(err)
		}
		writer := &discardResponseWriter{header: http.Header{}}
		request := &EvsRequest{engine: storeEngine, Writer: writer, Http: httptest.NewRequest(http.MethodGet, "/", nil)}
		request.ReplyStream(object.ByteCount, object.Body, make([]byte, settings.ObjectStreamChunkByteCount))
		if writer.byteCount != objectByteCount {
			t.Fatalf("served %d bytes", writer.byteCount)
		}
	}, 4*1024*1024)
}

// A response writer that keeps nothing of what it is sent.
type discardResponseWriter struct {
	header    http.Header
	byteCount int64
}

func (self *discardResponseWriter) Header() http.Header { return self.header }
func (self *discardResponseWriter) WriteHeader(int)     {}
func (self *discardResponseWriter) Write(p []byte) (int, error) {
	self.byteCount += int64(len(p))
	return len(p), nil
}
