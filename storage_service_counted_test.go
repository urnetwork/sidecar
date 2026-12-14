//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

// The holder's optional count marker leaves the original status body intact.

package sidecar

import (
	"bytes"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A walk finishing during the status read cannot vouch for the earlier total.
func TestStorageServiceCountedHeaderMatchesBody(t *testing.T) {
	backend := &StorageBackend{byteCount: 7}
	space := &StorageDiskSpace{ByteCount: 8192, FreeByteCount: 4096}
	store := &storageStatusRecountStore{StorageBackend: backend, disk: space}
	settings := DefaultSidecarStorageSettings()
	settings.ReserveByteCount = 1024
	limits := DefaultStorageCapSettings()
	limits.CapByteCount = 80
	limits.ReserveByteCount = settings.ReserveByteCount
	storageCap, err := NewStorageCap(&StorageCapArgs{Store: store, Settings: limits})
	if err != nil {
		t.Fatal(err)
	}
	service := &StorageService{backend: backend, cap: storageCap, settings: settings}
	check := func(peer *StoragePeer, size uint64, counted bool) {
		t.Helper()
		ctx := WithStoragePeer(t.Context(), peer)
		request := httptest.NewRequestWithContext(ctx, http.MethodGet, StorageStatusRoute, nil)
		reply := httptest.NewRecorder()
		service.serveStatus(reply, request)
		response := reply.Result()
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Fatalf("unexpected status response %d, %v", response.StatusCode, response.Header)
		}
		want, err := proto.Marshal(&protocol.EvsStoreStatus{
			StoreByteCount:    size,
			CapByteCount:      uint64(limits.CapByteCount),
			DiskByteCount:     uint64(space.ByteCount),
			DiskFreeByteCount: uint64(space.FreeByteCount),
			ReserveByteCount:  uint64(settings.ReserveByteCount),
		})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reply.Body.Bytes(), want) {
			t.Fatalf("status body got %x, want %x", reply.Body.Bytes(), want)
		}
		values := response.Header.Values("X-Urnetwork-Store-Counted")
		if counted {
			if len(values) != 1 || values[0] != "1" {
				t.Fatalf("complete count of %d bytes got marker %q", size, values)
			}
		} else if len(values) != 0 {
			t.Fatalf("unconfirmed count of %d bytes got marker %q", size, values)
		}
	}
	publish := func(size int64) {
		backend.stateLock.Lock()
		defer backend.stateLock.Unlock()
		backend.byteCount, backend.isCounted = size, true
	}
	own := &StoragePeer{InProcess: true}
	admitted := &StoragePeer{Class: StoragePeerAdmitted}
	store.sampled = false
	store.recount = func() { publish(73) }
	check(own, 7, false)
	check(admitted, 73, true)
	check(own, 73, true)
	publish(0)
	check(admitted, 0, true)
	publish(math.MaxInt64)
	check(own, math.MaxInt64, true)
	publish(-1)
	check(admitted, 0, false)
}
