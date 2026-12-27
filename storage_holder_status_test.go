//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A device shows what the holder of its store reports (storage_holder_status.go): the figures once the holder answers,
// full by the holder's own rule, asked again each HolderStatusInterval until there is room, kept while the holder is
// away.

package sidecar

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A holder's service that answers its status route with what the test sets, and every other route as next does.
type storageHolderStatusTestHandler struct {
	next http.Handler

	stateLock sync.Mutex
	status    *protocol.EvsStoreStatus
}

// Sets the status the holder reports from now on.
func (self *storageHolderStatusTestHandler) set(status *protocol.EvsStoreStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.status = status
}

// See http.Handler.
func (self *storageHolderStatusTestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != StorageStatusRoute {
		self.next.ServeHTTP(writer, request)
		return
	}
	self.stateLock.Lock()
	body, err := proto.Marshal(self.status)
	self.stateLock.Unlock()
	if err != nil {
		http.Error(writer, "status", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("X-Urnetwork-Store-Counted", "1")
	_, _ = writer.Write(body)
}

// A device shows the figures its store's holder reports. A full store is asked again until there is room, and one whose
// holder is away keeps its last figures and reads unreachable.
func TestStorageStatusShowsWhatTheHolderReports(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	handler := &storageHolderStatusTestHandler{next: world}
	handler.set(&protocol.EvsStoreStatus{StoreByteCount: 40, CapByteCount: 100, DiskByteCount: 1000, DiskFreeByteCount: 500, ReserveByteCount: 10})
	holder := newStorageCurrentRemoteTestHolder(t, handler)
	clock := newTestArmedClock()
	device := newStorageCurrentRemoteTestDevice(t, holder, clock)
	states := storageCurrentRemoteTestStates(device)
	await := func(what string, full bool, storeByteCount int64) *SidecarStorageState {
		t.Helper()
		for {
			state := testSocketAwait(t, states, what)
			if state.Full == full && state.StoreBytes == storeByteCount {
				return state
			}
		}
	}
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	if _, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	if state := await("the holder's figures", false, 40); state.CapBytes != 100 || state.DiskBytes != 1000 || state.FreeBytes != 500 {
		t.Fatalf("the holder's figures read %+v", state)
	}

	// the store reaches its cap: the person's retry reads it, and it is asked again until there is room
	interval := DefaultSidecarStorageSettings().Device.HolderStatusInterval
	handler.set(&protocol.EvsStoreStatus{StoreByteCount: 100, CapByteCount: 100, DiskByteCount: 1000, DiskFreeByteCount: 440, ReserveByteCount: 10})
	if err := device.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	if state := await("a full store", true, 100); state.Holder != "desk" || !state.HolderReachable {
		t.Fatalf("the full store reads %+v", state)
	}
	clock.awaitArmed(t, interval)
	// under the disk's reserve with no cap is full too
	handler.set(&protocol.EvsStoreStatus{StoreByteCount: 101, DiskByteCount: 1000, DiskFreeByteCount: 9, ReserveByteCount: 10})
	clock.advance(interval)
	await("a disk under its reserve", true, 101)
	clock.awaitArmed(t, interval)

	// the holder goes away: its last figures stay, and it reads unreachable
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	log, err := handle.LogClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.ReadConfigProjection(t.Context(), 0); err == nil {
		t.Fatal("an away holder answered")
	}
	if state := storageCurrentRemoteTestAwaitReachable(t, states, false); !state.Full || state.StoreBytes != 101 {
		t.Fatalf("away, the store reads %+v", state)
	}

	// back with room: no longer full
	handler.set(&protocol.EvsStoreStatus{StoreByteCount: 60, DiskByteCount: 1000, DiskFreeByteCount: 600, ReserveByteCount: 10})
	holder.comeBack()
	clock.advance(time.Second)
	if err := device.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	await("room again", false, 60)
}
