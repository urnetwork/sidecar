//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The key of a value a test's context carries.
type storageHolderAskedTestKey struct{}

// A store of holder's whose dials of this test find it, or find it away. The store's own wait until it closes.
func storageHolderAskedTestStore(t *testing.T, device *Sidecar, holder *StorageHolder, away bool) *storageRemoteStore {
	t.Helper()
	store, err := newStorageRemoteStore(device, holder, "desk", func(*StorageHolder) StorageHolderDial {
		return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			if ctx.Value(storageHolderAskedTestKey{}) == nil {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if away {
				return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
			}
			near, far := net.Pipe()
			t.Cleanup(func() { far.Close() })
			return near, nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.close)
	return store
}

// One dial of this test's.
func storageHolderAskedTestDial(t *testing.T, store *storageRemoteStore) error {
	t.Helper()
	conn, err := store.dial(context.WithValue(t.Context(), storageHolderAskedTestKey{}, true), protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if conn != nil {
		conn.Close()
	}
	return err
}

// A daemon that has just started has asked its store's holder nothing yet: storage.status says that nobody was asked, and
// not that the holder is away. From the first dial's end it says what that dial found. An app that runs the Sidecar in
// its own process reads the same of it.
func TestDaemonStorageStatusSaysThatTheHolderWasNotAskedYet(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	if handle := device.CurrentStore(); handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	inUse := device.storageRemoteInUse()
	if inUse == nil {
		t.Fatal("the store in use is not dialed")
	}
	t.Cleanup(inUse.close)
	method := daemonStorageMethodsByName(newDispatchTestDaemon(t))[DaemonMethodStorageStatus]
	status := func() *DaemonStorageState {
		t.Helper()
		reply, err := callDaemonStorage(t, method, device, &DaemonStorageStatusParams{}, false)
		if err != nil || reply.Storage == nil || reply.Storage.HolderId == nil || *reply.Storage.HolderId != holder.holderId || reply.Storage.HolderThis {
			t.Fatalf("status %+v %v", reply, err)
		}
		if own := device.StorageStatus(); own.HolderUnasked != reply.Storage.HolderUnasked || own.HolderReachable != reply.Storage.HolderReachable {
			t.Fatalf("the device's own status %+v, the daemon's %+v", own, reply.Storage)
		}
		return reply.Storage
	}
	for _, away := range []bool{false, true} {
		store := storageHolderAskedTestStore(t, device, inUse.holder, away)
		tracker := device.storeTracker()
		tracker.stateLock.Lock()
		tracker.remotes = []storageRemote{store}
		tracker.stateLock.Unlock()
		if state := status(); state.HolderReachable || !state.HolderUnasked {
			t.Fatalf("before any dial: reachable %t, unasked %t", state.HolderReachable, state.HolderUnasked)
		}
		if err := storageHolderAskedTestDial(t, store); (err != nil) != away {
			t.Fatalf("away %t: the dial answered %v", away, err)
		}
		if state := status(); state.HolderReachable == away || state.HolderUnasked {
			t.Fatalf("away %t, after its first dial: reachable %t, unasked %t", away, state.HolderReachable, state.HolderUnasked)
		}
	}
}

// Whether the holder was asked is told by the store that says whether it is reachable: one of the same holder's that was
// asked and closed since does not have the holder offline while the open one waits for its first dial. A device that took
// no store yet asked nobody, and one that dials no store of the holder is out of its reach.
func TestTheHolderIsAskedByTheStoreThatSaysHowItStands(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	if handle := device.CurrentStore(); handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	inUse := device.storageRemoteInUse()
	if inUse == nil {
		t.Fatal("the store in use is not dialed")
	}
	t.Cleanup(inUse.close)
	closed, open := storageHolderAskedTestStore(t, device, inUse.holder, false), storageHolderAskedTestStore(t, device, inUse.holder, false)
	if err := storageHolderAskedTestDial(t, closed); err != nil {
		t.Fatal(err)
	}
	closed.close()
	tracker := device.storeTracker()
	hold := func(initialized bool, remotes ...storageRemote) {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.initialized, tracker.remotes = initialized, remotes
	}
	defer hold(true, inUse)
	for _, remotes := range [][]storageRemote{{closed, open}, {open, closed}} {
		hold(true, remotes...)
		if storageStatusHolderAsked(device, holder.holderId) {
			t.Fatal("the closed store's dial counts as the open one's")
		}
	}
	if err := storageHolderAskedTestDial(t, open); err != nil {
		t.Fatal(err)
	}
	if !storageStatusHolderAsked(device, holder.holderId) {
		t.Fatal("the open store's dial does not count")
	}
	for _, initialized := range []bool{false, true} {
		hold(initialized)
		if asked := storageStatusHolderAsked(device, holder.holderId); asked != initialized {
			t.Fatalf("no store dialed, one taken %t: asked %t", initialized, asked)
		}
	}
}
