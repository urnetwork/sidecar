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
		store, err := newStorageRemoteStore(device, inUse.holder, "desk", func(*StorageHolder) StorageHolderDial {
			return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
				if ctx.Value(storageHolderAskedTestKey{}) == nil {
					// the store's own dials, which are not this test's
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
		tracker := device.storeTracker()
		tracker.stateLock.Lock()
		tracker.remotes = []storageRemote{store}
		tracker.stateLock.Unlock()
		if state := status(); state.HolderReachable || !state.HolderUnasked {
			t.Fatalf("before any dial: reachable %t, unasked %t", state.HolderReachable, state.HolderUnasked)
		}
		conn, err := store.dial(context.WithValue(t.Context(), storageHolderAskedTestKey{}, true), protocol.StoreOpenKind_STORE_OPEN_HTTP)
		if (err != nil) != away {
			t.Fatalf("away %t: the dial answered %v", away, err)
		}
		if conn != nil {
			conn.Close()
		}
		if state := status(); state.HolderReachable == away || state.HolderUnasked {
			t.Fatalf("away %t, after its first dial: reachable %t, unasked %t", away, state.HolderReachable, state.HolderUnasked)
		}
	}
}
