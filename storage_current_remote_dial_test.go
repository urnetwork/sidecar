//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// Dials to a store's holder that end after a newer answer.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The context key that says whether a dial is the old one, which the test holds open, or the new one.
type storageStaleDialTestKey struct{}

// Answers each request, as the holder does on a stream that is open already: it dials nothing.
type storageOpenStreamTestTransport struct{}

// An empty answer at once.
func (self storageOpenStreamTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
}

// A device whose network comes back has dials under way that began while it was gone. One that fails after the holder
// answered a newer one, or a request on a stream that outlived the outage, says nothing of the holder now: the store
// stays reachable, and the caller's dial is made once more. Where that one fails too, the holder is away.
func TestStorageCurrentRemoteOldDialFailsAfterANewerAnswer(t *testing.T) {
	holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	if handle := device.CurrentStore(); handle.Err() != nil {
		t.Fatal(handle.Err())
	}
	inUse := device.storageRemoteInUse()
	if inUse == nil {
		t.Fatal("the store in use is not dialed")
	}
	noListener := &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
	for _, row := range []struct{ away, request bool }{{}, {away: true}, {request: true}, {away: true, request: true}} {
		away := row.away
		began, end := make(chan struct{}), make(chan struct{})
		stateLock, oldDials := sync.Mutex{}, 0
		answer := func() (net.Conn, error) {
			near, far := net.Pipe()
			t.Cleanup(func() { far.Close() })
			return near, nil
		}
		store, err := newStorageRemoteStore(device, inUse.holder, "nas", func(*StorageHolder) StorageHolderDial {
			return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
				switch ctx.Value(storageStaleDialTestKey{}) {
				case "old":
					stateLock.Lock()
					oldDials += 1
					first := oldDials == 1
					stateLock.Unlock()
					if first {
						close(began)
						<-end
						return nil, noListener
					}
					if away {
						return nil, noListener
					}
					return answer()
				case "new":
					return answer()
				}
				// the store's own reading of its holder's report, which says nothing here
				<-ctx.Done()
				return nil, ctx.Err()
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(store.close)
		old := make(chan error, 1)
		go func() {
			conn, err := store.dial(context.WithValue(t.Context(), storageStaleDialTestKey{}, "old"), protocol.StoreOpenKind_STORE_OPEN_HTTP)
			if err == nil {
				conn.Close()
			}
			old <- err
		}()
		testSocketAwait(t, began, "the dial that began while the network was gone")
		if row.request {
			open := &storageRemoteTransport{store: store, transport: storageOpenStreamTestTransport{}}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, StorageServiceUrl, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := open.RoundTrip(request)
			if err != nil {
				t.Fatalf("the request on the open stream: %v", err)
			}
			response.Body.Close()
		} else {
			conn, err := store.dial(context.WithValue(t.Context(), storageStaleDialTestKey{}, "new"), protocol.StoreOpenKind_STORE_OPEN_HTTP)
			if err != nil {
				t.Fatalf("the newer dial: %v", err)
			}
			conn.Close()
		}
		close(end)
		err = <-old
		if errors.Is(err, ErrEvsHolderOffline) != away || (err == nil) == away {
			t.Errorf("%+v: the older dial answered %v", row, err)
		}
		if store.reachable() == away || store.link.Offline() != away {
			t.Errorf("%+v: the store is reachable %t, its link offline %t", row, store.reachable(), store.link.Offline())
		}
		stateLock.Lock()
		if oldDials != 2 {
			t.Errorf("%+v: the older dial was made %d times", row, oldDials)
		}
		stateLock.Unlock()
	}
}
