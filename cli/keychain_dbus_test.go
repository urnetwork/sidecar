//go:build !windows

// ur's Secret Service client over a real socket, against the end-to-end tests' stand-in for a desktop's
// (sidecartest/computer's KeyStore): a bus that ends, one that comes back and one that hangs.

package main

import (
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computer"
)

// The desktop's key store over a socket at path, until the test or its caller closes it.
func serveTestKeyStore(t *testing.T, path string) *computer.KeyStore {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	store := computer.ServeKeyStore(listener)
	t.Cleanup(func() { store.Close() })
	return store
}

// What the desktop's own view of its key store calls each item, in order.
func testKeyStoreLabels(desktop *computer.KeyStore) []string {
	labels := []string{}
	for _, item := range desktop.Items(nil) {
		labels = append(labels, item.Label)
	}
	slices.Sort(labels)
	return labels
}

// ur's store over the bus at path, as Linux's newOsKeyStore has it.
func testDbusKeyStore(path string, operationTimeout time.Duration) *secretServiceStore {
	return &secretServiceStore{calls: &reconnectingSecretService{connect: func() (secretServiceConnection, error) {
		service, err := connectSecretService("unix:path="+path, operationTimeout)
		if err != nil {
			return nil, err
		}
		return service, nil
	}}}
}

// Each call of ur's client is answered; a session bus that ended reads failed, never absent; and one that is back at the
// same address is reached with nothing restarted.
func TestSecretServiceClientReachesABusThatCameBack(t *testing.T) {
	path := filepath.Join(shortTestDirectory(t), "bus")
	store := testDbusKeyStore(path, time.Minute)
	if _, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStoreFailed {
		t.Fatalf("with no bus a read answers %v", status)
	}
	desktop := serveTestKeyStore(t, path)
	if _, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStoreAbsent {
		t.Fatalf("an empty key store answers %v: %v", status, desktop.Err())
	}
	for _, value := range []string{"synthetic first", "synthetic second"} {
		if status := store.PutSecret("synthetic-item", []byte(value)); status != sidecar.SidecarKeyStoreOk {
			t.Fatalf("a write answers %v: %v", status, desktop.Err())
		}
		if read, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStorePresent || string(read) != value {
			t.Fatalf("a read of %q answers %q, %v: %v", value, read, status, desktop.Err())
		}
	}
	held := desktop.Items(map[string]string{"application": secretServiceApplication})
	if len(held) != 1 || held[0].Label != "ur unlock key" {
		t.Errorf("the key store holds %+v", held)
	}
	// another kind of item says in the desktop's own list which it is
	if status := store.PutSecret(urAgentWalletItemPrefix+"synthetic", []byte("synthetic key")); status != sidecar.SidecarKeyStoreOk {
		t.Fatalf("a wallet key's write answers %v: %v", status, desktop.Err())
	}
	if labels := testKeyStoreLabels(desktop); !slices.Equal(labels, []string{"ur agent wallet key", "ur unlock key"}) {
		t.Errorf("the desktop lists %q", labels)
	}
	desktop.Close()
	if _, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStoreFailed {
		t.Fatalf("once the bus ended a read answers %v", status)
	}
	back := serveTestKeyStore(t, path)
	for _, item := range held {
		back.Put(item)
	}
	if read, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStorePresent || string(read) != "synthetic second" {
		t.Fatalf("with the bus back a read answers %q, %v: %v", read, status, back.Err())
	}
	if status := store.DeleteSecret("synthetic-item"); status != sidecar.SidecarKeyStoreOk || len(back.Items(nil)) != 0 {
		t.Errorf("a delete answers %v and leaves %d items", status, len(back.Items(nil)))
	}
	if err := back.Err(); err != nil {
		t.Error(err)
	}
}

// A search that finds nothing is absence only where an open collection answers it: a locked one hides its items from the
// search in some desktops, and a service that has none now, as before the person's keyring opens, holds no proof of a loss.
// A purge or a rotation takes neither for an item that is gone.
func TestSecretServiceClientDoesNotReadAHiddenItemAsAbsent(t *testing.T) {
	path := filepath.Join(shortTestDirectory(t), "bus")
	desktop := serveTestKeyStore(t, path)
	store := testDbusKeyStore(path, time.Minute)
	if status := store.PutSecret("synthetic-item", []byte("synthetic value")); status != sidecar.SidecarKeyStoreOk {
		t.Fatalf("a write answers %v: %v", status, desktop.Err())
	}
	for _, c := range []struct {
		collection computer.KeyStoreCollection
		want       sidecar.SidecarKeyStoreStatus
	}{
		{collection: computer.KeyStoreLocked, want: sidecar.SidecarKeyStoreLocked},
		{collection: computer.KeyStoreNone, want: sidecar.SidecarKeyStoreFailed},
	} {
		desktop.SetCollection(c.collection)
		if _, status := store.GetSecret("synthetic-item"); status != c.want {
			t.Errorf("with the collection %d a read answers %v, not %v: %v", c.collection, status, c.want, desktop.Err())
		}
		if status := store.DeleteSecret("synthetic-item"); status != c.want {
			t.Errorf("with the collection %d a delete answers %v, not %v: %v", c.collection, status, c.want, desktop.Err())
		}
	}
	desktop.SetCollection(computer.KeyStoreOpen)
	if value, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStorePresent || string(value) != "synthetic value" {
		t.Errorf("with the collection open a read answers %q, %v", value, status)
	}
	if _, status := store.GetSecret("synthetic-other"); status != sidecar.SidecarKeyStoreAbsent {
		t.Errorf("with the collection open a read of no item answers %v", status)
	}
	if err := desktop.Err(); err != nil {
		t.Error(err)
	}
}

// Whether a service can keep an item is asked before the first wrap: one with a collection can, locked or not.
func TestSecretServiceClientTellsAServiceThatKeepsNothing(t *testing.T) {
	path := filepath.Join(shortTestDirectory(t), "bus")
	desktop := serveTestKeyStore(t, path)
	service := &reconnectingSecretService{connect: func() (secretServiceConnection, error) {
		service, err := connectSecretService("unix:path="+path, time.Minute)
		if err != nil {
			return nil, err
		}
		return service, nil
	}}
	for collection, usable := range map[computer.KeyStoreCollection]bool{computer.KeyStoreOpen: true, computer.KeyStoreLocked: true, computer.KeyStoreNone: false} {
		desktop.SetCollection(collection)
		if err := service.usable(); (err == nil) != usable {
			t.Errorf("with the collection %d: %v", collection, err)
		}
	}
	desktop.Close()
	if err := service.usable(); err == nil {
		t.Error("a bus that ended keeps an item")
	}
}

// A bus that takes the connection and says nothing, or that stops answering later, ends within the operation's bound as
// failed: neither the daemon's start nor a request waits on it without end.
func TestSecretServiceClientDoesNotWaitOnABusThatHangs(t *testing.T) {
	directory := shortTestDirectory(t)
	serveTestKeyStore(t, filepath.Join(directory, "desktop"))
	path := filepath.Join(directory, "bus")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	silent := atomic.Bool{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				desktop, err := net.Dial("unix", filepath.Join(directory, "desktop"))
				if err != nil {
					return
				}
				defer desktop.Close()
				go io.Copy(desktop, conn)
				answer := make([]byte, 4096)
				for {
					count, err := desktop.Read(answer)
					if err != nil {
						return
					}
					if !silent.Load() {
						if _, err := conn.Write(answer[:count]); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	requireFailed := func(when string, store *secretServiceStore) {
		t.Helper()
		answered := make(chan sidecar.SidecarKeyStoreStatus, 1)
		go func() {
			_, status := store.GetSecret("synthetic-item")
			answered <- status
		}()
		select {
		case status := <-answered:
			if status != sidecar.SidecarKeyStoreFailed {
				t.Errorf("%s a read answers %v", when, status)
			}
		case <-t.Context().Done():
			t.Fatalf("%s a read waits without end", when)
		case <-time.After(time.Minute):
			t.Fatalf("%s a read waits past a minute", when)
		}
	}
	// long enough for a busy computer's answers, and each silence is waited out once
	const bound = 5 * time.Second
	store := testDbusKeyStore(path, bound)
	if _, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStoreAbsent {
		t.Fatalf("while the bus answers a read answers %v", status)
	}
	silent.Store(true)
	requireFailed("once the bus went silent", store)
	requireFailed("on a bus silent from the first", testDbusKeyStore(path, bound))
	silent.Store(false)
	if _, status := store.GetSecret("synthetic-item"); status != sidecar.SidecarKeyStoreAbsent {
		t.Errorf("once the bus answers again a read answers %v", status)
	}
}
