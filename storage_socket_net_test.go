//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// evs/store on the Net (§9.9, §11.13.1's socket and caller rows; D-SOCK-17, D-EVS-74; FS-129's socket clauses): real
// Sidecars of a Community network on T2's exchange, the real sockets engine, and the M2 storage service on the holder
// (sidecartest.StorageSocketWorld, whose header says what stands in for what):
//
//   - an admitted device reaches the holder's service over evs/store: evs's and gkm's guards name the device its
//     stream's Hello verified, a body crosses whole, a path no route names answers 404, and a kind 2 stream opens with
//     the hints reset;
//   - no token crosses: the bytes the holder's streams carried hold no Authorization or Cookie header and no bearer,
//     though each request carried both into the transport, and api minted no evs or gkm token for the network;
//   - a device the store does not admit reaches the pairing route, which names it unadmitted, while evs's and gkm's
//     guards refuse it; Dial refuses evs/store;
//   - a device revoked, one suspended and one parked in the store's log each loses its open streams to RST_REVOKED
//     and is denied its next, while the others keep theirs;
//   - the holder away: the link goes offline with ErrStorageHolderOffline, answers at once while offline, and Retry
//     brings it back once the holder listens again.
//
// Every wait is a channel or an answer, bounded in real time only as a failure's bound; nothing sleeps.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long one test's waits may take in all, a failure's bound only.
const storageSocketNetTimeout = 3 * time.Minute

// A world on a Net of its own, both closed with t.
func newStorageSocketNetWorld(t *testing.T, settings *sidecartest.StorageSocketWorldSettings) *sidecartest.StorageSocketWorld {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := sidecartest.NewStorageSocketWorld(t, net, settings)
	t.Cleanup(world.Close)
	return world
}

func storageSocketNetContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), sidecartest.Scaled(storageSocketNetTimeout))
	t.Cleanup(cancel)
	return ctx
}

// One request's status and, for a 200, the route's whoami.
func storageSocketNetWhoami(t *testing.T, ctx context.Context, transport http.RoundTripper, method string, path string) (int, *sidecartest.StorageSocketWhoami) {
	t.Helper()
	status, reply, err := sidecartest.StorageSocketRequest(ctx, transport, method, path, nil)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	if status != http.StatusOK {
		return status, nil
	}
	whoami, err := sidecartest.ParseStorageSocketWhoami(reply)
	if err != nil {
		t.Fatal(err)
	}
	return status, whoami
}

// read's answer, or, once ctx ends first, conn closed and t failed.
func storageSocketNetBounded[T any](t *testing.T, ctx context.Context, conn net.Conn, read func() (T, error)) (T, error) {
	t.Helper()
	type answer struct {
		value T
		err   error
	}
	done := make(chan answer, 1)
	go func() {
		value, err := read()
		done <- answer{value: value, err: err}
	}()
	select {
	case answer := <-done:
		return answer.value, answer.err
	case <-ctx.Done():
		conn.Close()
		t.Fatal("a read on a holder's stream never returned")
		var zero T
		return zero, ctx.Err()
	}
}

// The first frame of a kind 2 stream from device: the hints reset.
func storageSocketNetHints(t *testing.T, ctx context.Context, world *sidecartest.StorageSocketWorld, device *sidecartest.StorageSocketDevice) (net.Conn, *sidecar.StorageHintReader) {
	t.Helper()
	conn, err := device.Sidecar().DialStoreHolder(ctx, world.HolderRef(), protocol.StoreOpenKind_STORE_OPEN_HINTS)
	if err != nil {
		t.Fatalf("%s's hints stream: %v", device.Name, err)
	}
	reader := sidecar.NewStorageHintReader(conn, 1<<20)
	frame, err := storageSocketNetBounded(t, ctx, conn, reader.Next)
	if err != nil || frame.Reset == nil {
		conn.Close()
		t.Fatalf("%s's first hints frame: %+v, %v", device.Name, frame, err)
	}
	return conn, reader
}

func TestStorageSocketNetReachesTheHolder(t *testing.T) {
	world := newStorageSocketNetWorld(t, &sidecartest.StorageSocketWorldSettings{Members: []string{"desktop"}, Strangers: []string{"visitor"}})
	ctx := storageSocketNetContext(t)
	desktop := world.Device("desktop")
	link, err := world.Link(desktop)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()

	// evs's and gkm's guards name the device its stream's Hello verified, and see no token
	for _, path := range []string{"/evs/v1/whoami", "/gkm/whoami"} {
		status, whoami := storageSocketNetWhoami(t, ctx, link.Transport(), http.MethodGet, path)
		if status != http.StatusOK || whoami.Class != sidecar.StoragePeerAdmitted.String() ||
			whoami.SidecarId != desktop.Identity.SidecarId.String() || whoami.Authorization != "" || whoami.Cookie != "" {
			t.Fatalf("%s: %d %+v", path, status, whoami)
		}
	}
	// a body crosses whole
	body := make([]byte, 256*1024)
	rand.Read(body)
	status, reply, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), http.MethodPost, "/evs/v1/echo", body)
	if err != nil || status != http.StatusOK {
		t.Fatalf("echo: %d %v", status, err)
	}
	var echo struct {
		ByteCount int64  `json:"byte_count"`
		Sha256    string `json:"sha256"`
	}
	if err := json.Unmarshal(reply, &echo); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	if echo.ByteCount != int64(len(body)) || echo.Sha256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("echo: %+v", echo)
	}
	// a path no route names
	if status, _, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), http.MethodGet, "/nowhere", nil); err != nil || status != http.StatusNotFound {
		t.Fatalf("an unlisted path: %d %v", status, err)
	}
	// a kind 2 stream opens with the hints reset
	hints, _ := storageSocketNetHints(t, ctx, world, desktop)
	hints.Close()

	// the bytes the holder's streams carried: the requests as sent, and no token, though each request carried one
	tapped := world.Tapped()
	if !bytes.Contains(tapped, []byte("GET /evs/v1/whoami HTTP/1.1\r\n")) {
		t.Fatal("the holder's streams carried no request")
	}
	for _, token := range []string{"\r\nAuthorization:", "\r\nCookie:", sidecartest.StorageSocketBearer} {
		if bytes.Contains(tapped, []byte(token)) {
			t.Errorf("%q crossed to the holder", token)
		}
	}

	// a device the store does not admit: the pairing route names it unadmitted, and evs's and gkm's guards refuse it
	visitor := world.Device("visitor")
	visitorLink, err := world.Link(visitor)
	if err != nil {
		t.Fatal(err)
	}
	defer visitorLink.Close()
	status, whoami := storageSocketNetWhoami(t, ctx, visitorLink.Transport(), http.MethodPost, sidecar.StorageStorePairRoute)
	if status != http.StatusOK || whoami.Class != sidecar.StoragePeerUnadmitted.String() {
		t.Fatalf("the pairing route for an unadmitted device: %d %+v", status, whoami)
	}
	for _, path := range []string{"/evs/v1/whoami", "/gkm/whoami"} {
		if status, _ := storageSocketNetWhoami(t, ctx, visitorLink.Transport(), http.MethodGet, path); status != http.StatusUnauthorized {
			t.Fatalf("%s for an unadmitted device: %d", path, status)
		}
	}

	// Dial refuses evs/store, which only DialStoreHolder reaches
	if _, err := desktop.Sidecar().Dial(ctx, sidecar.SocketStoreName, nil); !errors.Is(err, sidecar.ErrSocketDenied) {
		t.Fatalf("Dial of evs/store: %v", err)
	}
	// api minted no evs or gkm token for the network
	if count := world.StoreTokenCount(); count != 0 {
		t.Fatalf("api minted %d evs or gkm tokens for the network", count)
	}
}

func TestStorageSocketNetRevokes(t *testing.T) {
	world := newStorageSocketNetWorld(t, &sidecartest.StorageSocketWorldSettings{Members: []string{"desktop", "laptop", "tablet"}, Parkable: []string{"phone"}})
	ctx := storageSocketNetContext(t)
	desktop := world.Device("desktop")
	desktopHints, _ := storageSocketNetHints(t, ctx, world, desktop)
	defer desktopHints.Close()
	laptopLink, err := world.Link(world.Device("laptop"))
	if err != nil {
		t.Fatal(err)
	}
	defer laptopLink.Close()
	if status, whoami := storageSocketNetWhoami(t, ctx, laptopLink.Transport(), http.MethodGet, "/evs/v1/whoami"); status != http.StatusOK || whoami.Class != sidecar.StoragePeerAdmitted.String() {
		t.Fatalf("the laptop before its revocation: %d %+v", status, whoami)
	}

	// the owner revokes the laptop, suspends the tablet and parks the phone in the store's log: each one's open stream
	// resets with RST_REVOKED, and its next stream is denied at admission
	for _, c := range []struct {
		name   string
		refuse func(device *sidecartest.StorageSocketDevice)
	}{
		{name: "laptop", refuse: world.Revoke},
		{name: "tablet", refuse: world.Suspend},
		{name: "phone", refuse: world.Park},
	} {
		device := world.Device(c.name)
		hints, reader := storageSocketNetHints(t, ctx, world, device)
		defer hints.Close()
		c.refuse(device)
		_, err := storageSocketNetBounded(t, ctx, hints, reader.Next)
		var codeErr *sidecar.SocketCodeError
		if !errors.As(err, &codeErr) || !errors.Is(err, sidecar.ErrSocketReset) || codeErr.ResetCode != protocol.StreamResetCode_RST_REVOKED {
			t.Fatalf("the %s's open hints stream: %v", c.name, err)
		}
		if _, err := device.Sidecar().DialStoreHolder(ctx, world.HolderRef(), protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, sidecar.ErrSocketDenied) {
			t.Fatalf("the %s's next stream: %v", c.name, err)
		}
	}
	if _, _, err := sidecartest.StorageSocketRequest(ctx, laptopLink.Transport(), http.MethodGet, "/evs/v1/whoami", nil); err == nil {
		t.Fatal("the revoked laptop's link still answers")
	}
	// the desktop keeps its stream and reaches the store
	if world.Listener().StreamCount() < 1 {
		t.Fatal("the desktop's hints stream went with the others'")
	}
	desktopLink, err := world.Link(desktop)
	if err != nil {
		t.Fatal(err)
	}
	defer desktopLink.Close()
	if status, whoami := storageSocketNetWhoami(t, ctx, desktopLink.Transport(), http.MethodGet, "/evs/v1/whoami"); status != http.StatusOK || whoami.Class != sidecar.StoragePeerAdmitted.String() {
		t.Fatalf("the desktop after the others' refusals: %d %+v", status, whoami)
	}
}

func TestStorageSocketNetHolderAway(t *testing.T) {
	world := newStorageSocketNetWorld(t, &sidecartest.StorageSocketWorldSettings{Members: []string{"desktop"}})
	ctx := storageSocketNetContext(t)
	link, err := world.Link(world.Device("desktop"))
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if status, _ := storageSocketNetWhoami(t, ctx, link.Transport(), http.MethodGet, "/evs/v1/whoami"); status != http.StatusOK {
		t.Fatalf("before the holder left: %d", status)
	}
	// the idle stream ends with the listener; dropped first, so the next request dials
	link.Transport().(interface{ CloseIdleConnections() }).CloseIdleConnections()
	changed := link.Changed()
	world.Unlisten()

	// away: the link goes offline, and answers at once while it is
	if _, _, err := sidecartest.StorageSocketRequest(ctx, link.Transport(), http.MethodGet, "/evs/v1/whoami", nil); !errors.Is(err, sidecar.ErrStorageHolderOffline) {
		t.Fatalf("a request with the holder away: %v", err)
	}
	select {
	case <-changed:
	case <-ctx.Done():
		t.Fatal("the link never went offline")
	}
	if !link.Offline() {
		t.Fatal("the link is not offline")
	}
	finds := world.FindCount()
	if _, err := link.Dial(ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP); !errors.Is(err, sidecar.ErrStorageHolderOffline) {
		t.Fatalf("a dial while offline: %v", err)
	}
	if after := world.FindCount(); after != finds {
		t.Fatalf("a dial while offline asked the sockets engine: %d Finds to %d", finds, after)
	}
	if err := link.Retry(ctx); !errors.Is(err, sidecar.ErrStorageHolderOffline) {
		t.Fatalf("Retry with the holder still away: %v", err)
	}

	// back: Retry finds it, and the link answers again
	if err := world.Listen(ctx); err != nil {
		t.Fatal(err)
	}
	if err := link.Retry(ctx); err != nil {
		t.Fatalf("Retry with the holder back: %v", err)
	}
	if link.Offline() {
		t.Fatal("the link is still offline")
	}
	if status, _ := storageSocketNetWhoami(t, ctx, link.Transport(), http.MethodGet, "/evs/v1/whoami"); status != http.StatusOK {
		t.Fatalf("after the holder came back: %d", status)
	}
}
