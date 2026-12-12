// The store handle's seam in the evs and gkm clients (sidecar_store_handle.go; FS-128's island cases): a hosted endpoint
// sends exactly today's bearer and re-mints on a 401, a peer-authenticated one mints no token, sends no Authorization
// and re-mints nothing on a 401, and a swap takes effect at the next attempt. The refs' equality and the tracker's
// Current/InUse rule (D-EVS-80) are checked on their own.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"
	"testing"
)

// Records each request's Authorization and answers with handler.
type storeHandleTestTransport struct {
	stateLock sync.Mutex
	auth      []string
	urls      []string
	handler   http.Handler
}

func (self *storeHandleTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	self.auth = append(self.auth, request.Header.Get("Authorization"))
	self.urls = append(self.urls, request.URL.Scheme+"://"+request.URL.Host)
	self.stateLock.Unlock()
	return (&evsTestTransport{handler: self.handler}).RoundTrip(request)
}

func (self *storeHandleTestTransport) seen() ([]string, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.auth...), append([]string{}, self.urls...)
}

func storeHandleTestStatus(status int) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(status)
	})
}

func storeHandleTestReadCall() *evsCall {
	return &evsCall{route: "GET /evs/v1/repos/{repo_id}/refs", method: http.MethodGet,
		path: "/evs/v1/repos/" + evsUrlId(evsTestId("repo")) + "/refs", repoId: evsTestId("repo"), role: evsScopeRead}
}

// Pro's twin: the bearer goes, and a 401 drops the token and mints one more, as before the handle.
func TestStoreHandleEvsHostedSendsTodaysBearer(t *testing.T) {
	test := newEvsTestClient(t, storeHandleTestStatus(http.StatusUnauthorized), newEvsTestStore(t))
	recording := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusUnauthorized)}
	if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: recording, Token: test.tokens.token}); err != nil {
		t.Fatal(err)
	}
	if err := test.client.http.callMessage(context.Background(), storeHandleTestReadCall(), nil); !errors.Is(err, ErrEvsUnauthorized) {
		t.Fatalf("401: %v", err)
	}
	auth, urls := recording.seen()
	if len(auth) != 2 || auth[0] != "Bearer "+evsTestServiceToken || auth[1] != auth[0] || urls[0] != "https://evs.example" {
		t.Fatalf("hosted sent %q to %q", auth, urls)
	}
	test.tokens.stateLock.Lock()
	minted := len(test.tokens.scopes)
	test.tokens.stateLock.Unlock()
	if minted != 2 {
		t.Fatalf("hosted minted %d tokens, not 2", minted)
	}
}

// The island: no exchange call for an evs audience, no Authorization, and no second attempt on 401.
func TestStoreHandleEvsIslandMintsNoToken(t *testing.T) {
	test := newEvsTestClient(t, storeHandleTestStatus(http.StatusOK), newEvsTestStore(t))
	recording := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusUnauthorized)}
	if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "http://evs-store.invalid", Transport: recording, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	if err := test.client.http.callMessage(context.Background(), storeHandleTestReadCall(), nil); !errors.Is(err, ErrEvsUnauthorized) {
		t.Fatalf("401: %v", err)
	}
	auth, urls := recording.seen()
	if len(auth) != 1 || auth[0] != "" || urls[0] != "http://evs-store.invalid" {
		t.Fatalf("the island sent %q to %q", auth, urls)
	}
	test.tokens.stateLock.Lock()
	minted := len(test.tokens.scopes)
	test.tokens.stateLock.Unlock()
	if minted != 0 {
		t.Fatalf("the island minted %d tokens", minted)
	}
	// a swap back to hosted takes effect at the next attempt
	hosted := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusOK)}
	if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: hosted, Token: test.tokens.token}); err != nil {
		t.Fatal(err)
	}
	if err := test.client.http.callMessage(context.Background(), storeHandleTestReadCall(), nil); err != nil {
		t.Fatal(err)
	}
	if auth, _ := hosted.seen(); len(auth) != 1 || auth[0] != "Bearer "+evsTestServiceToken {
		t.Fatalf("after the swap hosted sent %q", auth)
	}
	if err := test.client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: hosted}); err == nil {
		t.Fatal("a hosted endpoint with no token was taken")
	}
}

func storeHandleTestGkm(t *testing.T, endpoint StorageEndpoint) *GkmApi {
	t.Helper()
	api, err := NewGkmApi(&GkmApiArgs{
		GkmUrl: endpoint.Url, Transport: endpoint.Transport, ServiceToken: GkmServiceTokenFunction(endpoint.Token),
		ForgetServiceToken: GkmForgetServiceTokenFunction(endpoint.ForgetToken), PeerAuthenticated: endpoint.PeerAuthenticated,
	})
	if err != nil {
		t.Fatal(err)
	}
	api.SetRepoScopes([]GkmRepoScope{{RepoId: evsTestId("repo"), Role: GkmScopeRoleRead}})
	return api
}

// gkm alike: hosted mints and re-mints on 401; the island mints nothing and sends no Authorization.
func TestStoreHandleGkmIslandMintsNoToken(t *testing.T) {
	tokens := &evsTestTokens{}
	forgets := 0
	hosted := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusUnauthorized)}
	api := storeHandleTestGkm(t, StorageEndpoint{Url: "https://gkm.example", Transport: hosted, Token: tokens.token,
		ForgetToken: func(string, []string) { forgets += 1 }})
	if _, err := api.ReaderKey(context.Background(), evsTestId("sidecar")); !errors.Is(err, ErrGkmTokenRefused) {
		t.Fatalf("hosted 401: %v", err)
	}
	if auth, _ := hosted.seen(); len(auth) != 2 || auth[0] != "Bearer "+evsTestServiceToken || forgets == 0 {
		t.Fatalf("hosted sent %q, forgot %d", auth, forgets)
	}

	island := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusUnauthorized)}
	minted := len(tokens.scopes)
	if err := api.SetStoreEndpoint(StorageEndpoint{Url: "http://evs-store.invalid", Transport: island, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := api.ReaderKey(context.Background(), evsTestId("sidecar")); !errors.Is(err, ErrGkmTokenRefused) {
		t.Fatalf("island 401: %v", err)
	}
	if auth, urls := island.seen(); len(auth) != 1 || auth[0] != "" || urls[0] != "http://evs-store.invalid" {
		t.Fatalf("the island sent %q to %q", auth, urls)
	}
	if len(tokens.scopes) != minted {
		t.Fatal("the island minted a gkm token")
	}

	// built peer-authenticated from the start, with no token function at all
	fresh := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	api = storeHandleTestGkm(t, StorageEndpoint{Url: "http://evs-store.invalid", Transport: fresh, PeerAuthenticated: true})
	if key, err := api.ReaderKey(context.Background(), evsTestId("sidecar")); err != nil || key != nil {
		t.Fatalf("island read: %v, %v", key, err)
	}
	if auth, _ := fresh.seen(); len(auth) != 1 || auth[0] != "" {
		t.Fatalf("the island sent %q", auth)
	}
}

// The island's url as the storage service names it, which the tests on the sidecar_http leg cannot name.
const storeHandleTestIslandUrl = "http://evs-store.invalid"

// How many tokens tokens has minted.
func storeHandleTestMinted(tokens *evsTestTokens) int {
	tokens.stateLock.Lock()
	defer tokens.stateLock.Unlock()
	return len(tokens.scopes)
}

// A member app's replica follows the store this Sidecar's clients use, as the daemon's clients do: a move to an island
// points its evs and gkm clients at the island's own service, which they reach with no token, and a store this device
// cannot reach leaves them where they are.
func TestStoreHandleMemberReplicaFollowsTheStore(t *testing.T) {
	test := newEvsTestClient(t, storeHandleTestStatus(http.StatusOK), newEvsTestStore(t))
	hostedGkm := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	api := storeHandleTestGkm(t, StorageEndpoint{Url: "https://gkm.example", Transport: hostedGkm, Token: test.tokens.token})
	replica := &MemberReplica{running: &Sidecar{log: NewNoopLogger()}}
	replica.keepStoreClients(replica.storeMovesHeard(), api, test.client)

	islandEvs := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusOK)}
	islandGkm := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	holder := evsTestId("holder")
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder}
	replica.storeMoved(&StorageStoreHandle{
		ref: island,
		evs: StorageEndpoint{Url: storeHandleTestIslandUrl, Transport: islandEvs, PeerAuthenticated: true},
		gkm: StorageEndpoint{Url: storeHandleTestIslandUrl, Transport: islandGkm, PeerAuthenticated: true},
	})
	// a store this device cannot reach moves neither client
	replica.storeMoved(unreachableStoreHandle(StorageStoreRef{Mode: StorageModeNetwork}, nil))

	minted := storeHandleTestMinted(test.tokens)
	if err := test.client.http.callMessage(context.Background(), storeHandleTestReadCall(), nil); err != nil {
		t.Fatal(err)
	}
	if key, err := api.ReaderKey(context.Background(), evsTestId("sidecar")); err != nil || key != nil {
		t.Fatalf("island gkm read: %v, %v", key, err)
	}
	for name, transport := range map[string]*storeHandleTestTransport{"evs": islandEvs, "gkm": islandGkm} {
		if auth, urls := transport.seen(); len(auth) != 1 || auth[0] != "" || urls[0] != storeHandleTestIslandUrl {
			t.Fatalf("the island's %s was sent %q to %q", name, auth, urls)
		}
	}
	if auth, _ := hostedGkm.seen(); len(auth) != 0 {
		t.Fatalf("hosted gkm was sent %q after the move", auth)
	}
	if storeHandleTestMinted(test.tokens) != minted {
		t.Fatal("a token was minted for the island")
	}
	if moves := replica.storeMovesHeard(); moves != 2 {
		t.Fatalf("%d moves heard, not 2", moves)
	}
}

// A move the listener hears while the replica's clients are built finds them unbuilt: each takes the newest store it
// heard that this device can reach once kept, a store it cannot reach heard after that leaving them there, and a move
// heard before the build counts for nothing, since the clients took their endpoints after it.
func TestStoreHandleMemberReplicaTakesAMoveHeardWhileBuilt(t *testing.T) {
	test := newEvsTestClient(t, storeHandleTestStatus(http.StatusOK), newEvsTestStore(t))
	hostedGkm := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	api := storeHandleTestGkm(t, StorageEndpoint{Url: "https://gkm.example", Transport: hostedGkm, Token: test.tokens.token})
	replica := &MemberReplica{running: &Sidecar{log: NewNoopLogger()}}
	holder := evsTestId("holder")
	islandHandle := func(evs *storeHandleTestTransport, gkm *storeHandleTestTransport) *StorageStoreHandle {
		return &StorageStoreHandle{
			ref: StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder},
			evs: StorageEndpoint{Url: storeHandleTestIslandUrl, Transport: evs, PeerAuthenticated: true},
			gkm: StorageEndpoint{Url: storeHandleTestIslandUrl, Transport: gkm, PeerAuthenticated: true},
		}
	}

	// heard before the build: the clients' args already named it, so keeping them swaps nothing
	earlierEvs := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusOK)}
	earlierGkm := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	replica.storeMoved(islandHandle(earlierEvs, earlierGkm))
	moves := replica.storeMovesHeard()
	// heard while the clients were built: neither is kept yet, so neither moves
	islandEvs := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusOK)}
	islandGkm := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	replica.storeMoved(islandHandle(islandEvs, islandGkm))
	replica.storeMoved(unreachableStoreHandle(StorageStoreRef{Mode: StorageModeNetwork}, nil))
	replica.keepStoreClients(moves, api, nil)
	replica.keepStoreClients(moves, nil, test.client)

	minted := storeHandleTestMinted(test.tokens)
	if err := test.client.http.callMessage(context.Background(), storeHandleTestReadCall(), nil); err != nil {
		t.Fatal(err)
	}
	if key, err := api.ReaderKey(context.Background(), evsTestId("sidecar")); err != nil || key != nil {
		t.Fatalf("island gkm read: %v, %v", key, err)
	}
	for name, transport := range map[string]*storeHandleTestTransport{"evs": islandEvs, "gkm": islandGkm} {
		if auth, urls := transport.seen(); len(auth) != 1 || auth[0] != "" || urls[0] != storeHandleTestIslandUrl {
			t.Fatalf("the island's %s was sent %q to %q", name, auth, urls)
		}
	}
	for name, transport := range map[string]*storeHandleTestTransport{"hosted gkm": hostedGkm, "earlier evs": earlierEvs, "earlier gkm": earlierGkm} {
		if auth, _ := transport.seen(); len(auth) != 0 {
			t.Fatalf("%s was sent %q after the move", name, auth)
		}
	}
	if storeHandleTestMinted(test.tokens) != minted {
		t.Fatal("a token was minted for the island")
	}

	// built with no move heard meanwhile: the clients stay on the store their args named
	fresh := &MemberReplica{running: &Sidecar{log: NewNoopLogger()}}
	fresh.storeMoved(islandHandle(earlierEvs, earlierGkm))
	freshGkm := &storeHandleTestTransport{handler: storeHandleTestStatus(http.StatusNotFound)}
	freshApi := storeHandleTestGkm(t, StorageEndpoint{Url: "https://gkm.example", Transport: freshGkm, Token: test.tokens.token})
	fresh.keepStoreClients(fresh.storeMovesHeard(), freshApi, nil)
	if _, err := freshApi.ReaderKey(context.Background(), evsTestId("sidecar")); err != nil {
		t.Fatal(err)
	}
	if auth, _ := freshGkm.seen(); len(auth) != 1 || auth[0] != "Bearer "+evsTestServiceToken {
		t.Fatalf("the api built after the move was sent %q", auth)
	}
	if auth, _ := earlierGkm.seen(); len(auth) != 0 {
		t.Fatalf("a move heard before the build swapped the api: %q", auth)
	}
}

func TestStoreHandleRefsCompareByStore(t *testing.T) {
	a, b := evsTestId("a"), evsTestId("a")
	left := StorageStoreRef{Mode: StorageModeIsland, HolderId: &a, GenesisSha256: []byte{1}, Name: "laptop"}
	right := StorageStoreRef{Mode: StorageModeIsland, HolderId: &b, GenesisSha256: []byte{1}, Name: "laptop"}
	if !left.Equal(right) {
		t.Fatal("equal refs differ")
	}
	right.GenesisSha256 = []byte{2}
	if left.Equal(right) {
		t.Fatal("a new genesis is the same store")
	}
	if (StorageStoreRef{Mode: StorageModeHosted}).Equal(left) {
		t.Fatal("hosted equals an island")
	}
}

// InUse follows Current except while a move is open (D-EVS-80), and each change reaches the listeners once.
func TestStoreHandleTrackerHoldsInUseThroughAMove(t *testing.T) {
	tracker := &storageStoreTracker{}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	holder := evsTestId("holder")
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder}
	if inUse := tracker.update(&hosted, nil, false); inUse.Mode != StorageModeHosted {
		t.Fatalf("first: %v", inUse.Mode)
	}
	tracker.moving = true
	if inUse := tracker.update(&island, nil, false); inUse.Mode != StorageModeHosted {
		t.Fatalf("InUse moved during the move: %v", inUse.Mode)
	}
	if !tracker.current.Equal(island) {
		t.Fatal("Current did not move")
	}
	if inUse := tracker.update(&island, nil, true); inUse.Mode != StorageModeIsland {
		t.Fatalf("InUse after the move: %v", inUse.Mode)
	}
	withGenesis := island.clone()
	withGenesis.GenesisSha256 = []byte{7}
	if inUse := tracker.update(&withGenesis, []byte{7}, false); string(inUse.GenesisSha256) != string([]byte{7}) {
		t.Fatal("a new genesis did not move InUse")
	}
}

// Hosted keeps today's authlog/; a store a device holds keeps its own per genesis, so a new genesis is a new directory.
func TestStorageCurrentAuthlogIsPerStore(t *testing.T) {
	var first, second [sha256.Size]byte
	first[0], second[0] = 1, 2
	if name := sidecarAuthlogDirectoryFor(StorageModeHosted, first); name != sidecarAuthlogDirectoryName {
		t.Fatalf("hosted authlog %q", name)
	}
	if name := sidecarAuthlogDirectoryFor(StorageModeHosted, second); name != sidecarAuthlogDirectoryName {
		t.Fatalf("hosted authlog moved with genesis: %q", name)
	}
	island := sidecarAuthlogDirectoryFor(StorageModeIsland, first)
	if island == sidecarAuthlogDirectoryName || island == sidecarAuthlogDirectoryFor(StorageModeIsland, second) {
		t.Fatalf("island authlog %q is not per store", island)
	}
	if !isStoreName(island) {
		t.Fatalf("island authlog %q is not a store name", island)
	}
	if island == sidecarAuthlogDirectoryFor(StorageModeNetwork, first) {
		t.Fatalf("island and network stores share authlog %q", island)
	}
}
