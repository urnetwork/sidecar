//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One store of two: it answers for the repos it has, says of another that it moved, and records what it was asked.
type testRepoStore struct {
	t *testing.T

	stateLock sync.Mutex
	repoIds   map[Id]bool
	// What it says of a repo it doesn't have.
	movedTo protocol.EvsStoreMode
	silent  bool
	// The first answers it gives, before any other.
	statuses []int
	asked    []string
}

func (self *testRepoStore) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, request.Method+" "+request.URL.Path)
	if self.silent {
		return nil, errors.New("no route to the store")
	}
	return (&evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if 0 < len(self.statuses) {
			writer.WriteHeader(self.statuses[0])
			self.statuses = self.statuses[1:]
			return
		}
		for repoId := range self.repoIds {
			if strings.Contains(request.URL.Path, evsUrlId(repoId)) {
				return
			}
		}
		if strings.HasPrefix(request.URL.Path, "/gkm/repos/") {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.HasPrefix(request.URL.Path, "/gkm/") {
			return
		}
		body, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: self.movedTo})
		if err != nil {
			self.t.Error(err)
		}
		writer.WriteHeader(http.StatusConflict)
		writer.Write(body)
	})}).RoundTrip(request)
}

// What it was asked since the last time.
func (self *testRepoStore) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := self.asked
	self.asked = nil
	return asked
}

func (self *testRepoStore) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

// A device whose store at home is in use while its network's storage moves to the hosted one.
type testTwoStores struct {
	home   *testRepoStore
	hosted *testRepoStore
	stand  *testHostedStand
	repos  *storageHostedRepos
	client *EvsClient
	gkm    *GkmApi
	clock  *evsTestClock
}

func newTestTwoStores(t *testing.T, homeIds []Id, hostedIds []Id) *testTwoStores {
	t.Helper()
	stores := &testTwoStores{
		home:   &testRepoStore{t: t, repoIds: map[Id]bool{}, movedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED},
		hosted: &testRepoStore{t: t, repoIds: map[Id]bool{}, movedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND},
		stand:  &testHostedStand{view: &storageHostedView{configRepoId: NewId(), sources: []Id{NewId()}}, there: map[Id]bool{}},
		clock:  newEvsTestClock(),
	}
	for _, repoId := range homeIds {
		stores.home.repoIds[repoId] = true
	}
	for _, repoId := range hostedIds {
		stores.hosted.repoIds[repoId] = true
	}
	test := newEvsTestClient(t, storeHandleTestStatus(http.StatusOK), newEvsTestStore(t))
	stores.client = test.client
	stores.repos = newTestHostedRepos(t, newEvsTestStore(t), stores.clock, stores.stand)
	stores.repos.args.Evs = func() (StorageEndpoint, error) {
		return StorageEndpoint{Url: "https://evs.example", Transport: stores.hosted, Token: test.tokens.token}, nil
	}
	stores.repos.args.Gkm = func() (StorageEndpoint, error) {
		return StorageEndpoint{Url: "https://gkm.example", Transport: stores.hosted, Token: test.tokens.token}, nil
	}
	home := StorageEndpoint{Url: StorageServiceUrl, Transport: stores.home, PeerAuthenticated: true}
	alone := home
	stores.repos.args.AskHome = func(ctx context.Context, repoId Id) error {
		http := &evsHttp{settings: stores.client.settings, clock: stores.clock}
		http.setEndpoint(alone)
		return http.callMessage(ctx, testRepoCall(repoId), nil)
	}
	home.repoRoute = stores.repos
	if err := stores.client.SetStoreEndpoint(home); err != nil {
		t.Fatal(err)
	}
	var err error
	stores.gkm, err = NewGkmApi(&GkmApiArgs{GkmUrl: home.Url, Transport: home.Transport, PeerAuthenticated: true, repoRoute: stores.repos, Clock: stores.clock})
	if err != nil {
		t.Fatal(err)
	}
	// the question at the first use, out of the way
	stores.repos.wakeForTest()
	return stores
}

func testRepoCall(repoId Id) *evsCall {
	return &evsCall{route: "GET /evs/v1/repos/{repo_id}", method: http.MethodGet, path: "/evs/v1/repos/" + evsUrlId(repoId),
		repoId: repoId, role: evsScopeRead}
}

func (self *testTwoStores) call(t *testing.T, repoId Id) error {
	t.Helper()
	return self.client.http.callMessage(t.Context(), testRepoCall(repoId), nil)
}

func (self *testTwoStores) requireAsked(t *testing.T, home int, hosted int) {
	t.Helper()
	if atHome, atHosted := self.home.taken(), self.hosted.taken(); len(atHome) != home || len(atHosted) != hosted {
		t.Fatalf("home was asked %q and the hosted store %q, not %d and %d times", atHome, atHosted, home, hosted)
	}
}

// Home's "moved" sends one repo's calls to the hosted store and leaves every other where it is.
func TestStoreRouteFollowsOneRepoOnly(t *testing.T) {
	moved, stays := NewId(), NewId()
	stores := newTestTwoStores(t, []Id{stays}, []Id{moved})
	for i, hosted := range []int{1, 1} {
		if err := stores.call(t, moved); err != nil {
			t.Fatal(err)
		}
		stores.requireAsked(t, 1-i, hosted)
	}
	if err := stores.call(t, stays); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 0)
	if stores.repos.has(stays) || stores.client.http.currentEndpoint().baseUrl != StorageServiceUrl {
		t.Fatal("the other repo, or the store in use, went too")
	}
	// a token that the hosted store refuses is taken anew once
	stores.hosted.set(func() { stores.hosted.statuses = []int{http.StatusUnauthorized} })
	if err := stores.call(t, moved); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 0, 2)
	stores.hosted.set(func() { stores.hosted.statuses = []int{http.StatusUnauthorized, http.StatusUnauthorized} })
	if err := stores.call(t, moved); !errors.Is(err, ErrEvsUnauthorized) {
		t.Fatalf("a second 401: %v", err)
	}
}

// A repo on the list that is at home after all is served there and leaves the list. One that neither has stays on it.
func TestStoreRouteMendsAListThatIsWrong(t *testing.T) {
	back, nowhere := NewId(), NewId()
	stores := newTestTwoStores(t, []Id{back}, nil)
	stores.repos.add(back, nowhere)
	if err := stores.call(t, back); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 1)
	if stores.repos.has(back) {
		t.Fatal("the list still names the repo")
	}
	err := stores.call(t, nowhere)
	if evsError, ok := EvsErrorOf(err); !ok || evsError.MovedTo != protocol.EvsStoreMode_EVS_STORE_ISLAND || !stores.repos.has(nowhere) {
		t.Fatalf("a repo that neither store has: %v", err)
	}
}

// A call that home doesn't answer has the hosted store asked, at most once a minute, and goes there only where that names
// its repo. The hosted store's silence never sends a call home.
func TestStoreRouteWhereAStoreIsSilent(t *testing.T) {
	moved, stays := NewId(), NewId()
	stores := newTestTwoStores(t, []Id{stays}, []Id{moved})
	stores.home.set(func() { stores.home.silent = true })
	stores.stand.there = map[Id]bool{moved: true}
	if err := stores.call(t, moved); !storeSilent(err) {
		t.Fatalf("within a minute of the last question: %v", err)
	}
	stores.clock.advance(storageHostedReposAskInterval)
	if err := stores.call(t, moved); err != nil {
		t.Fatal(err)
	}
	if err := stores.call(t, stays); !storeSilent(err) {
		t.Fatalf("a repo that is at home: %v", err)
	}
	stores.home.taken()
	stores.hosted.set(func() { stores.hosted.silent = true })
	if err := stores.call(t, moved); !storeSilent(err) {
		t.Fatal(err)
	}
	if asked := stores.home.taken(); len(asked) != 0 {
		t.Fatalf("home was asked for want of the hosted store's answer: %q", asked)
	}
}

// gkm goes by the repo too. Its refusal names no reason, so evs at home is asked whether the repo left. What a network
// has once is read at home, and Welcomes at both.
func TestStoreRouteForKeys(t *testing.T) {
	moved, stays, other := NewId(), NewId(), NewId()
	stores := newTestTwoStores(t, []Id{stays}, []Id{moved})
	stores.gkm.SetRepoScopes([]GkmRepoScope{{RepoId: moved, Role: GkmScopeRoleRead}, {RepoId: stays, Role: GkmScopeRoleRead}, {RepoId: other, Role: GkmScopeRoleRead}})
	if _, err := stores.gkm.Welcomes(t.Context()); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 0)
	if _, err := stores.gkm.Forms(t.Context(), moved); err != nil {
		t.Fatal(err)
	}
	// the call, the question to evs, and the call again
	stores.requireAsked(t, 2, 1)
	if _, err := stores.gkm.Forms(t.Context(), stays); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 0)
	if _, err := stores.gkm.Welcomes(t.Context()); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 1)
	if _, err := stores.gkm.ReaderKeys(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := stores.gkm.UploadKeyPackages(t.Context(), [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 0)
}

// The hosted store's log client while home is in use: only api's word that it has no log sends the device back.
func TestStoreRouteOfTheLog(t *testing.T) {
	stores := newTestTwoStores(t, nil, nil)
	handle := &StorageStoreHandle{hosted: stores.repos, logClient: NewStorageLogClient(StorageServiceUrl, stores.home, nil)}
	moved := &SidecarApiError{Status: http.StatusConflict, Code: storageLogMovedCode}
	code := "unavailable"
	handle.hostedLog = NewStorageLogClient("https://api.example", &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusConflict)
		writer.Write([]byte("{\"code\":\"" + code + "\"}"))
	})}, nil)
	read := func() bool {
		log, err := handle.LogClient()
		if err != nil {
			t.Fatal(err)
		}
		_, atHosted := log.(*storageHostedLogClient)
		_, _ = log.ReadConfigProjection(t.Context(), 0)
		return atHosted
	}
	if read() {
		t.Fatal("the hosted log was read with no word of it")
	}
	if !stores.repos.heard(&StorageLogMovedError{Err: moved}) || !read() || !read() {
		t.Fatal("home's word that the log moved was not followed")
	}
	code = storageLogLocalCode
	if !read() || read() {
		t.Fatal("api's word that it has no log was not followed")
	}
	holderId := NewId()
	if stores.repos.heard(&StorageLogMovedError{Holder: holderId, Err: moved}) {
		t.Fatal("a log that went to a device was taken for the hosted store's")
	}
}

// While both stores hold repos this device's ReaderKey is at both, and each has KeyPackages of its own.
func TestGkmUpkeepAtTwoStores(t *testing.T) {
	fixture := newGkmUpkeepFixture(t, GkmUpkeepRole{MemberDevice: true})
	api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}}
	fixture.upkeep.args.Api = api
	fixture.upkeep.pass(t.Context())
	if len(api.hosted.readerKeys) != 0 || len(api.hosted.keyPackageUploads) != 0 {
		t.Fatal("something went to the hosted store that holds nothing")
	}
	api.beside = true
	for range 2 {
		fixture.upkeep.pass(t.Context())
	}
	if len(api.hosted.readerKeys) != 1 || !proto.Equal(api.hosted.readerKeys[0], fixture.api.readerKeys[0]) {
		t.Fatalf("%d ReaderKeys at the hosted store", len(api.hosted.readerKeys))
	}
	if len(api.hosted.keyPackageUploads) != 1 || len(fixture.api.keyPackageUploads) != 1 {
		t.Fatalf("%d and %d uploads", len(fixture.api.keyPackageUploads), len(api.hosted.keyPackageUploads))
	}
	for _, keyPackage := range api.hosted.keyPackageUploads[0] {
		if slices.ContainsFunc(fixture.api.keyPackageUploads[0], func(other []byte) bool { return slices.Equal(other, keyPackage) }) {
			t.Fatal("a KeyPackage is at both stores")
		}
	}
}

type gkmTestTwoStoresApi struct {
	*gkmTestUpkeepApi
	hosted *gkmTestUpkeepApi
	beside bool
}

func (self *gkmTestTwoStoresApi) hostedBeside() bool { return self.beside }

func (self *gkmTestTwoStoresApi) at(ctx context.Context) *gkmTestUpkeepApi {
	if ctx.Value(gkmHostedKey{}) != nil {
		return self.hosted
	}
	return self.gkmTestUpkeepApi
}

func (self *gkmTestTwoStoresApi) UploadReaderKey(ctx context.Context, readerKey *bridge.Signed) error {
	return self.at(ctx).UploadReaderKey(ctx, readerKey)
}

func (self *gkmTestTwoStoresApi) ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error) {
	return self.at(ctx).ReaderKey(ctx, sidecarId)
}

func (self *gkmTestTwoStoresApi) UploadKeyPackages(ctx context.Context, keyPackages [][]byte) error {
	return self.at(ctx).UploadKeyPackages(ctx, keyPackages)
}
