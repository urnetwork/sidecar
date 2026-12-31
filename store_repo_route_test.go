//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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
	// The devices whose keys its gkm serves.
	readerKeys map[Id]*bridge.Signed
	// The Delegations' keys that its gkm serves.
	delegationKeys map[string][]byte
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
		if request.URL.Path == "/gkm/reader-keys" {
			self.serveReaderKeys(writer, request)
			return
		}
		if request.URL.Path == "/gkm/delegation-keys" {
			self.serveDelegationKeys(writer, request)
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

// The keys it has of the devices asked about, an empty one for each other. The caller holds the lock.
func (self *testRepoStore) serveReaderKeys(writer http.ResponseWriter, request *http.Request) {
	asked, reply := &protocol.GkmReaderKeysRequest{}, &protocol.GkmReaderKeysReply{}
	body, err := io.ReadAll(request.Body)
	if err == nil {
		err = proto.Unmarshal(body, asked)
	}
	if err != nil {
		self.t.Error(err)
	}
	for _, sidecarId := range asked.GetSidecarIds() {
		id, err := IdFromBytes(sidecarId)
		if err != nil {
			self.t.Error(err)
		}
		readerKey := self.readerKeys[id]
		if readerKey == nil {
			readerKey = &bridge.Signed{}
		}
		reply.ReaderKeys = append(reply.ReaderKeys, readerKey)
	}
	if body, err = proto.Marshal(reply); err != nil {
		self.t.Error(err)
	}
	writer.Write(body)
}

// The keys it has of the Delegations asked about, an empty one for each other. The caller holds the lock.
func (self *testRepoStore) serveDelegationKeys(writer http.ResponseWriter, request *http.Request) {
	asked, reply := &protocol.GkmDelegationKeysRequest{}, &protocol.GkmDelegationKeysReply{}
	body, err := io.ReadAll(request.Body)
	if err == nil {
		err = proto.Unmarshal(body, asked)
	}
	if err != nil {
		self.t.Error(err)
	}
	for _, delegationId := range asked.GetDelegationIds() {
		reply.ReaderKeys = append(reply.ReaderKeys, self.delegationKeys[string(delegationId)])
	}
	if body, err = proto.Marshal(reply); err != nil {
		self.t.Error(err)
	}
	writer.Write(body)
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
// has once goes home.
func TestStoreRouteForKeys(t *testing.T) {
	moved, stays, other := NewId(), NewId(), NewId()
	stores := newTestTwoStores(t, []Id{stays}, []Id{moved})
	stores.gkm.SetRepoScopes([]GkmRepoScope{{RepoId: moved, Role: GkmScopeRoleRead}, {RepoId: stays, Role: GkmScopeRoleRead}, {RepoId: other, Role: GkmScopeRoleRead}})
	if err := stores.gkm.UploadReaderKey(t.Context(), &bridge.Signed{}); err != nil {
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
	if _, err := stores.gkm.ReaderKeys(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if err := stores.gkm.UploadReaderKey(t.Context(), &bridge.Signed{}); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 0)
}

// A device that was let in while the storage moves has its key with the hosted store alone, and one that uses the store at
// home may have it there alone. What is sealed to either finds it, whichever store has the repo, and where both serve a key
// it is the one of the repo's store, whose gkm takes no delivery to another.
func TestStoreRouteReadsADevicesKeyAtBothStores(t *testing.T) {
	moved, stays, phone, laptop, both, nobody := NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	stores := newTestTwoStores(t, []Id{stays}, []Id{moved})
	stores.gkm.SetRepoScopes([]GkmRepoScope{{RepoId: moved, Role: GkmScopeRoleRead}, {RepoId: stays, Role: GkmScopeRoleRead}})
	key := func(name string) *bridge.Signed { return &bridge.Signed{Body: []byte(name)} }
	stores.home.readerKeys = map[Id]*bridge.Signed{laptop: key("laptop"), both: key("at home")}
	stores.hosted.readerKeys = map[Id]*bridge.Signed{phone: key("phone"), both: key("hosted")}
	devices := []Id{phone, laptop, both, nobody}
	requireKeys := func(when string, ctx context.Context, want ...string) {
		t.Helper()
		readerKeys, err := stores.gkm.ReaderKeys(ctx, devices)
		if err != nil || len(readerKeys) != len(devices) {
			t.Fatalf("%s: %d keys, %v", when, len(readerKeys), err)
		}
		for i, readerKey := range readerKeys {
			if string(readerKey.GetBody()) != want[i] {
				t.Errorf("%s: device %d is sealed to %q, not %q", when, i, readerKey.GetBody(), want[i])
			}
		}
	}
	// nothing has moved yet: home alone is asked
	requireKeys("before the move", withGkmReaderRepo(t.Context(), stays), "", "laptop", "at home", "")
	stores.requireAsked(t, 1, 0)
	stores.repos.add(moved)
	requireKeys("a repo that moved", withGkmReaderRepo(t.Context(), moved), "phone", "laptop", "hosted", "")
	stores.requireAsked(t, 1, 1)
	requireKeys("a repo still at home", withGkmReaderRepo(t.Context(), stays), "phone", "laptop", "at home", "")
	stores.requireAsked(t, 1, 1)
	// a late delivery reads one device's
	readerKey, err := stores.gkm.ReaderKey(withGkmReaderRepo(t.Context(), moved), phone)
	if err != nil || string(readerKey.GetBody()) != "phone" {
		t.Errorf("a wrap for the new device is sealed to %q, %v", readerKey.GetBody(), err)
	}
	stores.requireAsked(t, 0, 1)
	// the second store's silence leaves what the first one served
	stores.home.set(func() { stores.home.silent = true })
	requireKeys("with home silent", withGkmReaderRepo(t.Context(), moved), "phone", "", "hosted", "")
}

// So has the Delegation by which a new device's app forwards: its key is with the hosted store alone.
func TestStoreRouteReadsADelegationsKeyAtBothStores(t *testing.T) {
	configRepoId, moved := NewId(), NewId()
	stores := newTestTwoStores(t, []Id{configRepoId}, []Id{moved})
	stores.gkm.SetRepoScopes([]GkmRepoScope{{RepoId: configRepoId, Role: GkmScopeRoleRead}})
	atHome, atHosted, nowhere := bytes.Repeat([]byte{1}, gkmDelegationIdByteCount), bytes.Repeat([]byte{2}, gkmDelegationIdByteCount), bytes.Repeat([]byte{3}, gkmDelegationIdByteCount)
	stores.home.delegationKeys = map[string][]byte{string(atHome): []byte("home's")}
	stores.hosted.delegationKeys = map[string][]byte{string(atHosted): []byte("the phone's")}
	requireKeys := func(when string, want ...string) {
		t.Helper()
		readerKeys, err := stores.gkm.DelegationKeys(t.Context(), configRepoId, [][]byte{atHosted, atHome, nowhere})
		if err != nil || len(readerKeys) != 3 {
			t.Fatalf("%s: %d keys, %v", when, len(readerKeys), err)
		}
		for i, readerKey := range readerKeys {
			if string(readerKey) != want[i] {
				t.Errorf("%s: Delegation %d has the key %q, not %q", when, i, readerKey, want[i])
			}
		}
	}
	requireKeys("before the move", "", "home's", "")
	stores.requireAsked(t, 1, 0)
	stores.repos.add(moved)
	requireKeys("while the storage moves", "the phone's", "home's", "")
	stores.requireAsked(t, 1, 1)
}

// The setup's one upload of that key, and the upkeep's, go to both stores, and the hosted one's answer counts: the NAS may be
// off for the whole move, or have handed on the log that the Delegation is in.
func TestStoreRouteUploadsADelegationsKeyWhileHomeIsSilent(t *testing.T) {
	configRepoId, moved := NewId(), NewId()
	stores := newTestTwoStores(t, []Id{configRepoId}, []Id{moved})
	stores.gkm.SetRepoScopes([]GkmRepoScope{{RepoId: configRepoId, Role: GkmScopeRoleRead}})
	upload := func() error {
		return stores.gkm.UploadDelegationKey(t.Context(), bytes.Repeat([]byte{1}, gkmDelegationIdByteCount), bytes.Repeat([]byte{2}, gkmXWingPublicKeyByteCount))
	}
	if err := upload(); err != nil {
		t.Fatal(err)
	}
	stores.requireAsked(t, 1, 0)
	stores.home.set(func() { stores.home.silent = true })
	if err := upload(); err == nil {
		t.Fatal("no store took the key, and the upload succeeded")
	}
	stores.home.taken()
	stores.repos.add(moved)
	if err := upload(); err != nil || len(stores.hosted.taken()) != 1 {
		t.Fatalf("the hosted store has no key while home is silent: %v", err)
	}
	stores.home.set(func() { stores.home.silent = false })
	stores.hosted.set(func() { stores.hosted.statuses = []int{http.StatusConflict} })
	if err := upload(); !IsGkmStatus(err, http.StatusConflict) {
		t.Fatalf("the hosted store's refusal: %v", err)
	}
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

// While both stores hold repos this device's ReaderKey is at both.
func TestGkmUpkeepAtTwoStores(t *testing.T) {
	fixture := newGkmUpkeepFixture(t)
	api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}}
	fixture.upkeep.args.Api = api
	fixture.upkeep.pass(t.Context())
	if len(api.hosted.readerKeys) != 0 {
		t.Fatal("something went to the hosted store that holds nothing")
	}
	api.beside.Store(true)
	for range 2 {
		fixture.upkeep.pass(t.Context())
	}
	if len(api.hosted.readerKeys) != 1 || !proto.Equal(api.hosted.readerKeys[0], fixture.api.readerKeys[0]) {
		t.Fatalf("%d ReaderKeys at the hosted store", len(api.hosted.readerKeys))
	}
	if len(fixture.api.readerKeys) != 1 {
		t.Fatalf("%d ReaderKeys at home", len(fixture.api.readerKeys))
	}
}

// A device let in while the storage moves uses the hosted store alone, so this one's key goes there with the first repo that
// does, and not with the next hour's pass, and is sent again soon where the hosted gkm refused it.
func TestGkmUpkeepGoesToTheHostedStoreWithTheFirstRepo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fixture := newGkmUpkeepFixture(t)
		api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}}
		came := &sidecarCountSignal{}
		fixture.upkeep.args.Api, fixture.upkeep.args.reposCame = api, came.get
		go fixture.upkeep.run()
		defer fixture.upkeep.Close()
		synctest.Wait()
		requireSent := func(when string, taken int, tried int) {
			t.Helper()
			if hostedTaken, hostedTried := api.hosted.readerKeyCounts(); hostedTaken != taken || hostedTried != tried {
				t.Fatalf("%s: the hosted store took %d keys of %d sent, not %d of %d", when, hostedTaken, hostedTried, taken, tried)
			}
		}
		requireSent("before the move", 0, 0)
		func() {
			api.hosted.stateLock.Lock()
			defer api.hosted.stateLock.Unlock()
			api.hosted.readerKeyRefusals = []error{&GkmError{Status: http.StatusForbidden}}
		}()
		api.beside.Store(true)
		came.add()
		synctest.Wait()
		requireSent("with the first repo", 0, 1)
		fixture.clock.Advance(DefaultGkmSettings().ReaderKeyRetryWait)
		synctest.Wait()
		requireSent("a second later", 1, 2)
		came.add()
		synctest.Wait()
		requireSent("with the next repo", 1, 2)
	})
}

// A store at home that is off while the storage moves keeps no device from the repos that are at the hosted one: a pair signed
// meanwhile goes there though home has not taken it, before the one that stands there lapses. Home gets the same pair once
// it is back.
func TestGkmUpkeepRenewsTheHostedKeyWhileHomeIsSilent(t *testing.T) {
	fixture := newGkmUpkeepFixture(t)
	settings := DefaultGkmSettings()
	api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}}
	fixture.upkeep.args.Api = api
	requireTaken := func(when string, home int, hosted int, hostedTries int) {
		t.Helper()
		atHome, _ := api.gkmTestUpkeepApi.readerKeyCounts()
		if atHosted, tried := api.hosted.readerKeyCounts(); atHome != home || atHosted != hosted || tried != hostedTries {
			t.Fatalf("%s: home took %d keys and the hosted store %d of %d sent, not %d and %d of %d", when, atHome, atHosted, tried, home, hosted, hostedTries)
		}
	}
	fixture.upkeep.pass(t.Context())
	requireTaken("before the move", 1, 0, 0)

	// home is off, and what it holds of this device is asked about just then
	api.homeSilent.Store(true)
	fixture.upkeep.CheckReaderKey()
	api.beside.Store(true)
	fixture.upkeep.pass(t.Context())
	requireTaken("with the first repo", 1, 1, 1)

	// the retries between passes go to home alone, until the key is due to be replaced
	fixture.clock.Advance(settings.ReaderKeyRetryWait)
	fixture.upkeep.retryReaderKey(t.Context())
	requireTaken("tried again", 1, 1, 1)
	api.homeSilent.Store(false)
	fixture.upkeep.pass(t.Context())
	api.homeSilent.Store(true)
	fixture.clock.Advance(settings.ReaderKeyReplaceAge - settings.ReaderKeyRetryWait - settings.UpkeepInterval)
	fixture.upkeep.pass(t.Context())
	requireTaken("an hour before the key is due", 1, 1, 1)
	fixture.clock.Advance(settings.UpkeepInterval)
	fixture.upkeep.retryReaderKey(t.Context())
	requireTaken("once the key is due", 1, 2, 2)
	renewed := &protocol.ReaderKey{}
	if err := proto.Unmarshal(api.hosted.readerKeys[1].GetBody(), renewed); err != nil {
		t.Fatal(err)
	}
	if lapses := time.UnixMilli(renewed.GetNotAfter()); lapses.Before(fixture.clock.Now().Add(settings.ReaderKeyReplaceAge)) {
		t.Fatalf("the hosted store's key lapses at %v, now %v", lapses, fixture.clock.Now())
	}
	fixture.upkeep.pass(t.Context())
	requireTaken("the next pass", 1, 2, 2)

	api.homeSilent.Store(false)
	fixture.upkeep.pass(t.Context())
	requireTaken("home is back", 2, 2, 2)
	if !proto.Equal(api.readerKeys[1], api.hosted.readerKeys[1]) {
		t.Fatal("the two stores have different keys of this device")
	}
}

// A store at home that is off as this device asks what it holds of its keys, after a group was re-formed, owes that answer for
// as long as it is off. The hosted store beside it gets a new pair before the one there lapses all the same, and the
// forwarding Delegation's key. Home gets that same pair once it is back.
func TestGkmUpkeepRenewsTheHostedKeysWhileHomeOwesACheck(t *testing.T) {
	fixture := newGkmUpkeepFixture(t)
	settings := DefaultGkmSettings()
	api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}}
	fixture.upkeep.args.Api = api
	fixture.upkeep.args.forwardingKey = func() ([]byte, []byte, error) {
		return []byte("the phone's Delegation"), []byte("its component's key"), nil
	}
	requireTaken := func(when string, home int, hosted int, forwarding int) {
		t.Helper()
		atHome, _ := api.gkmTestUpkeepApi.readerKeyCounts()
		if atHosted, _ := api.hosted.readerKeyCounts(); atHome != home || atHosted != hosted || len(api.delegationKeys) != forwarding {
			t.Fatalf("%s: home took %d keys, the hosted store %d, and the forwarding key was sent %d times, not %d, %d and %d",
				when, atHome, atHosted, len(api.delegationKeys), home, hosted, forwarding)
		}
	}
	fixture.upkeep.pass(t.Context())
	requireTaken("before the move", 1, 0, 1)

	fixture.clock.Advance(settings.UpkeepInterval)
	api.homeSilent.Store(true)
	fixture.upkeep.CheckReaderKey()
	api.beside.Store(true)
	fixture.upkeep.pass(t.Context())
	requireTaken("with the first repo", 1, 1, 2)
	fixture.clock.Advance(settings.ReaderKeyReplaceAge)
	fixture.upkeep.pass(t.Context())
	requireTaken("once the key is due, with home still off", 1, 2, 3)
	renewed := &protocol.ReaderKey{}
	if err := proto.Unmarshal(api.hosted.readerKeys[1].GetBody(), renewed); err != nil {
		t.Fatal(err)
	}
	if lapses := time.UnixMilli(renewed.GetNotAfter()); lapses.Before(fixture.clock.Now().Add(settings.ReaderKeyReplaceAge)) {
		t.Fatalf("the hosted store's key lapses at %v, now %v", lapses, fixture.clock.Now())
	}

	api.homeSilent.Store(false)
	fixture.upkeep.pass(t.Context())
	if atHome, _ := api.gkmTestUpkeepApi.readerKeyCounts(); atHome != 2 || !proto.Equal(api.readerKeys[1], api.hosted.readerKeys[1]) {
		t.Fatalf("home is back and took %d keys, the last of them another than the hosted store's", atHome)
	}
}

// A device that starts while the store at home is off, and lacks the newest key of a repo that is at the hosted store, asks
// that repo's holders late by the reader key it has there. A repo that is still at home waits for home's answer.
func TestGkmUpkeepNamesTheHostedKeyInALateAskWhileHomeIsOff(t *testing.T) {
	fixture := newGkmUpkeepFixture(t)
	fixture.pass()
	hints, err := NewGkmHints(t.Context(), &GkmHintsArgs{Clock: fixture.clock})
	if err != nil {
		t.Fatal(err)
	}
	// with its loop over, what is asked of it stays to be seen
	hints.Close()
	asked := func() bool {
		hints.stateLock.Lock()
		defer hints.stateLock.Unlock()
		return hints.resyncAsked
	}
	moved, atHome := NewId(), NewId()
	api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}, movedRepoId: moved}
	api.homeSilent.Store(true)
	api.beside.Store(true)
	args := *fixture.upkeep.args
	args.Api, args.Hints = api, hints
	upkeep, err := newGkmUpkeep(t.Context(), &args)
	if err != nil {
		t.Fatal(err)
	}
	if upkeep.RepoReaderKeySha256(moved) != nil {
		t.Fatal("a key named before the hosted store has it")
	}
	requireNamed := func(when string) {
		t.Helper()
		sent := api.hosted.readerKeys[len(api.hosted.readerKeys)-1]
		if digest, _ := gkmTestReaderKeyOf(t, sent); !bytes.Equal(upkeep.RepoReaderKeySha256(moved), digest) {
			t.Fatalf("%s: a late ask of a repo at the hosted store names %x, not the key %x there", when, upkeep.RepoReaderKeySha256(moved), digest)
		}
		if upkeep.RepoReaderKeySha256(atHome) != nil {
			t.Fatalf("%s: a late ask of a repo at home names a key that home has yet to answer for", when)
		}
	}
	upkeep.pass(t.Context())
	if !asked() {
		t.Fatal("the late ask that found no key is not made again once the hosted store has it")
	}
	requireNamed("with the first pass")
	fixture.clock.Advance(upkeep.settings.ReaderKeyReplaceAge)
	upkeep.pass(t.Context())
	if len(api.hosted.readerKeys) != 2 {
		t.Fatalf("%d ReaderKeys at the hosted store once a new pair is due", len(api.hosted.readerKeys))
	}
	requireNamed("with the next pair")
}

// The reader key of this device's forwarding Delegation is put at gkm once by its setup, and a store that the network moved
// to has none of it, so the upkeep puts it there again as the store is read: at a move, once a day, and while the hosted
// store holds a part of the repos.
func TestGkmUpkeepKeepsTheForwardingKeyAtGkm(t *testing.T) {
	fixture := newGkmUpkeepFixture(t)
	settings := DefaultGkmSettings()
	api := &gkmTestTwoStoresApi{gkmTestUpkeepApi: fixture.api, hosted: &gkmTestUpkeepApi{}}
	delegationId, readerKey := []byte("the phone's Delegation"), []byte("its component's key")
	fixture.upkeep.args.Api = api
	fixture.upkeep.args.forwardingKey = func() ([]byte, []byte, error) { return delegationId, readerKey, nil }
	requireSent := func(when string, want int) {
		t.Helper()
		if len(api.delegationKeys) != want || !bytes.Equal(api.delegationKeys[want-1], append(bytes.Clone(delegationId), readerKey...)) {
			t.Fatalf("%s: the key was sent %d times, not %d: %q", when, len(api.delegationKeys), want, api.delegationKeys)
		}
	}
	for range 2 {
		fixture.upkeep.pass(t.Context())
	}
	requireSent("at the start", 1)
	fixture.clock.Advance(settings.ReaderKeySelfCheckInterval)
	fixture.upkeep.pass(t.Context())
	requireSent("a day later", 2)
	fixture.clock.Advance(settings.UpkeepInterval)
	fixture.upkeep.CheckReaderKey()
	fixture.upkeep.pass(t.Context())
	requireSent("a store that lost its keys", 3)
	fixture.clock.Advance(settings.UpkeepInterval)
	api.beside.Store(true)
	fixture.upkeep.pass(t.Context())
	requireSent("the first repo at the hosted store", 4)
	// a store that does not take it is asked again with the next pass
	fixture.clock.Advance(settings.ReaderKeySelfCheckInterval)
	api.delegationKeyErr = &GkmError{Status: http.StatusConflict}
	fixture.upkeep.pass(t.Context())
	requireSent("refused", 5)
	api.delegationKeyErr = nil
	for range 2 {
		fixture.upkeep.pass(t.Context())
	}
	requireSent("taken", 6)
	delegationId = nil
	fixture.clock.Advance(settings.ReaderKeySelfCheckInterval)
	fixture.upkeep.pass(t.Context())
	if len(api.delegationKeys) != 6 {
		t.Fatalf("a device that forwards for no app sent %q", api.delegationKeys[6:])
	}
}

type gkmTestTwoStoresApi struct {
	*gkmTestUpkeepApi
	hosted *gkmTestUpkeepApi
	beside atomic.Bool
	// the repo that is at the hosted store once beside is set
	movedRepoId Id
	// the store at home answers nothing
	homeSilent atomic.Bool
	// each Delegation's id and key as sent, refused ones too, and what the next answer
	delegationKeys   [][]byte
	delegationKeyErr error
}

func (self *gkmTestTwoStoresApi) hostedBeside() bool { return self.beside.Load() }

func (self *gkmTestTwoStoresApi) hostedHas(repoId Id) bool {
	return self.beside.Load() && repoId == self.movedRepoId
}

func (self *gkmTestTwoStoresApi) at(ctx context.Context) *gkmTestUpkeepApi {
	if ctx.Value(gkmHostedKey{}) != nil {
		return self.hosted
	}
	return self.gkmTestUpkeepApi
}

func (self *gkmTestTwoStoresApi) silent(ctx context.Context) error {
	if ctx.Value(gkmHostedKey{}) == nil && self.homeSilent.Load() {
		return errors.New("no route to the store")
	}
	return nil
}

func (self *gkmTestTwoStoresApi) UploadReaderKey(ctx context.Context, readerKey *bridge.Signed) error {
	if err := self.silent(ctx); err != nil {
		return err
	}
	return self.at(ctx).UploadReaderKey(ctx, readerKey)
}

func (self *gkmTestTwoStoresApi) ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error) {
	if err := self.silent(ctx); err != nil {
		return nil, err
	}
	return self.at(ctx).ReaderKey(ctx, sidecarId)
}

func (self *gkmTestTwoStoresApi) UploadDelegationKey(ctx context.Context, delegationId []byte, readerKey []byte) error {
	self.delegationKeys = append(self.delegationKeys, append(bytes.Clone(delegationId), readerKey...))
	return self.delegationKeyErr
}
