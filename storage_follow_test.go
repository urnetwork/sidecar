//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A device that took the hosted store in the middle of its move, and the holder that answers for a store that moved
// (storage_follow.go; §11.13.1's upgrade rows): a repo or a key group that has not moved yet is read and written at the old
// holder, with none of the hosted store's tokens, until it answers MOVED; the move's bar and questions stay the holder's until
// it says that the move is done, and then its last word stays; a holder that is away leaves them as they were; and under the
// mark moved a peer hears how that one move ended and reaches nothing else. Synthetic values only.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store by its paths: what it answers for each, and the calls it took.
type storageFollowTestStore struct {
	stateLock sync.Mutex
	// a repo's or group's path by what the store says of it: 0 serves it, else a refusal
	refuses map[string]protocol.EvsRefusalCode
	// the paths whose repo the move of its whole store has yet to bring, which the store says
	arrives map[string]bool
	// what answers a gkm route, nil for no gkm
	gkm http.HandlerFunc
	// the paths that are not named are not there
	name       string
	calls      []string
	bodies     []string
	headers    []http.Header
	migrations []*SidecarMigration
	// the store tells the device nothing of its moves, as one that does not take it for an Owner's
	untold bool
	// the store refuses every call of the device's
	denies bool
	// the store ends the connection of every call once it took it
	breaks bool
}

// What the store says of path from now on.
func (self *storageFollowTestStore) set(path string, code protocol.EvsRefusalCode) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuses == nil {
		self.refuses = map[string]protocol.EvsRefusalCode{}
	}
	self.refuses[path] = code
	delete(self.arrives, path)
}

// The store keeps a place for the repo of path, and says from now on that a whole move brings it.
func (self *storageFollowTestStore) arrive(path string) {
	self.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.arrives == nil {
		self.arrives = map[string]bool{}
	}
	self.arrives[path] = true
}

// Whether the store says that a whole move brings the repo of path.
func (self *storageFollowTestStore) arriving(path string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.arrives[path]
}

// Whether the store serves path.
func (self *storageFollowTestStore) serves(path string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	code, named := self.refuses[path]
	return named && code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
}

// Whether the store says that the repo of path moved away, or that a whole move brings it back.
func (self *storageFollowTestStore) movedAway(path string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refuses[path] == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED || self.arrives[path]
}

// The calls since the last ask.
func (self *storageFollowTestStore) took() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := self.calls
	self.calls = nil
	return calls
}

// The path's answer, the call kept unless it is the device's own ask.
func (self *storageFollowTestStore) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// the device's own asks for the move and for the store's status, which no client's call is
	if request.URL.Path == StorageStoreMigrateRoute {
		if self.untold {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeStorageMigrateDriverAnswer(w, http.StatusOK, &StorageMigrateDriverAnswer{Migrations: self.migrations})
		return
	}
	if strings.HasPrefix(request.URL.Path, "/evs/v1/store/") {
		http.NotFound(w, request)
		return
	}
	self.calls = append(self.calls, request.Method+" "+request.URL.Path)
	self.bodies = append(self.bodies, string(body))
	self.headers = append(self.headers, request.Header.Clone())
	if self.breaks {
		panic(http.ErrAbortHandler)
	}
	if self.denies {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if self.gkm != nil && strings.HasPrefix(request.URL.Path, "/gkm/") {
		self.gkm(w, request)
		return
	}
	paths := []string{}
	for path := range self.refuses {
		if strings.Contains(request.URL.Path, path) {
			paths = append(paths, path)
		}
	}
	if len(paths) != 0 {
		// what is said of something in a repo comes before what is said of the repo
		path := slices.MaxFunc(paths, func(a string, b string) int { return cmp.Compare(len(a), len(b)) })
		code := self.refuses[path]
		if code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
			io.WriteString(w, self.name)
			return
		}
		refusal, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: code, Arriving: self.arrives[path]})
		w.WriteHeader(evsRefusalStatuses[code])
		w.Write(refusal)
		return
	}
	http.NotFound(w, request)
}

// The hosted store as a transport reaches it.
func (self *storageFollowTestStore) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	served := request.Clone(request.Context())
	if served.Body == nil {
		served.Body = http.NoBody
	}
	self.ServeHTTP(recorder, served)
	return recorder.Result(), nil
}

// Has the store refuse each of the device's calls as one that no log of its admits.
func (self *storageFollowTestStore) refuseAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.denies = true
}

// A device whose clients left the holder's network store for the hosted one while it moves up.
type storageFollowTestWorld struct {
	device *Sidecar
	holder *storageCurrentRemoteTestHolder
	left   *storageFollowTestStore
	hosted *storageFollowTestStore
	client *http.Client
	// the device's gkm client, and whether the hosted evs serves a repo, with its error
	keys   *GkmApi
	serves map[Id]error

	stateLock sync.Mutex
	// the marks the holder listens under
	marks []string
	// how often the hosted evs was asked of a repo whose keys the hosted gkm refused
	arrivalAsks int
}

// A device whose network's store went from a holder to the hosted one, both of them stores by path, and a key client
// beside it.
func newStorageFollowTestWorld(t *testing.T) *storageFollowTestWorld {
	t.Helper()
	left := &storageFollowTestStore{name: "left"}
	holder := newStorageCurrentRemoteTestHolder(t, left)
	world := &storageFollowTestWorld{
		device: newStorageCurrentRemoteTestDevice(t, holder, nil), holder: holder, left: left,
		hosted: &storageFollowTestStore{name: "hosted"}, marks: []string{SocketStoreAppModeNetwork},
	}
	world.device.setStorageRemoteDial(func(checked *StorageHolder) StorageHolderDial {
		dial := holder.remoteDial(checked)
		return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			world.stateLock.Lock()
			listens := slices.Contains(world.marks, checked.Mark)
			world.stateLock.Unlock()
			if !listens {
				return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
			}
			return dial(ctx, kind)
		}
	})
	if handle := world.device.CurrentStore(); handle.Err() != nil || handle.Ref().Mode != StorageModeNetwork {
		t.Fatalf("the store before the move: %+v, %v", handle.Ref(), handle.Err())
	}
	world.device.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	if ref, err := world.device.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || ref.Mode != StorageModeHosted {
		t.Fatalf("the move to hosted: %+v, %v", ref, err)
	}
	handle := &StorageStoreHandle{
		ref: StorageStoreRef{Mode: StorageModeHosted},
		evs: StorageEndpoint{Url: "https://evs.example/base", Transport: world.hosted},
		gkm: StorageEndpoint{Url: "https://gkm.example", Transport: world.hosted},
	}
	followedStoreHandle(world.device, handle)
	world.client = &http.Client{Transport: handle.evs.Transport}
	world.serves = map[Id]error{}
	moved := func(_ *Sidecar, _ context.Context, repoId Id) (bool, error) {
		return world.hosted.movedAway("/evs/v1/repos/" + evsUrlId(repoId)), nil
	}
	world.device.storageFollow().moved = moved
	for _, transport := range []http.RoundTripper{handle.evs.Transport, handle.gkm.Transport} {
		transport.(*storageFollowTransport).moved = moved
		transport.(*storageFollowTransport).serves = func(_ *Sidecar, _ context.Context, repoId Id) (bool, error) {
			world.stateLock.Lock()
			err, says := world.serves[repoId]
			world.stateLock.Unlock()
			return says && err == nil || !says && world.hosted.serves("/evs/v1/repos/"+evsUrlId(repoId)), err
		}
		transport.(*storageFollowTransport).arrives = func(_ *Sidecar, _ context.Context, repoId Id) (bool, bool) {
			world.stateLock.Lock()
			world.arrivalAsks += 1
			world.stateLock.Unlock()
			path := "/evs/v1/repos/" + evsUrlId(repoId)
			return world.hosted.arriving(path), world.hosted.serves(path)
		}
	}
	keys, err := NewGkmApi(&GkmApiArgs{GkmUrl: handle.gkm.Url, Transport: handle.gkm.Transport, ServiceToken: newGkmTestTokens().serviceToken})
	if err != nil {
		t.Fatal(err)
	}
	world.keys = keys
	return world
}

// Has wait pass for the holder device follows: its silence began that much earlier.
func storageFollowTestPass(device *Sidecar, wait time.Duration) {
	follow := device.storageFollow()
	follow.stateLock.Lock()
	defer follow.stateLock.Unlock()
	follow.silentSince = follow.silentSince.Add(-wait)
}

// What the hosted evs says of repoId from now on: that it serves it, or err.
func (self *storageFollowTestWorld) serve(repoId Id, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.serves[repoId] = err
}

// A gkm's answers for repoId and its group as a real one gives them: name in each statement it has, 403 for a group whose
// repo it does not hold or has no form of, 404 for such a repo, and 412 with the winner for a generation that another
// made.
func storageFollowTestGkm(name string, repoId Id, groupId Id, placed *bool, formed *bool) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		reply := func(message proto.Message) {
			body, _ := proto.Marshal(message)
			w.Write(body)
		}
		signed := []*bridge.Signed{{Body: []byte(name)}}
		switch rest, ofGroup := strings.CutPrefix(request.URL.Path, "/gkm/groups/"+gkmUrlId(groupId)); {
		case ofGroup && !(*placed && *formed):
			w.WriteHeader(http.StatusForbidden)
		case ofGroup && request.Method == http.MethodGet:
			reply(&protocol.GkmGenerationsReply{Generations: signed})
		case ofGroup && strings.HasPrefix(rest, "/gen/"):
			w.WriteHeader(http.StatusPreconditionFailed)
			io.WriteString(w, name+"'s winner")
		case !*placed || request.URL.Path != "/gkm/repos/"+gkmUrlId(repoId)+"/forms":
			w.WriteHeader(http.StatusNotFound)
		case *formed:
			reply(&protocol.GkmFormsReply{Forms: signed})
		}
	}
}

// One call as an evs or gkm client makes it, and its answer.
func (self *storageFollowTestWorld) call(t *testing.T, method string, path string, body string) (int, string, error) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, "https://evs.example/base"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer a hosted token")
	request.Header.Set("DPoP", "a hosted proof")
	response, err := self.client.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(answer), nil
}

// Ends the holder's listening under every mark but these.
func (self *storageFollowTestWorld) listen(marks ...string) {
	self.stateLock.Lock()
	self.marks = marks
	self.stateLock.Unlock()
	self.holder.goAway()
	self.holder.comeBack()
}

// A repo that moved up is read and written at the hosted store alone. One that has not, or is still arriving there,
// is its old holder's for a read and a write, sent without the credentials meant for the hosted store, until it
// moves.
func TestStorageFollowReadsAndWritesWhatHasNotMovedAtItsHolder(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	world := newStorageFollowTestWorld(t)
	moved, waiting := "/evs/v1/repos/"+evsUrlId(NewId()), "/evs/v1/repos/"+evsUrlId(NewId())
	world.hosted.set(moved, served)
	world.left.set(moved, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	world.left.set(waiting, served)

	// what moved is the hosted store's alone
	if status, answer, err := world.call(t, http.MethodGet, moved+"/refs", ""); err != nil || status != http.StatusOK || answer != "hosted" {
		t.Fatalf("a repo that moved: %d %q, %v", status, answer, err)
	}
	if calls := world.left.took(); len(calls) != 0 {
		t.Fatalf("a repo that moved was asked of its old holder: %v", calls)
	}
	world.hosted.took()

	// what has not is the holder's, for a read and a write
	for _, path := range []string{waiting + "/refs", waiting + "/push"} {
		if status, answer, err := world.call(t, http.MethodPost, path, "what is sent"); err != nil || status != http.StatusOK || answer != "left" {
			t.Fatalf("%s before its move: %d %q, %v", path, status, answer, err)
		}
	}
	world.left.stateLock.Lock()
	for i, header := range world.left.headers {
		if header.Get("Authorization") != "" || header.Get("DPoP") != "" || world.left.bodies[i] != "what is sent" {
			t.Errorf("the old holder's call %d, %s: %v, body %q", i, world.left.calls[i], header, world.left.bodies[i])
		}
	}
	world.left.stateLock.Unlock()
	if calls := world.hosted.took(); len(calls) != 1 {
		t.Fatalf("the hosted store was asked again for what the holder answered: %v", calls)
	}

	// arriving in the hosted store is not there yet
	arriving := "/evs/v1/repos/" + evsUrlId(NewId())
	world.hosted.set(arriving, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	world.left.set(arriving, served)
	if _, answer, err := world.call(t, http.MethodGet, arriving+"/refs", ""); err != nil || answer != "left" {
		t.Fatalf("a repo that is arriving: %q, %v", answer, err)
	}

	// once it moved the hosted store answers, and the holder is not asked any more
	world.hosted.set(waiting, served)
	world.left.set(waiting, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	world.left.took()
	for range 2 {
		if _, answer, err := world.call(t, http.MethodGet, waiting+"/refs", ""); err != nil || answer != "hosted" {
			t.Fatalf("after its move: %q, %v", answer, err)
		}
	}
	if calls := world.left.took(); len(calls) != 0 {
		t.Fatalf("the old holder was asked %v after the repo moved", calls)
	}

	// a write that waits out the repo's cut is told so, and another refusal of the hosted store's stands
	moving, frozen := "/evs/v1/repos/"+evsUrlId(NewId()), "/evs/v1/repos/"+evsUrlId(NewId())
	world.left.set(moving, protocol.EvsRefusalCode_EVS_REFUSAL_MOVING)
	world.hosted.set(frozen, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	for path, want := range map[string]protocol.EvsRefusalCode{
		moving: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, frozen: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED,
	} {
		status, answer, err := world.call(t, http.MethodPost, path+"/push", "")
		reply := &protocol.EvsRefusalReply{}
		if err != nil || status != http.StatusConflict || proto.Unmarshal([]byte(answer), reply) != nil || reply.GetCode() != want {
			t.Fatalf("a refusal: %d %v, want %v, %v", status, reply.GetCode(), want, err)
		}
	}

	// a repo made since is placed in the hosted store, and one nobody holds is not found
	world.left.took()
	fresh := "/evs/v1/repos/" + evsUrlId(NewId())
	if status, _, err := world.call(t, http.MethodPut, fresh, "a new repo"); err != nil || status != http.StatusNotFound || len(world.left.took()) != 0 {
		t.Fatalf("a repo made since went to the old holder: %d, %v", status, err)
	}
	if status, _, err := world.call(t, http.MethodGet, fresh+"/refs", ""); err != nil || status != http.StatusNotFound {
		t.Fatalf("a repo nobody holds: %d, %v", status, err)
	}
}

// A repo the old holder answered for last is the hosted store's alone from the moment that one serves it: a holder that came
// back from an older copy of its store, before the repo's cut, takes no write to it, and one that is off keeps nobody from it.
// Where the hosted store does not answer, nothing goes to the holder on its earlier word.
func TestStorageFollowWritesNothingToAHolderTheRepoHasLeft(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	world := newStorageFollowTestWorld(t)
	repoId, awayId, unsaidId := NewId(), NewId(), NewId()
	path := func(repoId Id) string { return "/evs/v1/repos/" + evsUrlId(repoId) }
	push := func(repoId Id) (string, error) {
		_, answer, err := world.call(t, http.MethodPost, path(repoId)+"/push", "what is written")
		return answer, err
	}
	for _, id := range []Id{repoId, awayId, unsaidId} {
		world.left.set(path(id), served)
		if answer, err := push(id); err != nil || answer != "left" {
			t.Fatalf("a repo that has not moved: %q, %v", answer, err)
		}
	}
	world.left.took()

	// the repo moved, and the holder's older copy still takes what is written to it
	world.hosted.set(path(repoId), served)
	if answer, err := push(repoId); err != nil || answer != "hosted" {
		t.Fatalf("a write after the repo's move: %q, %v", answer, err)
	}
	// evs does not say whether it holds the repo: its answer to the write does
	world.serve(unsaidId, errors.New("no right to read there"))
	world.hosted.set(path(unsaidId), served)
	if answer, err := push(unsaidId); err != nil || answer != "hosted" {
		t.Fatalf("a write to a repo of which evs does not say where it is: %q, %v", answer, err)
	}
	if calls := world.left.took(); len(calls) != 0 {
		t.Fatalf("the holder took %v of repos that left it", calls)
	}

	// the holder went off for good once it had moved the repo
	world.hosted.set(path(awayId), served)
	world.listen()
	if answer, err := push(awayId); err != nil || answer != "hosted" {
		t.Fatalf("a repo that moved, its old holder off: %q, %v", answer, err)
	}
}

// The hosted evs cannot be asked where a group's repo is, which it said before was not there: nothing of the group goes to the
// holder on that earlier word, and the hosted gkm's refusal is not taken for one of no right. Where evs refuses to say, the
// hosted gkm's word stands.
func TestStorageFollowWritesNoKeysOnTheHostedStoresEarlierWord(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	repoId, groupId := NewId(), NewId()
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	yes, there := true, false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, groupId, &there, &there)
	world.left.gkm = storageFollowTestGkm("left", repoId, groupId, &yes, &yes)
	claim := func() error {
		return world.keys.ClaimGeneration(t.Context(), repoId, groupId, 1, &bridge.Signed{})
	}
	if lost, ok := GkmErrorOf(claim()); !ok || string(lost.Winner) != "left's winner" {
		t.Fatalf("a claim before the repo's move: %v", lost)
	}
	world.left.took()

	away := errors.New("the hosted store does not answer")
	world.serve(repoId, away)
	if err := claim(); !errors.Is(err, away) || !gkmUnreachable(t.Context(), err) {
		t.Fatalf("a claim while the hosted store does not say where the repo is: %v", err)
	}
	there = true
	world.serve(repoId, &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
	if lost, ok := GkmErrorOf(claim()); !ok || string(lost.Winner) != "hosted's winner" {
		t.Fatalf("a claim where the hosted store refuses to say: %v", lost)
	}
	if calls := world.left.took(); len(calls) != 0 {
		t.Fatalf("the old holder took %v on an earlier word", calls)
	}
}

// The app has just started, and the hosted evs cannot be asked yet where a group's repo is: the hosted gkm's 403, which it
// gives for the group of any repo it does not hold, is not handed on as a refusal of this device. An evs that refuses for now
// is waited out as gkm is, by its own status and time.
func TestStorageFollowTakesNoRefusalOfKeysWhereItCouldNotAsk(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	repoId, groupId := NewId(), NewId()
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	yes, no := true, false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, groupId, &no, &no)
	world.left.gkm = storageFollowTestGkm("left", repoId, groupId, &yes, &yes)
	claim := func() error {
		return world.keys.ClaimGeneration(t.Context(), repoId, groupId, 1, &bridge.Signed{})
	}
	away := errors.New("the hosted store does not answer")
	world.serve(repoId, away)
	if err := claim(); !errors.Is(err, away) || !gkmUnreachable(t.Context(), err) {
		t.Fatalf("the first claim, the hosted store not to be asked: %v", err)
	}
	world.serve(repoId, &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, RetryAfter: 1500 * time.Millisecond})
	if refused, ok := GkmErrorOf(claim()); !ok || refused.Status != http.StatusServiceUnavailable || refused.RetryAfter != 2*time.Second {
		t.Fatalf("a claim while the hosted store answers 503: %v", refused)
	}
	if calls := append(world.left.took(), world.hosted.took()...); len(calls) != 0 {
		t.Fatalf("calls went out with nobody to say where the repo is: %v", calls)
	}
}

// A repo that comes to the hosted store in the middle of a call, after that store said that it is not there: the call is
// answered by the store that has it, body and all, and does not say that the repo is not there.
func TestStorageFollowAnswersACallThatARepoMovedUnder(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	for _, beforeAsk := range []bool{true, false} {
		world := newStorageFollowTestWorld(t)
		repoId := NewId()
		path := "/evs/v1/repos/" + evsUrlId(repoId)
		world.left.set(path, served)
		moves := func() {
			world.hosted.set(path, served)
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
		}
		transport := world.client.Transport.(*storageFollowTransport)
		transport.serves = func(*Sidecar, context.Context, Id) (bool, error) {
			// the repo comes before the ask, or right after its answer
			serves := beforeAsk
			moves()
			return serves, nil
		}
		status, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written")
		if err != nil || status != http.StatusOK || answer != "hosted" {
			t.Fatalf("a repo that came before the ask %t: %d %q, %v", beforeAsk, status, answer, err)
		}
		world.hosted.stateLock.Lock()
		if bodies := world.hosted.bodies; len(bodies) != 2 || bodies[1] != "what is written" {
			t.Errorf("a repo that came before the ask %t: the hosted store was sent %q", beforeAsk, bodies)
		}
		world.hosted.stateLock.Unlock()
	}
}

// Each process of the hosted store keeps for some seconds its answer that a repo is not there, or is arriving, and one still
// gives it after the repo moved, as the repo's holder says: the call says that the repo is moving, at first as after a read at
// that holder, and is the hosted store's as soon as it serves the repo. What a repo lacks that came meanwhile is not there.
func TestStorageFollowSaysThatARepoStillMovesUntilTheHostedStoreSaysThatItCame(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	for _, code := range []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING} {
		for _, readBefore := range []bool{false, true} {
			world := newStorageFollowTestWorld(t)
			path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
			world.hosted.set(path, code)
			if readBefore {
				world.left.set(path, served)
				if _, answer, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || answer != "left" {
					t.Fatalf("a repo that has not moved: %q, %v", answer, err)
				}
			}
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
			var offline *EvsHolderOfflineError
			if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("a repo that moved, the hosted store at its earlier %s, read before %t: %d, %v", code, readBefore, status, err)
			}
			world.hosted.set(path, served)
			if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "hosted" {
				t.Fatalf("once the hosted store says that it holds the repo: %q, %v", answer, err)
			}
		}
	}

	world := newStorageFollowTestWorld(t)
	path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	asked := 0
	world.client.Transport.(*storageFollowTransport).serves = func(*Sidecar, context.Context, Id) (bool, error) {
		asked += 1
		return 1 < asked, nil
	}
	if status, _, err := world.call(t, http.MethodGet, path+"/refs/0/snapshot", ""); err != nil || status != http.StatusNotFound || asked != 2 {
		t.Fatalf("a snapshot that a repo lacks which came under the call: %d, %v, after %d asks", status, err, asked)
	}
}

// A repo that the hosted store was seen to serve, and that one of its processes still calls arriving for some seconds, is said
// to be moving, so that a write is held for later and not refused for good; so it is on a device that follows no holder. That
// it moved away since is the answer. A call that its caller took back while the store was asked says nothing of the repo.
func TestStorageFollowSaysThatARepoStillMovesWhereAProcessCallsItArriving(t *testing.T) {
	const served, arriving = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
	for _, follows := range []bool{true, false} {
		world := newStorageFollowTestWorld(t)
		path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
		requireMoving := func(what string) {
			t.Helper()
			var offline *EvsHolderOfflineError
			if status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written"); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("follows %t, %s: %d, %v", follows, what, status, err)
			}
		}
		if follows {
			world.hosted.set(path, arriving)
			world.left.set(path, served)
			if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "left" {
				t.Fatalf("a repo that has not moved: %q, %v", answer, err)
			}
			world.hosted.set(path, served)
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
		} else {
			world.record(t, func(record *StorageStateRecord) { record.StoreFollowed = nil })
			world.client.Transport.(*storageFollowTransport).serves = func(*Sidecar, context.Context, Id) (bool, error) {
				world.hosted.set(path, arriving)
				return true, nil
			}
			requireMoving("the call it came under")
			world.hosted.set(path, served)
		}
		if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "hosted" {
			t.Fatalf("follows %t: a repo that came: %q, %v", follows, answer, err)
		}
		world.left.took()
		world.hosted.set(path, arriving)
		requireMoving("a process that calls it arriving")
		if follows {
			world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
			if status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || status != http.StatusConflict {
				t.Fatalf("a repo that moved away since: %d, %v", status, err)
			}
		}
		if calls := world.left.took(); len(calls) != 0 {
			t.Fatalf("follows %t: the old holder was asked %v of a repo that left it", follows, calls)
		}
		if _, followed := world.device.storeFollowed(); followed != follows {
			t.Fatalf("follows %t: afterwards %t", follows, followed)
		}
	}

	world := newStorageFollowTestWorld(t)
	path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
	world.hosted.set(path, arriving)
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	world.client.Transport.(*storageFollowTransport).serves = func(_ *Sidecar, ctx context.Context, _ Id) (bool, error) {
		cancel()
		return false, ctx.Err()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://evs.example/base"+path+"/refs", nil)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := world.client.Do(request); !errors.Is(err, context.Canceled) {
		if err == nil {
			response.Body.Close()
		}
		t.Fatalf("a call that was taken back: %v", err)
	}
}

// The authority of a device whose config names the network's devices.
type storageFollowTestNames struct {
	*storageJoinTestAuthority
	names map[Id]string
}

// See SidecarClientNameAuthority.
func (self *storageFollowTestNames) ClientNames() map[Id]string {
	return self.names
}

// A process of the hosted store can call a repo arriving for some seconds after the move is over: a write to a repo that was
// seen there says that it is still moving, as before that end, and nobody is followed for it. The holder's name, read only
// then, makes its store no other, whose move would be nothing that this device saw or shows.
func TestStorageFollowSaysThatARepoStillMovesRightAfterItsMove(t *testing.T) {
	const served, arriving = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
	world := newStorageFollowTestWorld(t)
	device := world.device
	path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
	world.record(t, func(record *StorageStateRecord) { record.StoreFollowed, record.StoreFollowedHeardMs = nil, 0 })
	device.storageFollow().beginAgain()
	world.hosted.set(path, arriving)
	world.left.set(path, served)
	if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "left" {
		t.Fatalf("a repo that has not moved: %q, %v", answer, err)
	}
	world.hosted.set(path, served)
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "hosted" {
		t.Fatalf("a repo that came: %q, %v", answer, err)
	}
	store, followed := device.storeFollowed()
	if !followed {
		t.Fatal("the move is not followed")
	}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	device.endStoreFollowed(store, &SidecarMigration{
		MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationDone,
	})
	if !world.over(t) {
		t.Fatal("the move is not known to be over")
	}
	world.left.took()
	world.hosted.set(path, arriving)
	for _, name := range []string{"", "nas", "the shelf"} {
		device.authorities.authority = &storageFollowTestNames{
			storageJoinTestAuthority: &storageJoinTestAuthority{state: device.authority().(configStateAuthority).configVerifiedState()},
			names:                    map[Id]string{world.holder.holderId: name},
		}
		var offline *EvsHolderOfflineError
		if status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written"); !errors.As(err, &offline) || !offline.Moving {
			t.Fatalf("a process that calls the repo arriving after the move, its holder named %q: %d, %v", name, status, err)
		}
		if _, _, shown := device.followedStoreDone(); !shown {
			t.Fatalf("the end of the move is shown no more, its holder named %q", name)
		}
	}
	if _, followed := device.storeFollowed(); followed || len(world.left.took()) != 0 {
		t.Fatalf("after the move its store is followed %t, or its holder was asked", followed)
	}
	world.hosted.set(path, served)
	if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "hosted" {
		t.Fatalf("once every process has read the repo anew: %q, %v", answer, err)
	}
}

// The restore of a repo that the hosted store was seen to serve is answered from that store's cluster, so its word that the
// repo has no keys yet stands, as the re-seed of a lost store reads it, while a write is said to be moving still; so it is on
// a device that follows no holder.
func TestStorageFollowLeavesARestoresAnswerAsItIs(t *testing.T) {
	const served, keying = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
	for _, follows := range []bool{true, false} {
		world := newStorageFollowTestWorld(t)
		path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
		world.hosted.set(path, keying)
		world.client.Transport.(*storageFollowTransport).serves = func(*Sidecar, context.Context, Id) (bool, error) { return true, nil }
		if !follows {
			world.record(t, func(record *StorageStateRecord) { record.StoreFollowed = nil })
		}
		var offline *EvsHolderOfflineError
		write := func(when string) {
			t.Helper()
			if status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written"); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("follows %t, a write %s: %d, %v", follows, when, status, err)
			}
		}
		write("under which the repo came")
		status, answer, err := world.call(t, http.MethodPost, path+"/restore", "")
		reply := &protocol.EvsRefusalReply{}
		if err != nil || status != http.StatusConflict || proto.Unmarshal([]byte(answer), reply) != nil || reply.GetCode() != keying {
			t.Fatalf("follows %t, a restore: %d %v, %v", follows, status, reply.GetCode(), err)
		}
		write("after the restore")
		world.hosted.set(path, served)
		if status, answer, err := world.call(t, http.MethodPost, path+"/restore", ""); err != nil || status != http.StatusOK || answer != "hosted" {
			t.Fatalf("follows %t, a restore that is done: %d %q, %v", follows, status, answer, err)
		}
	}
}

// A holder at its cap or with no room left refuses a write to a repo that it holds: that is the call's answer, and not that
// the repo is not there.
func TestStorageFollowSaysThatItsHolderIsFull(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	named, unnamed := "/evs/v1/repos/"+evsUrlId(world.named(t, newTestConfigNet(t))), "/evs/v1/repos/"+evsUrlId(NewId())
	full := func(path string) {
		t.Helper()
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT)
		status, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written")
		reply := &protocol.EvsRefusalReply{}
		if err != nil || status != http.StatusForbidden || proto.Unmarshal([]byte(answer), reply) != nil ||
			reply.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT {
			t.Fatalf("a write to a holder that is full: %d %v, %v", status, reply.GetCode(), err)
		}
	}
	full(named)
	full(unnamed)
	world.hosted.took()
	full(unnamed)
	if calls := world.hosted.took(); len(calls) != 0 {
		t.Fatalf("the hosted store was sent the write again: %v", calls)
	}
	// one that has no right there may have it in the hosted store
	world.left.set(unnamed, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if status, _, err := world.call(t, http.MethodPost, unnamed+"/push", "what is written"); err != nil || status != http.StatusNotFound {
		t.Fatalf("a write the holder refuses to this device: %d, %v", status, err)
	}
}

// A device that reads a repo at its holder and was given the right to write there since the move began: the holder's log does
// not know of it, and each of its writes says that the repo is still moving, also right after a read, not that there is none.
func TestStorageFollowSaysThatARepoStillMovesAfterAReadOfIt(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	world := newStorageFollowTestWorld(t)
	path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
	for i := range 2 {
		world.left.set(path, served)
		if status, answer, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusOK || answer != "left" {
			t.Fatalf("read %d of a repo that has not moved: %d %q, %v", i, status, answer, err)
		}
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		world.hosted.took()
		var offline *EvsHolderOfflineError
		if status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written"); !errors.As(err, &offline) || !offline.Moving {
			t.Fatalf("write %d, which the holder's log does not admit: %d, %v", i, status, err)
		}
		if calls := world.hosted.took(); len(calls) != 0 {
			t.Fatalf("write %d went to the store that does not hold the repo: %v", i, calls)
		}
	}
}

// A holder whose app ends with a call in hand, before its answer, may have done what the call asked: the call ends as one
// with no answer, which its client sends again as it was, and not by the hosted store's word that the repo is not there.
func TestStorageFollowTakesNoLostAnswerForARefusal(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	repoId := world.named(t, newTestConfigNet(t))
	func() {
		world.left.stateLock.Lock()
		defer world.left.stateLock.Unlock()
		world.left.breaks = true
	}()
	var offline *EvsHolderOfflineError
	status, _, err := world.call(t, http.MethodPost, "/evs/v1/repos/"+evsUrlId(repoId)+"/push", "what is written")
	if err == nil || errors.As(err, &offline) {
		t.Fatalf("a write whose holder ended before it answered: %d, %v", status, err)
	}
	if calls := world.left.took(); len(calls) != 1 {
		t.Fatalf("the holder was sent the write as %v", calls)
	}

	no := false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &no, &no)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	err = world.keys.ClaimGeneration(t.Context(), repoId, repoId, 1, &bridge.Signed{})
	if _, refused := GkmErrorOf(err); err == nil || refused || !gkmUnreachable(t.Context(), err) {
		t.Fatalf("a claim whose holder ended before it answered: %v", err)
	}
	if calls := world.left.took(); len(calls) != 1 {
		t.Fatalf("the holder was sent the claim as %v", calls)
	}
}

// The deletion of a repo that has not moved goes to its holder too, after the log took it and marks the repo deleted (§11.12).
// While the holder does not answer, ends before it does or refuses this device, the hosted store's word that the repo is not
// there would have the person told that it is gone, and its keys dropped, with its content still at the holder. One that the
// holder does not hold either is nowhere.
func TestStorageFollowDeletesARepoWhereItIs(t *testing.T) {
	for _, c := range []struct {
		name string
		// what the holder does from now on, path being the repo's
		holder func(world *storageFollowTestWorld, path string)
		// its answer to the deletion, 0 where there is none and the deletion is not done
		status int
		// the deletion waits for the repo's move
		moving bool
	}{
		{name: "away", holder: func(world *storageFollowTestWorld, path string) { world.listen() }},
		{name: "ending before it answers", holder: func(world *storageFollowTestWorld, path string) {
			world.left.stateLock.Lock()
			defer world.left.stateLock.Unlock()
			world.left.breaks = true
		}},
		{name: "refusing this device", moving: true, holder: func(world *storageFollowTestWorld, path string) { world.left.refuseAll() }},
		// the hosted store's word that it is not there is then an earlier one, which a process of that store still keeps
		{name: "that moved the repo", moving: true, holder: func(world *storageFollowTestWorld, path string) {
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
		}},
		{name: "without the repo", status: http.StatusNotFound, holder: func(world *storageFollowTestWorld, path string) {}},
		{name: "serving the repo", status: http.StatusOK, holder: func(world *storageFollowTestWorld, path string) {
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
		}},
	} {
		// a device that went over with the holder's store, and one that joined in the middle of the move
		for _, joined := range []bool{false, true} {
			world := newStorageFollowTestWorld(t)
			network := newTestConfigNet(t)
			repoId := world.named(t, network)
			network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
				Header: network.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: true,
			})
			world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
			if joined {
				world.record(t, func(record *StorageStateRecord) {
					record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = nil, 0, nil
				})
				world.device.storageFollow().beginAgain()
			}
			path := "/evs/v1/repos/" + evsUrlId(repoId)
			world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
			c.holder(world, path)
			status, _, err := world.call(t, http.MethodDelete, path+"?now=1", "")
			var offline *EvsHolderOfflineError
			if (err != nil) != (c.status == 0) || status != c.status || (errors.As(err, &offline) && offline.Moving) != c.moving {
				t.Errorf("a holder %s, joined %t: the deletion answered %d, %v", c.name, joined, status, err)
			}
			if c.status != 0 {
				continue
			}
			// a read of the deleted repo asks for nothing that has to be somewhere
			if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusNotFound {
				t.Errorf("a holder %s, joined %t: a read of the deleted repo answered %d, %v", c.name, joined, status, err)
			}
		}
	}
}

// A person can restore a deleted repo until its time is over, and the old holder keeps it for that. evs is asked before the
// log is, so the hosted store's word that it has no such repo would have them told that it can't be restored, while the holder
// is away or refuses this device. The holder's own word stands, and so does the hosted store's on a repo that was deleted for
// good.
func TestStorageFollowRestoresADeletedRepoWhereItIs(t *testing.T) {
	for _, c := range []struct {
		name string
		// what the holder does from now on, path being the repo's
		holder func(world *storageFollowTestWorld, path string)
		// nobody can restore the repo any more
		forGood bool
		// what the restore is answered, 0 where it gets no answer
		status int
		// the repo is said to be still moving
		moving bool
		// the holder is said to be away, and to be the one that the storage is leaving
		left bool
	}{
		{name: "away", left: true, holder: func(world *storageFollowTestWorld, path string) { world.listen() }},
		{name: "refusing this device", moving: true, holder: func(world *storageFollowTestWorld, path string) { world.left.refuseAll() }},
		// the hosted store's word that it is not there is then an earlier one, which a process of that store still keeps
		{name: "that moved the repo", moving: true, holder: func(world *storageFollowTestWorld, path string) {
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
		}},
		{name: "that waits for the log's word", status: http.StatusConflict, holder: func(world *storageFollowTestWorld, path string) {
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		}},
		{name: "without the repo", status: http.StatusNotFound, holder: func(world *storageFollowTestWorld, path string) {}},
		{name: "of a repo deleted for good", forGood: true, status: http.StatusNotFound,
			holder: func(world *storageFollowTestWorld, path string) { world.left.refuseAll() }},
	} {
		// a device that went over with the holder's store, and one that joined in the middle of the move
		for _, joined := range []bool{false, true} {
			world := newStorageFollowTestWorld(t)
			network := newTestConfigNet(t)
			repoId := world.named(t, network)
			network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
				Header: network.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: c.forGood,
			})
			world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
			if joined {
				world.record(t, func(record *StorageStateRecord) {
					record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = nil, 0, nil
				})
				world.device.storageFollow().beginAgain()
			}
			path := "/evs/v1/repos/" + evsUrlId(repoId)
			world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
			c.holder(world, path)
			status, _, err := world.call(t, http.MethodPost, path+"/restore", "")
			var offline *EvsHolderOfflineError
			if status != c.status || errors.As(err, &offline) != (c.status == 0) || offline != nil && (offline.Moving != c.moving || offline.Left != c.left) {
				t.Errorf("a holder %s, joined %t: the restore answered %d, %v", c.name, joined, status, err)
			}
		}
	}
}

// A device that never used the store that moves up made each of its repos in the hosted one, so the hosted store's word that
// such a repo is not there ends its deletion too, though the holder could answer: a creation that was cut off is deleted with
// that holder off for good. A device that used that store may have made the repo there, and the deletion goes to the holder.
func TestStorageFollowAsksNoHolderToDeleteARepoItsDeviceMade(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	network := newTestConfigNet(t)
	repoId := world.named(t, network)
	network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: network.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: true,
	})
	world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	for _, c := range []struct{ follows, used bool }{{follows: true}, {}, {used: true}} {
		world.record(t, func(record *StorageStateRecord) {
			record.NetworkStoreUsed = &c.used
			if !c.follows {
				record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = nil, 0, nil
			}
		})
		world.device.storageFollow().beginAgain()
		world.left.took()
		status, _, err := world.call(t, http.MethodDelete, path+"?now=1", "")
		want := http.StatusNotFound
		if c.used {
			want = http.StatusOK
		}
		if calls := world.left.took(); err != nil || status != want || (len(calls) != 0) != c.used {
			t.Errorf("%+v: the deletion answered %d, %v, and the holder was asked %v", c, status, err, calls)
		}
		if _, follows := world.device.storeFollowed(); follows != (c.follows || c.used) {
			t.Errorf("%+v: the old store is followed %t", c, follows)
		}
	}
}

// The deletion of the last repo that has not moved cannot reach its holder, which is away, and every other repo stands in the
// hosted store: nothing is left to wait for, but the move is not known to be over, or the person who asks for the deletion
// again would be told that the repo is gone. One older than a holder is waited for, one of a repo that this device made in the
// hosted store and one of a repo that moved first hold nothing open.
func TestStorageFollowKnowsNoEndWhereADeletionMayWaitForItsHolder(t *testing.T) {
	const least = 200 * time.Millisecond
	for _, c := range []struct {
		name string
		// how long ago the repo was deleted, that this device never used the store that moves up, and that the hosted store was
		// seen to hold the repo
		ago        time.Duration
		neverThere bool
		landed     bool
		over       bool
	}{
		{name: "a deletion of just now"},
		{name: "a deletion of long ago", ago: DefaultSidecarStorageSettings().Migrate.MovedAnswerTime, over: true},
		{name: "a repo this device made in the hosted store", neverThere: true, over: true},
		{name: "a repo that moved before its deletion", landed: true, over: true},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			world := newStorageFollowTestWorld(t)
			device := world.device
			network := newTestConfigNet(t)
			repoId := world.named(t, network)
			// the store that moves up is the network's own, whose log this is
			world.record(t, func(record *StorageStateRecord) {
				genesis := network.log.State().genesisChain
				record.StoreFollowed.GenesisSha256 = genesis[:]
			})
			device.storageFollow().beginAgain()
			// the deletion is of now by this device's clock too, and the log goes on until it is as old as the case has it
			network.timeMs = max(network.timeMs, device.clock.Now().UnixMilli())
			network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
				Header: network.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: true,
			})
			network.timeMs += c.ago.Milliseconds()
			network.createRepo("another")
			device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
			store, _ := device.storeFollowed()
			if c.landed {
				device.storageFollow().setLanded(store, repoId)
			}
			used := !c.neverThere
			world.record(t, func(record *StorageStateRecord) { record.NetworkStoreUsed = &used })
			device.storageFollow().serves = func(*Sidecar, context.Context, Id) (bool, error) { return true, nil }
			path := "/evs/v1/repos/" + evsUrlId(repoId)
			world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
			world.listen()
			wait, _ := device.followStoreMove(t.Context(), least, time.Minute)
			storageFollowTestPass(device, wait)
			if _, follows := device.followStoreMove(t.Context(), least, time.Minute); follows || world.over(t) != c.over {
				t.Fatalf("the move is followed %t, and known to be over %t", follows, world.over(t))
			}
			status, _, err := world.call(t, http.MethodDelete, path+"?now=1", "")
			var offline *EvsHolderOfflineError
			if c.over && (err != nil || status != http.StatusNotFound) || !c.over && !errors.As(err, &offline) {
				t.Fatalf("the deletion asked for again: %d, %v", status, err)
			}
		}()
	}
}

// A device's disk that takes no new file while it is full.
type storageFollowTestDisk struct {
	SidecarStoreBackend
	full atomic.Bool
}

func (self *storageFollowTestDisk) CreateTemp() (SidecarStoreBackendFile, error) {
	if self.full.Load() {
		return nil, ErrSidecarStoreFailed
	}
	return self.SidecarStoreBackend.CreateTemp()
}

// A device that joined in the middle of the move and cannot keep that it follows it, its disk being full, says that the repo
// is still moving. The hosted store's 404 would have ended a deletion as done and dropped the repo's keys, its content still
// at the holder, and had a read told that there is no such repo. With room again the holder is asked.
func TestStorageFollowThatIsNotKeptSaysTheRepoStillMoves(t *testing.T) {
	for _, method := range []string{http.MethodDelete, http.MethodGet} {
		world := newStorageFollowTestWorld(t)
		disk := &storageFollowTestDisk{SidecarStoreBackend: world.device.instance.backend}
		world.device.instance.backend = disk
		network := newTestConfigNet(t)
		repoId := world.named(t, network)
		path := "/evs/v1/repos/" + evsUrlId(repoId)
		called := path + "/refs"
		if method == http.MethodDelete {
			network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
				Header: network.header(), RepoId: repoId.Bytes(), DeletionId: NewId().Bytes(), Now: true,
			})
			world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
			called = path + "?now=1"
		}
		world.record(t, func(record *StorageStateRecord) {
			record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = nil, 0, nil
		})
		world.device.storageFollow().beginAgain()
		world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)

		disk.full.Store(true)
		var offline *EvsHolderOfflineError
		if status, _, err := world.call(t, method, called, ""); !errors.As(err, &offline) || !offline.Moving || offline.HolderId != world.holder.holderId {
			t.Errorf("%s with a full disk: %d, %v", method, status, err)
		}
		if _, followed := world.device.storeFollowed(); followed {
			t.Errorf("%s with a full disk: the following reads as kept", method)
		}
		disk.full.Store(false)
		if status, answer, err := world.call(t, method, called, ""); err != nil || status != http.StatusOK || answer != "left" {
			t.Errorf("%s with room again: %d %q, %v", method, status, answer, err)
		}
	}
}

// A hosted store that answers 503 is asked once ahead of each try of a call: the call's own tries wait it out, and an ask
// with tries of its own took the time of the one it was made for.
func TestStorageFollowAsksAStoreThatIsBusyOnce(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	path := "/evs/v1/repos/" + evsUrlId(NewId())
	// as evs names a repo that is not there: a 404 without the code says nothing of it, and the call asks once more
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	// as evs says it: a 404 that names no reason is no answer about the repo, and is asked for once more
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	busy, asked := false, 0
	hosted := evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if busy {
			return syntheticResponse(request, http.StatusServiceUnavailable, "", nil), nil
		}
		return world.hosted.RoundTrip(request)
	})
	device.settings.Evs.ReadRetryWait = 0
	device.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if strings.Contains(request.URL.Path, "/evs/v1/") {
			asked += 1
			return hosted.RoundTrip(request)
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		return syntheticResponse(request, http.StatusOK, fmt.Sprintf(`{"access_token":"synthetic-service-token","expires_in":900,"scope":%q}`, form.Get("scope")), nil), nil
	}})
	installTestDpopSigner(t, device.sidecarApi)
	device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	device.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1})
	handle := &StorageStoreHandle{
		ref: StorageStoreRef{Mode: StorageModeHosted}, evs: StorageEndpoint{Url: "https://evs.example/base", Transport: hosted},
	}
	followedStoreHandle(device, handle)
	world.client = &http.Client{Transport: handle.evs.Transport}
	for range 2 {
		asked = 0
		if _, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written"); err != nil || answer != "left" || asked != 1 {
			t.Fatalf("a repo that has not moved: %q, %v, after %d asks", answer, err, asked)
		}
	}
	busy, asked = true, 0
	world.left.took()
	status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written")
	if err != nil || status != http.StatusServiceUnavailable || asked != 1 || len(world.left.took()) != 0 {
		t.Fatalf("while the hosted store answers 503: %d, %v, after %d asks", status, err, asked)
	}
}

// A store that moves up once more, after a move down: evs keeps the first stay's repo as moved, for good, and until its turn
// comes again the holder reads and writes it. Once the plan names the holder's store again, moved is the way to it.
func TestStorageFollowReadsWhatMovedDownBeforeAtItsHolder(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	world := newStorageFollowTestWorld(t)
	path := "/evs/v1/repos/" + evsUrlId(NewId())
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	world.left.set(path, served)
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPost} {
		if status, answer, err := world.call(t, method, path+"/push", "what is written"); err != nil || status != http.StatusOK || answer != "left" {
			t.Fatalf("a repo that came down before, until its turn: %d %q, %v", status, answer, err)
		}
	}
	world.device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if current := world.device.currentStoreRef(); storageRefHosted(current) {
		t.Fatalf("the store once the plan ended: %+v", current)
	}
	status, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written")
	reply := &protocol.EvsRefusalReply{}
	if err != nil || status != http.StatusConflict || proto.Unmarshal([]byte(answer), reply) != nil || reply.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_MOVED {
		t.Fatalf("a repo that moved down once the plan ended: %d %v, %v", status, reply.GetCode(), err)
	}
}

// A store left for the hosted one a second time, the first time's following cut short by a move down: what had moved then is
// at its holder again, a repo and its keys, and is read there until its turn.
func TestStorageFollowBeginsAnewWhenItsStoreMovesUpAgain(t *testing.T) {
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	world := newStorageFollowTestWorld(t)
	device, repoId, groupId := world.device, NewId(), NewId()
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	yes, no := true, false
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, groupId, &yes, &yes)
	world.left.gkm = storageFollowTestGkm("left", repoId, groupId, &yes, &yes)
	answers := func(step string, want string) {
		t.Helper()
		if _, answer, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || answer != want {
			t.Fatalf("%s the repo is read at %q, %v", step, answer, err)
		}
		generations, err := world.keys.Generations(t.Context(), repoId, groupId, 0)
		if err != nil || len(generations.GetGenerations()) != 1 || string(generations.GetGenerations()[0].GetBody()) != want {
			t.Fatalf("%s its keys are %v, %v", step, generations, err)
		}
	}
	world.hosted.set(path, served)
	answers("after its first move up", "hosted")

	// the plan ends in the middle of the move and what had moved goes down again, then she takes the plan once more
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	holderId := world.holder.holderId
	if ref, err := device.CompleteStoreJoin(world.holder.genesis); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
		t.Fatalf("the move down: %+v, %v", ref, err)
	}
	if _, followed := device.storeFollowed(); followed {
		t.Fatal("the store in use is followed too")
	}
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	world.left.set(path, served)
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, groupId, &no, &no)
	device.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	if ref, err := device.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || ref.Mode != StorageModeHosted {
		t.Fatalf("the second move up: %+v, %v", ref, err)
	}
	if _, followed := device.storeFollowed(); !followed {
		t.Fatal("the store left the second time is not followed")
	}
	answers("before its second move up", "left")
}

// What a repo that moved does not have is not there, whether its old holder is off or came back from an older copy.
func TestStorageFollowAsksNoHolderForWhatAMovedRepoLacks(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	network := newTestConfigNet(t)
	repoIds := []Id{NewId(), NewId()}
	for _, repoId := range repoIds {
		network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: network.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		world.serve(repoId, nil)
	}
	world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	world.left.set("/evs/v1/repos/", protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	lacks := func(what string, repoId Id) {
		t.Helper()
		status, answer, err := world.call(t, http.MethodGet, "/evs/v1/repos/"+evsUrlId(repoId)+"/refs/0/snapshot", "")
		if err != nil || status != http.StatusNotFound {
			t.Fatalf("%s: %d %q, %v", what, status, answer, err)
		}
	}
	lacks("a snapshot the moved repo lacks, its old holder on", repoIds[0])
	world.listen()
	lacks("a snapshot the moved repo lacks, its old holder off", repoIds[1])
	if calls := world.left.took(); len(calls) != 0 {
		t.Fatalf("the old holder was asked %v", calls)
	}
}

// A key group is read and written where its repo is: at the old holder until the hosted evs serves the repo, whether that
// repo is not there yet or is arriving, and at the hosted store from then on. The gkms' own answers do not tell: the hosted
// one refuses the group of a repo it does not hold as it refuses any other, and has no form of one that is arriving.
func TestStorageFollowSendsAKeyGroupsCallsWhereItsRepoIs(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	repoId, groupId := NewId(), NewId()
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	yes, placed, formed := true, false, false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, groupId, &placed, &formed)
	world.left.gkm = storageFollowTestGkm("left", repoId, groupId, &yes, &yes)
	answers := func(step string, want string) {
		t.Helper()
		generations, err := world.keys.Generations(t.Context(), repoId, groupId, 0)
		if err != nil || len(generations.GetGenerations()) != 1 || string(generations.GetGenerations()[0].GetBody()) != want {
			t.Fatalf("%s the group's generations are %v, %v", step, generations, err)
		}
		form, err := world.keys.LatestGroupForm(t.Context(), repoId)
		if err != nil || string(form.GetBody()) != want {
			t.Fatalf("%s the repo's form is %v, %v", step, form, err)
		}
		err = world.keys.ClaimGeneration(t.Context(), repoId, groupId, 1, &bridge.Signed{})
		if lost, ok := GkmErrorOf(err); !ok || lost.Status != http.StatusPreconditionFailed || string(lost.Winner) != want+"'s winner" {
			t.Fatalf("%s a claim that lost its generation: %v", step, err)
		}
	}
	answers("before the repo's move", "left")
	placed = true
	answers("while the repo arrives", "left")
	world.left.stateLock.Lock()
	for i, header := range world.left.headers {
		if header.Get("Authorization") != "" || header.Get("DPoP") != "" {
			t.Errorf("the old holder's call %d, %s: %v", i, world.left.calls[i], header)
		}
	}
	world.left.stateLock.Unlock()
	if calls := world.hosted.took(); len(calls) != 0 {
		t.Fatalf("the hosted store was asked for the keys of a repo it does not hold: %v", calls)
	}

	// the holder goes on answering a read after it freed the repo, and is not asked any more
	formed = true
	world.serve(repoId, nil)
	world.left.took()
	answers("after the repo's move", "hosted")
	if calls := world.left.took(); len(calls) != 0 {
		t.Fatalf("the old holder was asked for the keys of a repo that moved: %v", calls)
	}

	// a repo made since, whose first keys are still on their way, is the hosted store's alone
	freshId, freshGroupId := NewId(), NewId()
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: freshId, Role: GkmScopeRoleAdmin}})
	world.hosted.gkm = storageFollowTestGkm("hosted", freshId, freshGroupId, &yes, &yes)
	generations, err := world.keys.Generations(t.Context(), freshId, freshGroupId, 0)
	if err != nil || len(generations.GetGenerations()) != 1 || string(generations.GetGenerations()[0].GetBody()) != "hosted" {
		t.Fatalf("a repo made since has the generations %v, %v", generations, err)
	}

	// where evs does not say, a refusal of the hosted gkm's stands, and a repo that is not there is asked of the holder
	deniedId := NewId()
	world.serve(deniedId, &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: deniedId, Role: GkmScopeRoleAdmin}})
	no := false
	world.hosted.gkm = storageFollowTestGkm("hosted", deniedId, groupId, &no, &no)
	world.left.gkm = storageFollowTestGkm("left", deniedId, groupId, &yes, &yes)
	if _, err := world.keys.Generations(t.Context(), deniedId, groupId, 0); !IsGkmStatus(err, http.StatusForbidden) {
		t.Fatalf("a group the hosted store refuses: %v", err)
	}
	if form, err := world.keys.LatestGroupForm(t.Context(), deniedId); err != nil || string(form.GetBody()) != "left" {
		t.Fatalf("a repo that is not there: %v, %v", form, err)
	}
}

// While the old holder is away, a repo it still has is said to be behind it, and its keys unreachable, which is no
// refusal. A repo the network's log does not name is not there, whoever is away.
func TestStorageFollowSaysThatAnUnmovedReposHolderIsAway(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	network := newTestConfigNet(t)
	named := NewId()
	network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.header(), RepoId: named.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	world.listen()
	_, _, err := world.call(t, http.MethodGet, "/evs/v1/repos/"+evsUrlId(named)+"/refs", "")
	var offline *EvsHolderOfflineError
	if !errors.As(err, &offline) || offline.HolderId != world.holder.holderId {
		t.Fatalf("a repo whose holder is away: %v", err)
	}
	// its keys cannot be reached either, which seals from the keychain and is no refusal
	no := false
	world.hosted.gkm = storageFollowTestGkm("hosted", named, named, &no, &no)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: named, Role: GkmScopeRoleWrite}})
	if _, err := world.keys.Generations(t.Context(), named, named, 0); !errors.As(err, &offline) || !gkmUnreachable(t.Context(), err) {
		t.Fatalf("a key group whose holder is away: %v", err)
	}
	// one the network's log does not name is not there, whoever is away
	status, _, err := world.call(t, http.MethodGet, "/evs/v1/repos/"+evsUrlId(NewId())+"/refs", "")
	if err != nil || status != http.StatusNotFound {
		t.Fatalf("a repo that is not the network's: %d, %v", status, err)
	}
}

// The move is listed as its holder last told of it while the holder is away, which does not end it, and until the
// holder says that it is done.
func TestStorageFollowKeepsTheHoldersMoveUntilItIsDone(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	store, followed := device.storeFollowed()
	if !followed || *store.HolderId != world.holder.holderId {
		t.Fatalf("the store left is not followed: %+v", store)
	}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	move := &SidecarMigration{
		MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationRunning,
		Repos: []*SidecarMigrationRepo{{RepoId: NewId()}},
	}
	list := func() ([]*SidecarMigration, error) {
		t.Helper()
		driver, holderId, err := storageHolderDriver(device)
		if err != nil {
			t.Fatal(err)
		}
		if driver == nil {
			return nil, nil
		}
		if holderId != world.holder.holderId {
			t.Fatalf("the move's holder: %v", holderId)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		held, err := driver.Migrations(WithHolderWait(ctx))
		return device.noteHeldMigrations(held, err), err
	}
	world.left.stateLock.Lock()
	world.left.migrations = []*SidecarMigration{move}
	world.left.stateLock.Unlock()
	if held, err := list(); err != nil || len(held) != 1 || held[0].MigrationId != move.MigrationId {
		t.Fatalf("the move as its holder lists it: %+v, %v", held, err)
	}
	// away: the bar stays as it was
	world.listen()
	if held, err := list(); err == nil || len(held) != 1 || held[0].State != SidecarMigrationRunning {
		t.Fatalf("the move while its holder is away: %+v, %v", held, err)
	}
	if _, _, over := device.followedStoreDone(); over {
		t.Fatal("a holder that is away ended the move")
	}
	// the holder closed its store at the move's end, and says so under the mark moved
	done := move.clone()
	done.State = SidecarMigrationDone
	world.left.stateLock.Lock()
	world.left.migrations = []*SidecarMigration{done}
	world.left.stateLock.Unlock()
	world.listen(SocketStoreAppModeMoved)
	// a holder that was away is redialed a second on while somebody waits
	awaitTestState(t, "the move listed at its end", func() bool {
		held, err := list()
		if len(held) != 1 {
			t.Fatalf("the move is not listed at its end: %+v, %v", held, err)
		}
		return err == nil && held[0].State == SidecarMigrationDone
	})
	if _, followed := device.storeFollowed(); followed {
		t.Fatal("the store is followed after its move ended")
	}
	if last, holderId, over := device.followedStoreDone(); !over || last.MigrationId != move.MigrationId || holderId != world.holder.holderId {
		t.Fatalf("the move's last word: %+v of %v, %t", last, holderId, over)
	}
	if driver, _, err := storageHolderDriver(device); driver != nil || err != nil {
		t.Fatalf("a driver after the move: %v", err)
	}
	// nothing goes to the old holder any more
	world.left.set("/evs/v1/repos/", protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	world.left.took()
	status, _, err := world.call(t, http.MethodGet, "/evs/v1/repos/"+evsUrlId(NewId())+"/refs", "")
	if err != nil || status != http.StatusNotFound || len(world.left.took()) != 0 {
		t.Fatalf("a call after the move: %d, %v", status, err)
	}
}

// The holder is away from the moment this device goes over: it shows the move as its holder last listed it before.
func TestStorageFollowShowsTheMoveListedBeforeItWentOver(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	store, _ := device.storeFollowed()
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	move := &SidecarMigration{MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationRunning}
	// as before it went over
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreFollowed = nil }); err != nil {
		t.Fatal(err)
	}
	tracker := device.storeTracker()
	setInUse := func(inUse StorageStoreRef) {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.inUse = inUse
	}
	setInUse(store)
	device.noteHeldMigrations([]*SidecarMigration{move}, nil)
	setInUse(hosted)
	left := storageStateStoreRef(store)
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreFollowed = &left }); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{"away": ErrStorageHolderOffline, "names no move": nil} {
		if held := device.noteHeldMigrations(nil, err); len(held) != 1 || held[0].MigrationId != move.MigrationId {
			t.Errorf("a holder that is %s: %+v", what, held)
		}
	}
}

// The end of the move closes the way to the holder under a list that asks it: that list shows the move done.
func TestStorageFollowListsTheMoveThatEndedUnderIt(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	store, _ := device.storeFollowed()
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	done := &SidecarMigration{MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationDone}
	jobs := NewStorageMigrationJobs(t.Context(), nil)
	jobs.holderDriver = func(running *Sidecar) (*StorageMigrateDriver, Id, error) {
		transport := evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			if !HolderWaited(request.Context()) {
				t.Error("nobody waits for the holder in a list that a person looks at")
			}
			device.endStoreFollowed(store, done)
			return nil, net.ErrClosed
		})
		driver, err := NewStorageMigrateDriver(StorageEndpoint{Url: StorageServiceUrl, Transport: transport}, device.storageMigrateSettings())
		return driver, *store.HolderId, err
	}
	for range 2 {
		list, err := jobs.List(t.Context(), device)
		if err != nil || len(list.Migrations) != 1 || list.Migrations[0].Migration.MigrationId != done.MigrationId || list.Migrations[0].Migration.State != SidecarMigrationDone {
			t.Fatalf("the list the end came under: %+v, %v", list, err)
		}
	}
}

// A mover files in the network's log with a client of its own: its device has read what the move filed by the time the job is
// over, at which the person is told that the repo is there.
func TestStorageJobsEndHasTheMovesLogRead(t *testing.T) {
	world := newTestConfigRollbackWorld(t)
	client := world.client(nil)
	world.caughtUp(client)
	running := newTestSidecar(t)
	running.configFollower.Store(&SidecarConfigFollower{sidecar: running, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	ended := make(chan struct{}, 8)
	running.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventStorage {
			ended <- struct{}{}
		}
	})
	jobs, migration := NewStorageMigrationJobs(t.Context(), nil), &SidecarMigration{MigrationId: NewId(), State: SidecarMigrationDone}
	if _, err := jobs.run(running, newStorageMigrateDriverTestEngine(t), migration, func(context.Context) (*SidecarMigration, error) {
		world.net.admitMember(world.net.owner, testConfigId("d"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		world.publish()
		return migration, nil
	}); err != nil {
		t.Fatal(err)
	}
	for over := time.After(testSocketAwaitTimeout); jobs.state(running, migration).Running; {
		select {
		case <-ended:
		case <-over:
			t.Fatal("the job runs on")
		}
	}
	if position := client.appliedPosition(); position != world.net.n {
		t.Fatalf("at the job's end the device has read %d of the %d in the log", position, world.net.n)
	}
}

// A holder that stays away says no more of the move: it is over, and shown so, once the hosted store holds each repo of the
// log, but not in the moment in which the holder that ended it stops one listener and starts the other.
func TestStorageFollowReadsTheEndFromTheHostedStore(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	network := newTestConfigNet(t)
	device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	store, _ := device.storeFollowed()
	store.HolderId = &network.owner.sidecarId
	left := storageStateStoreRef(store)
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreFollowed = &left }); err != nil {
		t.Fatal(err)
	}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	moved, skipped := &SidecarMigrationRepo{RepoId: NewId(), Step: SidecarMigrationStepVerified}, &SidecarMigrationRepo{RepoId: NewId(), Step: SidecarMigrationStepSkipped}
	move := &SidecarMigration{
		MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationRunning,
		Repos: []*SidecarMigrationRepo{moved, skipped},
	}
	device.noteHeldMigrations([]*SidecarMigration{move}, nil)
	world.listen()
	const least = 200 * time.Millisecond
	wait, follows := device.followStoreMove(t.Context(), least, time.Minute)
	if !follows || wait != least {
		t.Fatalf("a holder that is away for a moment: asked again in %s, %t", wait, follows)
	}
	storageFollowTestPass(device, wait)
	if _, follows := device.followStoreMove(t.Context(), least, time.Minute); follows {
		t.Fatal("a holder that stays away is asked on, with every repo in the hosted store")
	}
	done, _, over := device.followedStoreDone()
	if !over || done.MigrationId != move.MigrationId || done.State != SidecarMigrationDone || done.Repos[0].Step != SidecarMigrationStepFreed ||
		done.Repos[1].Step != SidecarMigrationStepSkipped {
		t.Fatalf("the move the hosted store shows over: %+v, %t", done, over)
	}
}

// Has the holder list migrations to its devices from now on, or refuse this one where untold.
func (self *storageFollowTestStore) tell(untold bool, migrations ...*SidecarMigration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.untold, self.migrations = untold, migrations
}

// The world's device in network, whose log names the holder as the store indexer and names one repo, which is the answer.
func (self *storageFollowTestWorld) named(t *testing.T, network *testConfigNet) Id {
	t.Helper()
	nas := testConfigDevice{sidecarId: self.holder.holderId, memberId: network.owner.memberId, key: testConfigDeviceKey("nas")}
	network.admitDevice(network.owner, nas, 0)
	network.mustPost(network.owner, bridge.SignedType_SIGNED_INDEXER_SET, network.storeIndexerSet(nas))
	repoId := network.createRepo("named")
	self.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	self.device.setIdentity(nil, &SidecarIdentity{SidecarId: network.owner.sidecarId, IdentityPublicKey: network.owner.publicKey()})
	return repoId
}

// Has the device be one that is admitted to network only now.
func (self *storageFollowTestWorld) joins(t *testing.T, network *testConfigNet) {
	t.Helper()
	joined := network.device("joined since", network.owner.memberId)
	network.admitDevice(network.owner, joined, 0)
	self.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	self.device.setIdentity(nil, &SidecarIdentity{SidecarId: joined.sidecarId, IdentityPublicKey: joined.publicKey()})
}

// A device that joined network, whose log names a repo and no store indexer, as an island's does.
func (self *storageFollowTestWorld) joinsIsland(t *testing.T, network *testConfigNet) Id {
	t.Helper()
	repoId := network.createRepo("named")
	self.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	self.device.setIdentity(nil, &SidecarIdentity{SidecarId: network.owner.sidecarId, IdentityPublicKey: network.owner.publicKey()})
	self.record(t, func(record *StorageStateRecord) {
		record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = nil, 0, nil
	})
	self.device.storageFollow().beginAgain()
	return repoId
}

// Changes what the device keeps of the store it follows.
func (self *storageFollowTestWorld) record(t *testing.T, change func(record *StorageStateRecord)) {
	t.Helper()
	if err := self.device.updateStorageStateRecord(change); err != nil {
		t.Fatal(err)
	}
}

// Whether the store left is known to have moved up whole.
func (self *storageFollowTestWorld) over(t *testing.T) bool {
	t.Helper()
	record, err := self.device.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	return record.StoreFollowOver != nil
}

// A holder takes the mark moved once its move ended, so any answer under it is the end, also to a device it refuses and in a
// list that names no move.
func TestStorageFollowEndsAtAnyAnswerUnderTheMovedMark(t *testing.T) {
	for _, untold := range []bool{true, false} {
		world := newStorageFollowTestWorld(t)
		device := world.device
		// a repo of the log that never came to the hosted store, which would keep the following open
		world.named(t, newTestConfigNet(t))
		world.left.tell(untold)
		world.listen(SocketStoreAppModeMoved)
		awaitTestState(t, "the end of the following", func() bool {
			_, follows := device.followStoreMove(WithHolderWait(t.Context()), 200*time.Millisecond, time.Minute)
			return !follows
		})
		if _, followed := device.storeFollowed(); followed || !world.over(t) {
			t.Fatalf("a holder whose store closed, untold %t: followed %t, over %t", untold, followed, world.over(t))
		}
	}
}

// The person left a repo behind, or no device ever placed it: it never comes to the hosted store, and the holder's last list
// says so. The following ends without it, and does not take the move for over, since the repo may still be asked for.
func TestStorageFollowWaitsForNoRepoTheMoveGoesOnWithout(t *testing.T) {
	const least = 200 * time.Millisecond
	for _, listed := range []*SidecarMigrationRepo{
		{Step: SidecarMigrationStepSkipped}, {Step: SidecarMigrationStepFreed, Unplaced: true}, {Step: SidecarMigrationStepCopied},
	} {
		world := newStorageFollowTestWorld(t)
		device := world.device
		listed.RepoId = world.named(t, newTestConfigNet(t))
		// the config repo is hosted from the first: no device goes over before it is
		device.storageFollow().serves = func(_ *Sidecar, _ context.Context, repoId Id) (bool, error) { return repoId != listed.RepoId, nil }
		store, _ := device.storeFollowed()
		hosted := StorageStoreRef{Mode: StorageModeHosted}
		move := &SidecarMigration{
			MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationRunning, Repos: []*SidecarMigrationRepo{listed},
		}
		device.noteHeldMigrations([]*SidecarMigration{move}, nil)
		world.listen()
		wait, _ := device.followStoreMove(t.Context(), least, time.Minute)
		storageFollowTestPass(device, wait)
		_, follows := device.followStoreMove(t.Context(), least, time.Minute)
		if comes := listed.Step == SidecarMigrationStepCopied; follows != comes || world.over(t) {
			t.Fatalf("a repo at %q, unplaced %t: followed %t, over %t", listed.Step, listed.Unplaced, follows, world.over(t))
		}
	}
}

// A repo of the log that no list named and that never comes keeps the following open for as long as a holder tells how its
// move ended, and no longer. One that is there and refuses this device was heard, and its move may go on.
func TestStorageFollowEndsOnceItsHolderIsSilentForItsTime(t *testing.T) {
	const least = 200 * time.Millisecond
	world := newStorageFollowTestWorld(t)
	device := world.device
	world.named(t, newTestConfigNet(t))
	device.storageFollow().serves = func(*Sidecar, context.Context, Id) (bool, error) { return false, nil }
	heard := func(ago time.Duration) {
		t.Helper()
		world.record(t, func(record *StorageStateRecord) {
			record.StoreFollowedHeardMs = device.clock.Now().Add(-ago).UnixMilli()
		})
	}
	pass := func() bool {
		t.Helper()
		wait, _ := device.followStoreMove(t.Context(), least, time.Minute)
		storageFollowTestPass(device, wait)
		_, follows := device.followStoreMove(t.Context(), least, time.Minute)
		return follows
	}
	age := device.movedAnswerTime()
	heard(2 * age)
	world.left.tell(true)
	if !pass() {
		t.Fatal("a holder that refuses this device is taken for a silent one")
	}
	world.listen()
	if !pass() {
		t.Fatal("a holder that was heard just now is given up")
	}
	heard(age - time.Hour)
	if !pass() {
		t.Fatal("a holder is given up before its time")
	}
	heard(age)
	if pass() || world.over(t) {
		t.Fatalf("a holder that was silent for %s: still followed, or its move taken for over (%t)", age, world.over(t))
	}
}

// A device that joined the network while its store moves up never used that store: the log names its holder, so the device
// reads and writes there what has yet to move, and is told that a repo is away or still moving, never that there is none.
func TestStorageFollowIsBegunByADeviceThatJoinsInTheMiddle(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	repoId := world.named(t, newTestConfigNet(t))
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	joins := func() {
		t.Helper()
		world.record(t, func(record *StorageStateRecord) {
			record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = nil, 0, nil
		})
		device.storageFollow().beginAgain()
		world.left.took()
	}
	joins()
	// a repo that the log does not name is none, and has nobody followed
	if status, _, err := world.call(t, http.MethodGet, "/evs/v1/repos/"+evsUrlId(NewId())+"/refs", ""); err != nil || status != http.StatusNotFound {
		t.Fatalf("a repo that is not the network's: %d, %v", status, err)
	}
	if _, followed := device.storeFollowed(); followed || len(world.left.took()) != 0 {
		t.Fatal("a repo that is not the network's has the holder asked")
	}
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	if status, answer, err := world.call(t, http.MethodPost, path+"/refs", "a write"); err != nil || status != http.StatusOK || answer != "left" {
		t.Fatalf("a write in a repo that is still to move: %d %q, %v", status, answer, err)
	}
	world.left.stateLock.Lock()
	body := world.left.bodies[len(world.left.bodies)-1]
	world.left.stateLock.Unlock()
	if store, followed := device.storeFollowed(); !followed || *store.HolderId != world.holder.holderId || body != "a write" {
		t.Fatalf("after a call on a repo that is still to move: %+v, %t, body %q", store, followed, body)
	}

	// its keys too
	joins()
	yes, no := true, false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &no, &no)
	world.left.gkm = storageFollowTestGkm("left", repoId, repoId, &yes, &yes)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleWrite}})
	if generations, err := world.keys.Generations(t.Context(), repoId, repoId, 0); err != nil || len(generations.GetGenerations()) != 1 ||
		string(generations.GetGenerations()[0].GetBody()) != "left" {
		t.Fatalf("the keys of a repo that is still to move: %v, %v", generations, err)
	}

	// the holder's log stopped before this device was admitted
	joins()
	world.left.refuseAll()
	var offline *EvsHolderOfflineError
	if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); !errors.As(err, &offline) || !offline.Moving || offline.HolderId != world.holder.holderId {
		t.Fatalf("a holder that does not know this device: %d, %v", status, err)
	}
	if !StoreUnanswered(offline) {
		t.Fatal("a repo that is still moving reads as refused for good")
	}
	joins()
	world.listen()
	if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); !errors.As(err, &offline) || offline.Moving {
		t.Fatalf("a holder that is away: %d, %v", status, err)
	}
}

// A device that joins while an island moves up has no holder to ask: the log names no store indexer. The hosted store says
// which repos are on their way, and a read, a write, a lease and a call on the keys there say that the repo still moves, not
// that it does not exist or is none of this device's. Once the repo came they are answered there.
func TestStorageFollowSaysWhatAnIslandHasYetToBring(t *testing.T) {
	const leases = "/evs/v1/subscriptions"
	world := newStorageFollowTestWorld(t)
	repoId := world.joinsIsland(t, newTestConfigNet(t))
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	yes, no := true, false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &no, &no)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleWrite}})
	stillMoves := func(what string, err error) {
		t.Helper()
		var offline *EvsHolderOfflineError
		if !errors.As(err, &offline) || !offline.Moving || offline.HolderId != (Id{}) || !StoreUnanswered(err) {
			t.Fatalf("%s of a repo an island has yet to bring: %v", what, err)
		}
	}
	world.hosted.arrive(path)
	world.hosted.arrive(leases)
	for _, call := range []struct{ method, path string }{
		{method: http.MethodGet, path: path + "/refs"}, {method: http.MethodPost, path: path + "/push"}, {method: http.MethodPost, path: leases},
	} {
		_, _, err := world.call(t, call.method, call.path, "what is sent")
		stillMoves(call.method+" "+call.path, err)
	}
	for range 2 {
		_, err := world.keys.Generations(t.Context(), repoId, repoId, 0)
		stillMoves("the keys", err)
	}
	if world.arrivalAsks != 2 {
		t.Fatalf("the hosted evs was asked %d times of the repo whose keys were refused twice", world.arrivalAsks)
	}

	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	world.hosted.set(leases, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &yes, &yes)
	for _, call := range []string{path + "/push", leases} {
		if status, answer, err := world.call(t, http.MethodPost, call, "what is sent"); err != nil || status != http.StatusOK || answer != "hosted" {
			t.Fatalf("%s once the repo came: %d %q, %v", call, status, answer, err)
		}
	}
	if generations, err := world.keys.Generations(t.Context(), repoId, repoId, 0); err != nil || len(generations.GetGenerations()) != 1 {
		t.Fatalf("the keys once the repo came: %v, %v", generations, err)
	}
	if _, followed := world.device.storeFollowed(); followed || len(world.left.took()) != 0 {
		t.Fatalf("a device that joined an island's network follows a store: %t", followed)
	}
}

// Where no whole move brings the repo, the hosted store's refusal stands as it came: a repo of its own that is still to get
// its first key, one that is not there, and the keys of one this device has no right to, of which evs is asked once.
func TestStorageFollowTakesNoOtherRefusalForAnArrival(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	repoId := world.joinsIsland(t, newTestConfigNet(t))
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	no := false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &no, &no)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleWrite}})
	refusesKeys := func(what string, asks bool) {
		t.Helper()
		before := world.arrivalAsks
		_, err := world.keys.Generations(t.Context(), repoId, repoId, 0)
		if refusal, ok := GkmErrorOf(err); !ok || refusal.Status != http.StatusForbidden || before < world.arrivalAsks != asks {
			t.Fatalf("the keys of %s: %v, asked of evs %d times after %d", what, err, world.arrivalAsks, before)
		}
	}
	if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusNotFound {
		t.Fatalf("a repo that is not there: %d, %v", status, err)
	}
	refusesKeys("a repo that is not there", true)
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	status, answer, err := world.call(t, http.MethodPost, path+"/push", "a write")
	reply := &protocol.EvsRefusalReply{}
	if err != nil || status != http.StatusConflict || proto.Unmarshal([]byte(answer), reply) != nil || reply.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING {
		t.Fatalf("a repo without its first key: %d %v, %v", status, reply, err)
	}
	refusesKeys("a repo without its first key", true)
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	refusesKeys("a repo this device has no right to", true)
	refusesKeys("a repo this device has no right to, again", false)

	// it moves down and comes back: the hosted store's word that it arrives ends what was kept of it
	world.hosted.arrive(path)
	var offline *EvsHolderOfflineError
	if _, _, err := world.call(t, http.MethodGet, path+"/refs", ""); !errors.As(err, &offline) || !offline.Moving {
		t.Fatalf("a repo that comes back: %v", err)
	}
	if _, err := world.keys.Generations(t.Context(), repoId, repoId, 0); !errors.As(err, &offline) || !offline.Moving {
		t.Fatalf("the keys of a repo that comes back: %v", err)
	}
}

// A holder as its store answers a device that its log does not admit: its evs with 401, which is no word on the hosted store's
// token, and its gkm with 401, or with 403 where that log has the device's member. The repo and its keys are said to be moving,
// at each call. What the gkm's checks refuse at a holder that still has the repo for the device stays refused.
func TestStorageFollowSaysThatARepoStillMovesToADeviceItsHolderDoesNotAdmit(t *testing.T) {
	for _, keysStatus := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		world := newStorageFollowTestWorld(t)
		network := newTestConfigNet(t)
		repoId := world.named(t, network)
		path := "/evs/v1/repos/" + evsUrlId(repoId)
		// it joined since the move began
		world.joins(t, network)
		world.record(t, func(record *StorageStateRecord) { record.StoreFollowed, record.StoreFollowedHeardMs = nil, 0 })
		world.device.storageFollow().beginAgain()
		world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
		no := false
		world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &no, &no)
		world.left.gkm = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(keysStatus) }
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
		for i := range 2 {
			var offline *EvsHolderOfflineError
			if status, _, err := world.call(t, http.MethodPost, path+"/push", "what is written"); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("write %d at a holder that does not admit this device: %d, %v", i, status, err)
			}
			if _, err := world.keys.Generations(t.Context(), repoId, repoId, 0); !errors.As(err, &offline) || !offline.Moving || !gkmUnreachable(t.Context(), err) {
				t.Fatalf("read %d of the keys at a holder whose gkm answers %d: %v", i, keysStatus, err)
			}
		}

		world.left.gkm = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
		if err := world.keys.ClaimGeneration(t.Context(), repoId, repoId, 1, &bridge.Signed{}); !IsGkmStatus(err, http.StatusForbidden) {
			t.Fatalf("a claim that the holder's gkm refuses to a device it admits: %v", err)
		}
	}
}

// A repo that another device made once this one had joined was never at a holder whose log does not admit this device. What
// the hosted store says of it stands, or a repo whose creation was cut off, or is under way, reads as one that still moves.
func TestStorageFollowTakesNoRepoMadeSinceItsDeviceJoinedForOneToCome(t *testing.T) {
	for _, keysStatus := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		world := newStorageFollowTestWorld(t)
		network := newTestConfigNet(t)
		olderId := world.named(t, network)
		world.joins(t, network)
		madeId := network.createRepo("made since")
		world.device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
		older, made := "/evs/v1/repos/"+evsUrlId(olderId), "/evs/v1/repos/"+evsUrlId(madeId)
		world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: olderId, Role: GkmScopeRoleRead}, {RepoId: madeId, Role: GkmScopeRoleRead}})
		world.hosted.gkm = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
		world.left.gkm = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(keysStatus) }
		for _, path := range []string{older, made} {
			world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
		}
		for i := range 2 {
			var offline *EvsHolderOfflineError
			if status, _, err := world.call(t, http.MethodGet, older+"/refs", ""); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("read %d of the repo that is to come: %d, %v", i, status, err)
			}
			if _, err := world.keys.Generations(t.Context(), olderId, olderId, 0); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("read %d of the keys to come, at a holder whose gkm answers %d: %v", i, keysStatus, err)
			}
			if status, _, err := world.call(t, http.MethodGet, made+"/refs", ""); err != nil || status != http.StatusNotFound {
				t.Fatalf("read %d of the repo made since: %d, %v", i, status, err)
			}
			if _, err := world.keys.Generations(t.Context(), madeId, madeId, 0); !IsGkmStatus(err, http.StatusForbidden) {
				t.Fatalf("read %d of the keys of the repo made since, at a holder whose gkm answers %d: %v", i, keysStatus, err)
			}
		}
	}
}

// A device that joined while the one repo it calls is arriving follows the move too, or it would read and write nothing there
// until all of it came. A repo made since, whose first keys are on their way, is none of the holder's, and once the move is
// known to be over no holder is asked. A place that a whole move keeps for the repo, which the hosted store says, is no
// different: the log names whom to ask.
func TestStorageFollowIsBegunByADeviceThatJoinsWhileItsRepoArrives(t *testing.T) {
	const arriving = protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
	for _, c := range []struct {
		name                 string
		held, over, reserved bool
	}{
		{name: "the holder has it", held: true},
		{name: "a repo made since"},
		{name: "the move is over", held: true, over: true},
		{name: "the move keeps a place for it", held: true, reserved: true},
		{name: "a move that is over left it on its way", held: true, over: true, reserved: true},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			world := newStorageFollowTestWorld(t)
			path := "/evs/v1/repos/" + evsUrlId(world.named(t, newTestConfigNet(t)))
			ended := storageStateStoreRef(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &world.holder.holderId})
			world.record(t, func(record *StorageStateRecord) {
				record.StoreFollowed, record.StoreFollowedHeardMs = nil, 0
				if c.over {
					record.StoreFollowOver = &ended
				}
			})
			world.device.storageFollow().beginAgain()
			world.hosted.set(path, arriving)
			if c.reserved {
				world.hosted.arrive(path)
			}
			if c.held {
				world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
			}
			status, answer, err := world.call(t, http.MethodPost, path+"/push", "what is written")
			if err != nil {
				t.Fatal(err)
			}
			if c.held && !c.over {
				if status != http.StatusOK || answer != "left" {
					t.Fatalf("a repo that is arriving: %d %q", status, answer)
				}
			} else if reply := (&protocol.EvsRefusalReply{}); status != http.StatusConflict || proto.Unmarshal([]byte(answer), reply) != nil || reply.GetCode() != arriving {
				t.Fatalf("the hosted store's answer: %d %v", status, reply.GetCode())
			}
			if asked := len(world.left.took()) != 0; asked == c.over {
				t.Fatalf("the old holder was asked %t", asked)
			}
			if _, followed := world.device.storeFollowed(); followed == c.over {
				t.Fatalf("the move is followed %t", followed)
			}
		}()
	}
}

// Once the move is known to be over, what the hosted store does not have is nowhere: no holder is looked for, but for a
// repo that the store says is to come back up.
func TestStorageFollowIsNotBegunOnceItsMoveIsOver(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	repoId := world.named(t, newTestConfigNet(t))
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	store, over, named := device.storeLeftByLog(repoId, false)
	if !named || over || *store.HolderId != world.holder.holderId {
		t.Fatalf("the store the log names: %+v, over %t, named %t", store, over, named)
	}
	ended := storageStateStoreRef(store)
	world.record(t, func(record *StorageStateRecord) { record.StoreFollowed, record.StoreFollowOver = nil, &ended })
	world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	if status, _, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusNotFound || len(world.left.took()) != 0 {
		t.Fatalf("a repo that no store has after the move: %d, %v", status, err)
	}
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if status, answer, err := world.call(t, http.MethodGet, path+"/refs", ""); err != nil || status != http.StatusOK || answer != "left" {
		t.Fatalf("a repo that is to come back up: %d %q, %v", status, answer, err)
	}
	if _, followed := device.storeFollowed(); !followed || world.over(t) {
		t.Fatalf("after a repo that is to come back up: followed %t, over %t", followed, world.over(t))
	}
}

// A device that never used the store that moved up made each of its repos in the hosted one: one whose creation was cut off
// is told as what it is, whoever the log still names as the old store's holder, so its device goes on with it. One that
// another device made may be the holder's, and so may this device's own where it used that store before.
func TestStorageFollowAsksNoHolderForARepoItsDeviceMade(t *testing.T) {
	const least = 200 * time.Millisecond
	world := newStorageFollowTestWorld(t)
	device := world.device
	network := newTestConfigNet(t)
	madeId := world.named(t, network)
	desk := network.device("desk", network.owner.memberId)
	network.admitDevice(network.owner, desk, 0)
	othersId := testConfigId("the desk's repo")
	network.mustPost(desk, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.header(), RepoId: othersId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	made, others := "/evs/v1/repos/"+evsUrlId(madeId), "/evs/v1/repos/"+evsUrlId(othersId)
	for _, path := range []string{made, others} {
		world.left.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
	}
	no := false
	world.hosted.gkm = storageFollowTestGkm("hosted", madeId, madeId, &no, &no)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: madeId, Role: GkmScopeRoleWrite}})
	world.record(t, func(record *StorageStateRecord) {
		record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver, record.NetworkStoreUsed = nil, 0, nil, nil
	})
	device.storageFollow().beginAgain()
	unfinished := func(what string) {
		t.Helper()
		world.left.took()
		if status, _, err := world.call(t, http.MethodGet, made+"/refs", ""); err != nil || status != http.StatusNotFound {
			t.Errorf("%s: a repo whose creation was cut off: %d, %v", what, status, err)
		}
		if _, err := world.keys.Generations(t.Context(), madeId, madeId, 0); !IsGkmStatus(err, http.StatusForbidden) {
			t.Errorf("%s: the keys of a repo whose creation was cut off: %v", what, err)
		}
		if calls := world.left.took(); len(calls) != 0 {
			t.Errorf("%s: the old holder is asked for it: %v", what, calls)
		}
	}
	unfinished("before")
	if _, followed := device.storeFollowed(); followed {
		t.Error("a creation that was cut off has the old store followed")
	}
	if status, answer, err := world.call(t, http.MethodGet, others+"/refs", ""); err != nil || status != http.StatusOK || answer != "left" {
		t.Fatalf("another device's repo that is still to move: %d %q, %v", status, answer, err)
	}
	unfinished("while the store is followed")
	used := func(before bool) {
		world.record(t, func(record *StorageStateRecord) { record.NetworkStoreUsed = &before })
	}
	used(true)
	if status, answer, err := world.call(t, http.MethodGet, made+"/refs", ""); err != nil || status != http.StatusOK || answer != "left" {
		t.Fatalf("a repo that a device may have made while it used the old store: %d %q, %v", status, answer, err)
	}
	used(false)
	// the network's store was at home since, while this device was off, and brought the repo down there
	world.hosted.set(made, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	for range 2 {
		if status, answer, err := world.call(t, http.MethodGet, made+"/refs", ""); err != nil || status != http.StatusOK || answer != "left" {
			t.Fatalf("a repo of this device's that is to come back up: %d %q, %v", status, answer, err)
		}
	}
	world.hosted.set(made, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	used(false)

	// nor does it keep the following open
	device.storageFollow().serves = func(_ *Sidecar, _ context.Context, repoId Id) (bool, error) { return repoId != madeId, nil }
	world.listen()
	wait, _ := device.followStoreMove(t.Context(), least, time.Minute)
	storageFollowTestPass(device, wait)
	if _, follows := device.followStoreMove(t.Context(), least, time.Minute); follows {
		t.Error("a creation that was cut off is waited for")
	}
	world.record(t, func(record *StorageStateRecord) { record.StoreFollowOver = nil })
	unfinished("after")
}

// The network's store was at home while this device was off, took down a repo that the device had made in the hosted store,
// and moves up again, whether or not it began to bring that repo. The hosted gkm refuses the repo's keys as those of one of
// no right, and its evs refuses the repo as one in the making, which would end its deletion with its content at the holder.
// Whichever call of the device's comes first, the holder is asked, and the move is not taken for over before the repo came.
func TestStorageFollowFindsARepoItsDeviceMadeThatTheStoreTookDown(t *testing.T) {
	const least = 200 * time.Millisecond
	for _, c := range []struct {
		name               string
		followed, arriving bool
	}{
		{name: "nothing is followed"},
		{name: "nothing is followed and the repo arrives", arriving: true},
		{name: "the move is followed", followed: true},
		{name: "the move is followed and the repo arrives", followed: true, arriving: true},
	} {
		func() {
			defer nameTestCase(t, c.name)()
			world := newStorageFollowTestWorld(t)
			device := world.device
			madeId := world.named(t, newTestConfigNet(t))
			made := "/evs/v1/repos/" + evsUrlId(madeId)
			world.left.set(made, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
			world.hosted.set(made, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
			if c.arriving {
				world.hosted.arrive(made)
			}
			yes, no := true, false
			world.hosted.gkm = storageFollowTestGkm("hosted", madeId, madeId, &no, &no)
			world.left.gkm = storageFollowTestGkm("left", madeId, madeId, &yes, &yes)
			world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: madeId, Role: GkmScopeRoleWrite}})
			// a device that used no network store, and follows the move already where a call on another repo began that
			keep := func() {
				used := false
				world.record(t, func(record *StorageStateRecord) {
					record.StoreFollowOver, record.NetworkStoreUsed = nil, &used
					if !c.followed {
						record.StoreFollowed, record.StoreFollowedHeardMs = nil, 0
					}
				})
				if !device.madeRepoHosted(madeId) {
					t.Fatal("the repo is not known as one this device made")
				}
			}
			follows := func(after string) {
				t.Helper()
				if store, follows := device.storeFollowed(); !follows || *store.HolderId != world.holder.holderId {
					t.Fatalf("after %s: %+v, %t", after, store, follows)
				}
			}
			keep()
			if generations, err := world.keys.Generations(t.Context(), madeId, madeId, 0); err != nil || len(generations.GetGenerations()) != 1 ||
				string(generations.GetGenerations()[0].GetBody()) != "left" {
				t.Fatalf("the keys of a repo that is to come back up: %v, %v", generations, err)
			}
			follows("the call on its keys")
			for _, method := range []string{http.MethodGet, http.MethodDelete} {
				keep()
				path := made
				if method == http.MethodGet {
					path += "/refs"
				}
				if status, answer, err := world.call(t, method, path, ""); err != nil || status != http.StatusOK || answer != "left" {
					t.Fatalf("%s of a repo that is to come back up: %d %q, %v", method, status, answer, err)
				}
				follows(method)
			}

			// on a full disk none of it is kept, and no call says that there is no repo, or no right to it
			keep()
			disk := &testRoomDisk{SidecarStoreBackend: device.instance.backend}
			device.instance.backend = disk
			disk.full.Store(true)
			var offline *EvsHolderOfflineError
			if _, err := world.keys.Generations(t.Context(), madeId, madeId, 0); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("the keys on a full disk: %v", err)
			}
			if status, _, err := world.call(t, http.MethodDelete, made, ""); !errors.As(err, &offline) || !offline.Moving {
				t.Fatalf("a deletion on a full disk: %d, %v", status, err)
			}
			disk.full.Store(false)
			if !c.followed {
				return
			}

			// no call came yet, and the holder is away
			keep()
			device.storageFollow().serves = func(_ *Sidecar, _ context.Context, repoId Id) (bool, error) { return repoId != madeId, nil }
			world.listen()
			wait, _ := device.followStoreMove(t.Context(), least, time.Minute)
			storageFollowTestPass(device, wait)
			if _, follows := device.followStoreMove(t.Context(), least, time.Minute); !follows || world.over(t) {
				t.Errorf("the move is over with a repo still to come back: followed %t, over %t", follows, world.over(t))
			}
		}()
	}
}

// A device that followed a move up to its end was off while the network's store moved down and up again. A call on the keys of
// a repo still to come back finds that out as one on the repo does, and is not answered as one of no right.
func TestStorageFollowIsBegunAgainByTheKeysOfARepoThatMovedDown(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	repoId := world.named(t, newTestConfigNet(t))
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	store, _, _ := device.storeLeftByLog(repoId, false)
	ended := storageStateStoreRef(store)
	world.record(t, func(record *StorageStateRecord) { record.StoreFollowed, record.StoreFollowOver = nil, &ended })
	yes, no := true, false
	world.hosted.gkm = storageFollowTestGkm("hosted", repoId, repoId, &no, &no)
	world.left.gkm = storageFollowTestGkm("left", repoId, repoId, &yes, &yes)
	world.keys.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleWrite}})
	if _, err := world.keys.Generations(t.Context(), repoId, repoId, 0); !IsGkmStatus(err, http.StatusForbidden) || len(world.left.took()) != 0 {
		t.Fatalf("the keys of a repo that no store has after the move: %v", err)
	}
	world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if generations, err := world.keys.Generations(t.Context(), repoId, repoId, 0); err != nil || len(generations.GetGenerations()) != 1 ||
		string(generations.GetGenerations()[0].GetBody()) != "left" {
		t.Fatalf("the keys of a repo that is to come back up: %v, %v", generations, err)
	}
	if _, followed := device.storeFollowed(); !followed || world.over(t) {
		t.Fatalf("after the keys of a repo that is to come back up: followed %t, over %t", followed, world.over(t))
	}
}

// Every repo that this device reads stands in the hosted store, so it stops asking a holder that is away. Whether the move
// is over it knows only where it reads each repo of the log: one that it is let read later may still be at the holder.
func TestStorageFollowKnowsNoEndOfWhatItDoesNotRead(t *testing.T) {
	const least = 200 * time.Millisecond
	for _, readsAll := range []bool{true, false} {
		world := newStorageFollowTestWorld(t)
		device := world.device
		network := newTestConfigNet(t)
		world.named(t, network)
		if !readsAll {
			guest := network.admitMemberDevice("guest")
			device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
			device.setIdentity(nil, &SidecarIdentity{SidecarId: guest.sidecarId, IdentityPublicKey: guest.publicKey()})
		}
		device.storageFollow().serves = func(*Sidecar, context.Context, Id) (bool, error) { return true, nil }
		world.listen()
		wait, _ := device.followStoreMove(t.Context(), least, time.Minute)
		storageFollowTestPass(device, wait)
		if _, follows := device.followStoreMove(t.Context(), least, time.Minute); follows || world.over(t) != readsAll {
			t.Errorf("a device that reads every repo %t: followed %t, over %t", readsAll, follows, world.over(t))
		}
	}
}

// A repo that comes to the hosted store right after that store said it is not there is read there, and nobody is followed
// for it.
func TestStorageFollowIsNotBegunForARepoThatJustCame(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	repoId := world.named(t, newTestConfigNet(t))
	path := "/evs/v1/repos/" + evsUrlId(repoId)
	world.record(t, func(record *StorageStateRecord) { record.StoreFollowed = nil })
	world.client.Transport.(*storageFollowTransport).serves = func(*Sidecar, context.Context, Id) (bool, error) {
		world.hosted.set(path, protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED)
		return true, nil
	}
	if status, answer, err := world.call(t, http.MethodPost, path+"/refs", "a write"); err != nil || status != http.StatusOK || answer != "hosted" {
		t.Fatalf("a repo that just came: %d %q, %v", status, answer, err)
	}
	if _, followed := world.device.storeFollowed(); followed || len(world.left.took()) != 0 {
		t.Fatalf("a repo that just came has its old holder followed: %t", followed)
	}
}

// The bar of a followed move is read again at a storage event, which each step the holder reports raises, and the end, though
// no field of this device's own state moves with it. A list that says the same raises none.
func TestStorageFollowRaisesAnEventAsItsMoveGoesOn(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device := world.device
	store, _ := device.storeFollowed()
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	move := &SidecarMigration{
		MigrationId: NewId(), Whole: true, Source: store, Destination: &hosted, State: SidecarMigrationRunning,
		Repos: []*SidecarMigrationRepo{{RepoId: NewId()}},
	}
	device.noteHeldMigrations([]*SidecarMigration{move}, nil)
	device.StorageChanged()
	raised := make(chan struct{}, 8)
	device.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventStorage {
			raised <- struct{}{}
		}
	})
	raises := func(what string) {
		t.Helper()
		select {
		case <-raised:
		case <-time.After(testSocketAwaitTimeout):
			t.Fatalf("%s raised no event", what)
		}
		for 0 < len(raised) {
			<-raised
		}
	}
	device.noteHeldMigrations([]*SidecarMigration{move.clone()}, nil)
	if len(raised) != 0 {
		t.Fatal("a list that says the same raised an event")
	}
	step := move.clone()
	step.Repos[0].Step = SidecarMigrationStepVerified
	device.noteHeldMigrations([]*SidecarMigration{step}, nil)
	raises("a repo's step")
	done := step.clone()
	done.State = SidecarMigrationDone
	device.noteHeldMigrations([]*SidecarMigration{done}, nil)
	raises("the end")
}

// A holder that takes the ask for its migrations and never answers it is as silent as one that is off: the hosted store is
// asked in time of its own whether it holds each repo.
func TestStorageFollowReadsTheEndThoughItsHolderHangs(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	device, network := world.device, newTestConfigNet(t)
	nas := network.device("nas", network.owner.memberId)
	network.admitDevice(network.owner, nas, 0)
	repoId := NewId()
	network.mustPost(network.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: network.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	device.setIdentity(nil, &SidecarIdentity{SidecarId: network.owner.sidecarId, IdentityPublicKey: network.owner.publicKey()})
	store, _ := device.storeFollowed()
	store.HolderId = &nas.sidecarId
	left := storageStateStoreRef(store)
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreFollowed = &left }); err != nil {
		t.Fatal(err)
	}
	asked := 0
	device.storageFollow().serves = func(_ *Sidecar, ctx context.Context, asks Id) (bool, error) {
		if asks == repoId {
			asked += 1
		}
		return true, ctx.Err()
	}
	hangs := world.holder.fallSilent(true)
	const least = 200 * time.Millisecond
	wait, follows := device.followStoreMove(t.Context(), least, time.Minute)
	if !follows || asked != 0 {
		t.Fatalf("a holder that hangs for a moment: followed %t, the repo asked for %d times", follows, asked)
	}
	select {
	case <-hangs:
	default:
		t.Fatal("the holder took no ask")
	}
	storageFollowTestPass(device, wait)
	if _, follows := device.followStoreMove(t.Context(), least, time.Minute); follows || asked != 1 {
		t.Fatalf("a holder that hangs on, with every repo in the hosted store: followed %t, the repo asked for %d times", follows, asked)
	}
}

// A device that starts again still follows the store its network left.
func TestStorageFollowIsKeptAcrossARestart(t *testing.T) {
	world := newStorageFollowTestWorld(t)
	restarted := newTestStorageSidecar(t, world.device.instance, world.holder.peer.SidecarId)
	store, followed := restarted.storeFollowed()
	if !followed || store.HolderId == nil || *store.HolderId != world.holder.holderId {
		t.Fatalf("after a restart the store left is %+v, %t", store, followed)
	}
}

// A store that moved up tells its devices of that one move, and refuses to start, pause or move anything.
func TestStorageMovedAnswersHowItsMoveEndedAlone(t *testing.T) {
	engine := newStorageMigrateDriverTestEngine(t)
	driverId, thisId := NewId(), NewId()
	store := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: storageCurrentTestGenesis("network store")}
	route := newStorageMigrateDriverTestRoute(engine, driverId, nil)
	defer route.close()
	route.movedUp = func() (StorageStoreRef, bool) { return store, true }
	peer := &StoragePeer{SidecarId: driverId, Class: StoragePeerAdmitted, moved: true}
	answerOf := func(call *StorageMigrateDriverRequest) *StorageMigrateDriverAnswer {
		t.Helper()
		body, err := json.Marshal(call)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, StorageStoreMigrateRoute, strings.NewReader(string(body)))
		recorder := httptest.NewRecorder()
		route.ServeHTTP(recorder, request.WithContext(WithStoragePeer(request.Context(), peer)))
		answer := &StorageMigrateDriverAnswer{}
		if err := json.Unmarshal(recorder.Body.Bytes(), answer); err != nil {
			t.Fatalf("%d %s: %v", recorder.Code, recorder.Body.String(), err)
		}
		return answer
	}
	if answer := answerOf(&StorageMigrateDriverRequest{Method: StorageMigrateDriverMigrations}); answer.Refusal != "" || len(answer.Migrations) != 0 {
		t.Fatalf("a store with no move of its own: %+v", answer)
	}
	migrationId := NewId()
	for _, call := range []*StorageMigrateDriverRequest{
		{Method: StorageMigrateDriverStart, MigrationId: &migrationId}, {Method: StorageMigrateDriverPause, MigrationId: &migrationId},
		{Method: StorageMigrateDriverMove, Move: &StorageMoveParams{}},
	} {
		if answer := answerOf(call); answer.Refusal != StorageMigrateDriverRefused {
			t.Errorf("%s under the mark moved: %+v", call.Method, answer)
		}
	}
	// the move of this store up whole is the one it tells of
	hosted, otherId := StorageStoreRef{Mode: StorageModeHosted}, NewId()
	up := &SidecarMigration{Whole: true, Source: store, Destination: &hosted}
	otherGenesis, otherHolder := store.clone(), store.clone()
	otherGenesis.GenesisSha256, otherHolder.HolderId = storageCurrentTestGenesis("another"), &otherId
	for name, test := range map[string]struct {
		migration *SidecarMigration
		want      bool
	}{
		"the move":              {migration: up, want: true},
		"one of a repo":         {migration: &SidecarMigration{Source: store, Destination: &hosted}, want: false},
		"another store's":       {migration: &SidecarMigration{Whole: true, Source: otherGenesis, Destination: &hosted}, want: false},
		"another holder's":      {migration: &SidecarMigration{Whole: true, Source: otherHolder, Destination: &hosted}, want: false},
		"to another computer":   {migration: &SidecarMigration{Whole: true, Source: store, Destination: &otherHolder}, want: false},
		"one that has no place": {migration: &SidecarMigration{Whole: true, Source: store}, want: false},
	} {
		if moves := test.migration.movesUp(store); moves != test.want {
			t.Errorf("%s takes the store up: %t", name, moves)
		}
	}
}

// Only a store that this device itself moved up to the hosted one is answered for, and only for the time it is given.
func TestStorageMovedAnswersForItsTime(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	genesis := storageCurrentTestGenesis("network store")
	held := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: genesis}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	// a switch another device named is followed, and this device's own completed move is answered for
	if followed, movedUp := storageStoreLeftFor(device, held, hosted, storageSwitchNamed); followed != nil || movedUp != nil {
		t.Fatalf("a holder that did not move its store: %+v, %+v", followed, movedUp)
	}
	if followed, movedUp := storageStoreLeftFor(device, held, StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId}, storageSwitchComplete); followed != nil || movedUp != nil {
		t.Fatalf("a store that moved to no hosted one: %+v, %+v", followed, movedUp)
	}
	followed, movedUp := storageStoreLeftFor(device, held, hosted, storageSwitchComplete)
	if followed != nil || movedUp == nil {
		t.Fatalf("a store this device moved up: %+v, %+v", followed, movedUp)
	}
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMovedUp = movedUp }); err != nil {
		t.Fatal(err)
	}
	if store, answers := device.storeMovedUp(); !answers || !store.Equal(held) {
		t.Fatalf("right after the move: %+v, %t", store, answers)
	}
	age := device.storageMigrateSettings().MovedAnswerTime
	movedUp.TimeMs = device.clock.Now().Add(-age).UnixMilli()
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMovedUp = movedUp }); err != nil {
		t.Fatal(err)
	}
	if _, answers := device.storeMovedUp(); answers || age <= 0 {
		t.Fatalf("after %s it still answers", age)
	}
}

// A holder whose clock was behind the log as its move ended, by more than the time its answers last, answers for that time
// from the log's newest entry then, and with its clock set right as well.
func TestStorageMovedAnswersForItsTimeThoughItsClockWasBehind(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	network := newTestConfigNet(t)
	age := device.movedAnswerTime()
	behind := age + 10*24*time.Hour
	clock := &identityTestClock{current: time.UnixMilli(network.timeMs).Add(-behind)}
	device.clock = clock
	device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	held := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: storageCurrentTestGenesis("network store")}
	_, movedUp := storageStoreLeftFor(device, held, StorageStoreRef{Mode: StorageModeHosted}, storageSwitchComplete)
	if movedUp == nil {
		t.Fatal("a store this device moved up is not answered for")
	}
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMovedUp = movedUp }); err != nil {
		t.Fatal(err)
	}
	answers := func() bool {
		device.boundStoreMovedUp(time.Minute)
		_, answers := device.storeMovedUp()
		return answers
	}
	if !answers() {
		t.Fatalf("no answer right after the move, by a clock %s behind the log", behind)
	}
	// the clock is set right, a day after the log's newest entry
	clock.advance(behind + 24*time.Hour)
	if !answers() {
		t.Fatal("no answer a day after the move")
	}
	clock.advance(age - 24*time.Hour)
	if answers() {
		t.Fatalf("%s after the log's newest entry at the end of the move it still answers", age)
	}
}

// A holder whose clock was ahead as its move ended answers for the time it is given and not for as much longer as the clock
// was ahead: the log's newest entry then says how late it can have been.
func TestStorageMovedAnswersNoLongerThoughItsClockWasAhead(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	device := newTestStorageSidecar(t, instance, thisId)
	network := newTestConfigNet(t)
	clock := &identityTestClock{current: time.UnixMilli(network.timeMs).Add(400 * 24 * time.Hour)}
	device.clock = clock
	device.authorities.authority = &storageJoinTestAuthority{state: network.log.State()}
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	held := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: storageCurrentTestGenesis("network store")}
	_, movedUp := storageStoreLeftFor(device, held, StorageStoreRef{Mode: StorageModeHosted}, storageSwitchComplete)
	if movedUp == nil {
		t.Fatal("a store this device moved up is not answered for")
	}
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMovedUp = movedUp }); err != nil {
		t.Fatal(err)
	}
	answers := func() bool {
		device.boundStoreMovedUp(time.Minute)
		_, answers := device.storeMovedUp()
		return answers
	}
	if !answers() {
		t.Fatal("no answer right after the move")
	}
	// the clock is set right, a day after the log's newest entry
	age := device.movedAnswerTime()
	clock.advance(-399 * 24 * time.Hour)
	if !answers() {
		t.Fatal("no answer a day after the move")
	}
	clock.advance(age - 24*time.Hour)
	if answers() {
		t.Fatalf("%s after the log's newest entry at the end of the move it still answers", age)
	}
}
