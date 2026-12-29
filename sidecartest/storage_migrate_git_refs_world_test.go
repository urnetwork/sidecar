package sidecartest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo whose git-mode refs name each other's versions (DESIGN 11.13.1's copy row), as pushes of one device. evs opens
// nothing of a push, so their content is none that a reader could open.
type gitRefsWorld struct {
	*epochWorld
	writer *epochDevice
	// the newest entry version at a ref's path, in the path's own epoch
	entryVersions map[gitRefsPath]uint64
	// each ref's pushes, in the order that they committed in
	versions map[sidecar.Id]uint64
}

// A path of one ref in one epoch.
type gitRefsPath struct {
	refId sidecar.Id
	epoch uint64
	path  string
}

// One push: its ref's paths that it writes, and what it names of others.
type gitRefsPush struct {
	refId sidecar.Id
	epoch uint64
	flags protocol.EvsPushFlag
	base  *protocol.EvsOverlay
	paths []string
	cites []gitRefsPath
}

// A repo with one large file in its file-mode ref, and no git ref.
func newGitRefsWorld(t *testing.T) *gitRefsWorld {
	t.Helper()
	return newGitRefsWorldOf(t, nil)
}

// newGitRefsWorld's with settings of its own for the device.
func newGitRefsWorldOf(t *testing.T, mutate func(settings *sidecar.EvsSettings)) *gitRefsWorld {
	t.Helper()
	world := newEpochWorld(t)
	mirrorWorldAdmin(world, "w")
	writer := world.device("w", mutate)
	if _, err := writer.write("docs/a", versionlessContent("a file beside the refs", 40*1024)); err != nil {
		t.Fatal(err)
	}
	return &gitRefsWorld{epochWorld: world, writer: writer, entryVersions: map[gitRefsPath]uint64{}, versions: map[sidecar.Id]uint64{}}
}

// A ref id that sorts by first.
func gitRefsId(first byte) sidecar.Id {
	return sidecar.Id{first, 0x67}
}

// The token path of a path in an epoch.
func gitRefsTokenPath(epoch uint64, path string) sidecar.EvsTokenPath {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d %s", epoch, path)))
	tokenPath, err := sidecar.ParseEvsTokenPath([][]byte{digest[:16]})
	if err != nil {
		panic(err)
	}
	return tokenPath
}

// Sends a call to the world's store as the writer.
func (self *gitRefsWorld) send(route string, body proto.Message) *httptest.ResponseRecorder {
	self.t.Helper()
	bodyBytes, err := proto.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	signerId := connect.Id(self.writer.signer.SidecarId)
	token := self.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: connect.Id(self.networkId), ClientId: connect.Id(self.clientId), SidecarId: &signerId, Audience: evsservice.EvsAudience,
		Scopes: []string{"repo:" + self.repoId.String() + ":admin"}, IssuedAt: self.clock.Now(), ExpiresAt: self.clock.Now().Add(time.Hour),
	})
	request := httptest.NewRequestWithContext(self.ctx, http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(self.repoId)+route, bytes.NewReader(bodyBytes))
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	self.engine.Handler().ServeHTTP(recorder, request)
	for {
		started, finished, changed := self.engine.StepEights()
		if started == finished {
			break
		}
		<-changed
	}
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("%s answered %d (%s)", route, recorder.Code, format2Refusal(self.t, recorder).GetCode())
	}
	return recorder
}

// A plan of the push at its ref's head.
func (self *gitRefsWorld) plan(push *gitRefsPush) *sidecar.EvsPushPlan {
	self.t.Helper()
	key, err := self.writer.gkm.EnsureWritable(self.ctx, self.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	plan := &sidecar.EvsPushPlan{
		RepoId: self.repoId, RefId: push.refId, RefKind: protocol.EvsRefKind_EVS_REF_SHARED, RefMode: protocol.EvsRefMode_EVS_REF_GIT,
		PushId: sidecar.NewEvsPushId(), BaseChain: sidecar.EvsChainStart(self.repoId, push.refId),
		Generation: key.Generation(), GroupId: key.GroupId(), GenerationCommitment: key.Commitment(),
		PathEpoch: max(1, push.epoch), Auth: self.currentView().Pin(), SignerSidecarId: self.writer.signer.SidecarId, ClientId: self.clientId,
		TimeMs: self.clock.Now().UnixMilli(), SealedMetadata: []byte("sealed metadata"), Flags: uint32(push.flags),
	}
	if version := self.versions[push.refId]; version != 0 {
		plan.BaseVersion, plan.BaseChain = version, [sha256.Size]byte(self.head(push.refId).GetChain())
	}
	return plan
}

// Commits a push.
func (self *gitRefsWorld) push(push *gitRefsPush) {
	self.t.Helper()
	plan := self.plan(push)
	plan.Base = push.base
	created := plan.BaseVersion + push.base.GetVersion() + 1
	for _, path := range push.paths {
		at := gitRefsPath{refId: push.refId, epoch: plan.PathEpoch, path: path}
		baseVersion := self.entryVersions[at]
		version := cmp.Or(baseVersion, created-1) + 1
		entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsEntryVersion{
			Version: version, PushId: plan.PushId.Bytes(), BaseVersion: plan.BaseVersion, TimeMs: plan.TimeMs,
			Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), PaddedSize: 4096, SealedFields: []byte("sealed fields"),
			Chain: []*protocol.EvsLocator{{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: []byte("inline record")}},
		})
		if err != nil {
			self.t.Fatal(err)
		}
		plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{
			TokenPath: gitRefsTokenPath(plan.PathEpoch, path), BaseEntryVersion: baseVersion, EntryVersion: entryBytes,
		})
		self.entryVersions[at] = version
	}
	for _, cited := range push.cites {
		plan.ReuseList = append(plan.ReuseList, &sidecar.EvsReuse{
			RefId: cited.refId, EntryVersion: self.entryVersions[cited], TokenPath: gitRefsTokenPath(cited.epoch, cited.path),
		})
	}
	self.commit(plan)
}

// Signs a plan and commits it.
func (self *gitRefsWorld) commit(plan *sidecar.EvsPushPlan) {
	self.t.Helper()
	built, err := sidecar.NewEvsStatementBuilder(sidecar.EvsSignFunction(self.writer.signer.Sign)).Build(plan)
	if err != nil {
		self.t.Fatal(err)
	}
	self.send("/push", &protocol.EvsPushRequest{Statement: built.Statement.Bytes, Payload: built.Payload})
	self.versions[plan.RefId] += 1
}

// The members change, and one of them is removed: refs may begin the next path epoch.
func (self *gitRefsWorld) removeReader() {
	self.t.Helper()
	self.advance([]string{"w", "v", "m", "r"}, 2, nil)
	if _, err := self.writer.gkm.RotateRepo(self.ctx, self.repoId); err != nil {
		self.t.Fatal(err)
	}
}

// Commits a PATH_EPOCH of the ref that takes its standing paths from the epoch before.
func (self *gitRefsWorld) beginEpoch(refId sidecar.Id, epoch uint64) {
	self.t.Helper()
	head := self.head(refId)
	moves := []*protocol.EvsPathMove{}
	for at, version := range self.entryVersions {
		if at.refId != refId || at.epoch != epoch-1 {
			continue
		}
		moves = append(moves, &protocol.EvsPathMove{
			NewTokenPath: gitRefsTokenPath(epoch, at.path).Components(), SealedName: []byte("sealed name"),
			Sources: []*protocol.EvsSourcePath{{Epoch: at.epoch, TokenPath: gitRefsTokenPath(at.epoch, at.path).Components()}},
		})
		self.entryVersions[gitRefsPath{refId: refId, epoch: epoch, path: at.path}] = version
	}
	slices.SortFunc(moves, func(a *protocol.EvsPathMove, b *protocol.EvsPathMove) int {
		return bytes.Compare(a.GetNewTokenPath()[0], b.GetNewTokenPath()[0])
	})
	body, err := proto.Marshal(&protocol.EvsPathMap{
		RepoId: self.repoId.Bytes(), RefId: refId.Bytes(), PathEpoch: epoch, Part: 1, Parts: 1, Moves: moves,
		SourceVersion: self.versions[refId], SourceChain: head.GetChain(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	signed, err := self.writer.signer.Sign("evs-path-epoch", bridge.SignedType_SIGNED_EVS_PATH_MAP, body, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	part, err := proto.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	mapSha256 := sidecar.EvsPathMapSha256([][]byte{part})
	self.send("/path-epoch", &protocol.EvsPathMapRequest{PathMapSha256: mapSha256, Part: part})
	plan := self.plan(&gitRefsPush{refId: refId, epoch: epoch, flags: protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH})
	plan.PathMapSha256, plan.MapSourceVersion, plan.MapSourceChain = mapSha256, self.versions[refId], head.GetChain()
	self.commit(plan)
	if result := self.copyInto(refId, epoch); !result.SourcesDropped {
		self.t.Fatalf("the source's copy: %+v", result)
	}
}

// A history of git refs, by what makes it.
type gitRefsHistory struct {
	name string
	make func(world *gitRefsWorld)
	// a ref begins a path epoch, whose map an ordinary re-seed doesn't bring back
	isEpoch bool
}

// Histories that a replay by the refs' ids, or by whole refs in any order, can't send.
func gitRefsHistories() []*gitRefsHistory {
	low, high := gitRefsId(0x01), gitRefsId(0xf0)
	return []*gitRefsHistory{
		{name: "a branch before its base", make: func(world *gitRefsWorld) {
			world.push(&gitRefsPush{refId: high, paths: []string{"a"}})
			world.push(gitRefsBranch(low, high, 1, "b"))
		}},
		{name: "two refs that need each other", make: gitRefsNeedEachOther},
		{name: "a branch from before its base's path epoch", isEpoch: true, make: gitRefsBeforeEpoch},
		{name: "a file cited and then written many times", make: gitRefsWrittenManyTimes},
		{name: "a file cited behind a path epoch and then written many times", isEpoch: true, make: gitRefsCitedBehindEpoch},
		{name: "a deleted branch", make: func(world *gitRefsWorld) {
			world.push(&gitRefsPush{refId: high, paths: []string{"a"}})
			world.push(gitRefsBranch(low, high, 1, "b"))
			world.push(&gitRefsPush{refId: low, flags: protocol.EvsPushFlag_EVS_PUSH_DELETE})
			world.push(&gitRefsPush{refId: high, paths: []string{"a"}, cites: []gitRefsPath{{refId: low, epoch: 1, path: "b"}}})
			world.push(gitRefsBranch(low, high, 1, "c"))
		}},
	}
}

// The first push of a ref that is laid over a version of another.
func gitRefsBranch(refId sidecar.Id, baseId sidecar.Id, version uint64, paths ...string) *gitRefsPush {
	return &gitRefsPush{refId: refId, base: &protocol.EvsOverlay{RefId: baseId.Bytes(), Version: version}, paths: paths}
}

// Two refs, each of which cites what the other wrote just before.
func gitRefsNeedEachOther(world *gitRefsWorld) {
	low, high := gitRefsId(0x01), gitRefsId(0xf0)
	world.push(&gitRefsPush{refId: high, paths: []string{"a"}})
	world.push(gitRefsBranch(low, high, 1, "b"))
	for range 3 {
		world.push(&gitRefsPush{refId: high, paths: []string{"a", "b"}, cites: []gitRefsPath{{refId: low, epoch: 1, path: "b"}}})
		world.push(&gitRefsPush{refId: low, paths: []string{"b"}, cites: []gitRefsPath{
			{refId: high, epoch: 1, path: "a"}, {refId: high, epoch: 1, path: "b"},
		}})
	}
}

// A branch that cites its base before that one begins a path epoch, and a later branch in the new epoch.
func gitRefsBeforeEpoch(world *gitRefsWorld) {
	low, mid, high := gitRefsId(0x01), gitRefsId(0x70), gitRefsId(0xf0)
	world.push(&gitRefsPush{refId: low, paths: []string{"a"}})
	world.push(gitRefsBranch(high, low, 1, "b"))
	world.push(&gitRefsPush{refId: high, paths: []string{"b"}, cites: []gitRefsPath{{refId: low, epoch: 1, path: "a"}}})
	world.removeReader()
	world.beginEpoch(low, 2)
	later := gitRefsBranch(mid, low, 2, "c")
	later.epoch, later.cites = 2, []gitRefsPath{{refId: low, epoch: 2, path: "a"}}
	world.push(later)
}

// gitRefsBeforeEpoch's refs, the first of which goes on in the new epoch until nothing finds its files by their old paths.
func gitRefsLongAfterEpoch(world *gitRefsWorld) {
	gitRefsBeforeEpoch(world)
	for range 300 {
		world.push(&gitRefsPush{refId: gitRefsId(0x01), epoch: 2, paths: []string{"d"}})
	}
}

// A file that a branch cites, and that its own ref writes over until its old number isn't found any more.
func gitRefsWrittenManyTimes(world *gitRefsWorld) {
	low, high := gitRefsId(0x01), gitRefsId(0xf0)
	world.push(&gitRefsPush{refId: low, paths: []string{"a"}})
	world.push(gitRefsBranch(high, low, 1, "b"))
	world.push(&gitRefsPush{refId: high, paths: []string{"b"}, cites: []gitRefsPath{{refId: low, epoch: 1, path: "a"}}})
	for range 300 {
		world.push(&gitRefsPush{refId: low, paths: []string{"a"}})
	}
}

// A ref begins a path epoch, which waits for the round after the one that lists it, and then cites a file of a ref that has
// no path epoch to wait for and writes the file over until its old number isn't found any more.
func gitRefsCitedBehindEpoch(world *gitRefsWorld) {
	low, high := gitRefsId(0x01), gitRefsId(0xf0)
	world.push(&gitRefsPush{refId: low, paths: []string{"a"}})
	world.removeReader()
	world.beginEpoch(low, 2)
	world.push(&gitRefsPush{refId: high, epoch: 2, paths: []string{"b"}})
	world.push(&gitRefsPush{refId: low, epoch: 2, paths: []string{"c"}, cites: []gitRefsPath{{refId: high, epoch: 2, path: "b"}}})
	for range 300 {
		world.push(&gitRefsPush{refId: high, epoch: 2, paths: []string{"b"}})
	}
}

// The refs that store holds as the history left them.
func (self *gitRefsWorld) requireRefs(when string, store *migrateStore, want map[sidecar.Id][]byte) {
	self.t.Helper()
	before := self.currentStore()
	self.useStore(store)
	defer self.useStore(before)
	for refId, chain := range want {
		if head := self.head(refId); head.GetVersion() != self.versions[refId] || !bytes.Equal(head.GetChain(), chain) {
			self.t.Errorf("%s: ref %s is at version %d and not %d", when, refId, head.GetVersion(), self.versions[refId])
		}
	}
}

// Each git ref's chain.
func (self *gitRefsWorld) chains() map[sidecar.Id][]byte {
	chains := map[sidecar.Id][]byte{}
	for refId := range self.versions {
		chains[refId] = self.head(refId).GetChain()
	}
	return chains
}

// A move of a world of git refs, whose mover is stopped and started again.
type gitRefsMove struct {
	*migrateWorld
	world  *gitRefsWorld
	engine *sidecar.StorageMigrationEngine
	// the mover's mirror of the source
	mirror sidecar.SidecarStore
	// how many pushes the destination answers before the mover stops, 0 for all
	answerCount int
	pushCount   int
}

// The move, proposed.
func (self *gitRefsWorld) migrate() *gitRefsMove {
	self.t.Helper()
	move := &gitRefsMove{migrateWorld: newMigrateWorldOf(self.t, self.epochWorld, self.writer), world: self, mirror: NewFakeStore().Root()}
	move.openReseed(move.destination.host)
	source := move.migrateClient("w", move.source, move.mirror)
	move.configure = func(args *sidecar.StorageMigrationEngineArgs) {
		client := args.Client
		args.Client = func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			if ref.Mode == sidecar.StorageModeHosted {
				return source, nil
			}
			return client(ctx, ref)
		}
	}
	move.destination.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		if request.Method == http.MethodPost && request.URL.Query().Has("migration") {
			if move.pushCount += 1; move.answerCount != 0 && move.answerCount < move.pushCount {
				return nil, errors.New("the mover stopped")
			}
		}
		return recorder.Result(), nil
	}
	move.engine = move.migrateWorld.engine(nil)
	move.propose(move.engine)
	return move
}

// Runs the move until it's done, each run with the answers that count says, and requires every ref whole at the end.
func (self *gitRefsMove) finish(chains map[sidecar.Id][]byte, answerCount func(run int) int) {
	self.t.Helper()
	self.answerCount = answerCount(0)
	migration, err := self.engine.Start(self.ctx, self.migrationId, self.holderId, sidecar.SidecarActConfirmed)
	for run := 1; err != nil; run += 1 {
		if 400 < run {
			self.t.Fatalf("the move after %d runs: %v", run, err)
		}
		if sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT) {
			// the destination's own copy into a path epoch ends before a new branch in it is taken
			self.useStore(self.destination)
			self.copyInto(gitRefsId(0x01), 2)
			self.useStore(self.source)
		} else if self.answerCount == 0 || self.pushCount <= self.answerCount {
			self.t.Fatalf("the move: %v", err)
		}
		self.pushCount, self.answerCount = 0, answerCount(run)
		migration, err = self.engine.Resume(self.ctx, self.migrationId, sidecar.SidecarActConfirmed)
	}
	self.checkMoved(migration, nil)
	self.world.requireRefs("moved", self.destination, chains)
}

// Git refs move with every version, whichever of them needs another's, and so does what a stop left half way.
func TestStorageMigrateMovesGitRefsThatNameEachOther(t *testing.T) {
	for _, history := range gitRefsHistories() {
		for _, isCut := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, cut %t", history.name, isCut), func(t *testing.T) {
				world := newGitRefsWorld(t)
				history.make(world)
				chains := world.chains()
				world.migrate().finish(chains, func(run int) int {
					if isCut {
						return run + 1
					}
					return 0
				})
			})
		}
	}
}

// A copy that an earlier program left half way has no row of the order: the refs go on from what arrived of them, here the
// first version of each of two refs.
func TestStorageMigrateGoesOnWithGitRefsThatHaveNoOrderYet(t *testing.T) {
	for name, history := range map[string]func(world *gitRefsWorld){
		"a path epoch to come": gitRefsLongAfterEpoch, "a cited file to be written": gitRefsWrittenManyTimes,
	} {
		t.Run(name, func(t *testing.T) {
			world := newGitRefsWorld(t)
			history(world)
			chains := world.chains()
			move := world.migrate()
			move.finish(chains, func(run int) int {
				if run == 0 {
					return 2
				}
				if run == 1 {
					move.forgetOrder()
				}
				return 0
			})
		})
	}
}

// Takes the rows of the order out of the mover's mirror.
func (self *gitRefsMove) forgetOrder() {
	self.t.Helper()
	rows, err := self.mirror.List("migration-replay/")
	if err != nil {
		self.t.Fatal(err)
	}
	removedCount := 0
	for _, row := range rows {
		if !strings.Contains(row.Name, "/order/") {
			continue
		}
		if err := self.mirror.Remove(row.Name); err != nil {
			self.t.Fatal(err)
		}
		removedCount += 1
	}
	if removedCount == 0 {
		self.t.Fatal("the first run kept no row of the order")
	}
}

// Whether a request replays the second version of a ref. Its body can still be read.
func isGitRefsSecondPush(t *testing.T, request *http.Request, refId sidecar.Id) bool {
	t.Helper()
	bodyBytes, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	request.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	replayed, signed, push := &protocol.EvsReseedRequest{}, &bridge.Signed{}, &protocol.EvsPush{}
	if proto.Unmarshal(bodyBytes, replayed) != nil || len(replayed.GetPayload()) == 0 || proto.Unmarshal(replayed.GetStatement(), signed) != nil ||
		proto.Unmarshal(signed.GetBody(), push) != nil {
		return false
	}
	return bytes.Equal(push.GetRefId(), refId.Bytes()) && push.GetBaseVersion() == 1
}

// A copy on its way home that is past what a version was written on is given up, with the source as it was, and a new
// one has every ref.
func TestStorageHomeCopiesGitRefsAnewWhereTheCopyIsPastThem(t *testing.T) {
	home := newHomeWorld(t)
	world := &gitRefsWorld{epochWorld: home.epochWorld, writer: home.writer, entryVersions: map[gitRefsPath]uint64{}, versions: map[sidecar.Id]uint64{}}
	gitRefsNeedEachOther(world)
	chains := world.chains()
	// the first copy of the version that cites the branch is refused as evs refuses one whose cited entry went
	isCiting, isPassed := false, false
	home.destination.before = func(request *http.Request) {
		isCiting = !isPassed && request.Method == http.MethodPost && isGitRefsSecondPush(t, request, gitRefsId(0xf0))
	}
	home.destination.reply = func(request *http.Request, recorder *httptest.ResponseRecorder) (*http.Response, error) {
		if !isCiting {
			return recorder.Result(), nil
		}
		isPassed = true
		reply, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE})
		if err != nil {
			return nil, err
		}
		refused := httptest.NewRecorder()
		refused.Header().Set("Content-Type", recorder.Header().Get("Content-Type"))
		refused.WriteHeader(http.StatusConflict)
		if _, err := refused.Write(reply); err != nil {
			return nil, err
		}
		return refused.Result(), nil
	}
	engine := home.wholeEngine(nil)
	home.proposeWhole(engine)
	migration, err := engine.Start(home.ctx, home.migrationId, home.holderId, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageMigrateMismatch) || !isPassed {
		t.Fatalf("a copy that is past a version ended %+v: %v", migration, err)
	}
	if migration, err = home.copyAnew(engine); err != nil {
		t.Fatal(err)
	}
	home.checkMoved(migration, migrateWorldPaths())
	world.requireRefs("moved", home.destination, chains)
}

// Has act done once, while the source's list of the refs is read for the at-th time since the repo was placed: after first,
// the ref with the lowest id, and before the others.
func (self *gitRefsMove) duringList(first sidecar.Id, at int, act func()) (isDone func() bool) {
	isPlaced, count := false, 0
	self.destination.before = func(request *http.Request) { isPlaced = isPlaced || request.Method == http.MethodPut }
	self.source.before = func(request *http.Request) {
		query := request.URL.Query()
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") || !query.Has("limit") {
			return
		}
		query.Set("limit", "1")
		request.URL.RawQuery = query.Encode()
		if !isPlaced || query.Get("refs_after") != hex.EncodeToString(first.Bytes()) {
			return
		}
		if count += 1; count == at {
			act()
		}
	}
	return func() bool { return at <= count }
}

// While a round lists the refs, the source takes pushes whose earlier part the list misses: a push that cites a file, which
// is then written over until its old entry isn't found any more, and the repo's first branch with its base. The move
// ends at once with every ref whole, whichever of a round's two looks at the refs it is.
func TestStorageMigrateTakesPushesWhileItListsGitRefs(t *testing.T) {
	low, other, branch := sidecar.Id{0, 0, 2}, gitRefsId(0xf0), gitRefsId(0xf1)
	for _, during := range []struct {
		name string
		make func(world *gitRefsWorld)
		push func(world *gitRefsWorld)
	}{
		{
			name: "a cited file is written over",
			make: func(world *gitRefsWorld) {
				world.push(&gitRefsPush{refId: low, paths: []string{"a"}})
				world.push(&gitRefsPush{refId: other, paths: []string{"x"}})
			},
			push: func(world *gitRefsWorld) {
				world.push(&gitRefsPush{refId: low, paths: []string{"b"}, cites: []gitRefsPath{{refId: other, epoch: 1, path: "x"}}})
				for range 300 {
					world.push(&gitRefsPush{refId: other, paths: []string{"x"}})
				}
			},
		},
		{
			name: "the first branch",
			make: func(world *gitRefsWorld) {
				plan := world.plan(&gitRefsPush{refId: low})
				plan.RefMode = protocol.EvsRefMode_EVS_REF_FILE
				world.commit(plan)
				delete(world.versions, low)
			},
			push: func(world *gitRefsWorld) {
				base := sidecar.Id{0, 0, 1}
				world.push(&gitRefsPush{refId: base, paths: []string{"a"}})
				world.push(gitRefsBranch(branch, base, 1, "b"))
			},
		},
	} {
		for at := 1; at <= 3; at += 1 {
			t.Run(fmt.Sprintf("%s in look %d", during.name, at), func(t *testing.T) {
				world := newGitRefsWorld(t)
				during.make(world)
				move := world.migrate()
				isDone := move.duringList(low, at, func() { during.push(world) })
				migration, err := move.engine.Start(move.ctx, move.migrationId, move.holderId, sidecar.SidecarActConfirmed)
				if err != nil {
					t.Fatalf("the move: %v", err)
				}
				if !isDone() {
					t.Fatal("nothing was pushed while the refs were listed")
				}
				move.checkMoved(migration, nil)
				world.requireRefs("moved", move.destination, world.chains())
			})
		}
	}
}

// After a site loss a mirror returns git refs with every version, also where it may keep next to nothing of them in
// memory.
func TestEvsReseedReturnsGitRefsThatNameEachOther(t *testing.T) {
	for _, history := range gitRefsHistories() {
		if history.isEpoch {
			continue
		}
		reseed := func(t *testing.T, mutate func(settings *sidecar.EvsSettings)) {
			world := newGitRefsWorldOf(t, mutate)
			history.make(world)
			chains := world.chains()
			if _, err := newWorldMirror(t, world.epochWorld, world.writer).Sync(world.ctx); err != nil {
				t.Fatal(err)
			}
			world.loseSite()
			result, err := world.reseed(world.writer, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, ref := range result.Refs {
				if ref.Stopped != nil {
					t.Errorf("ref %s stopped at %d of %d: %v", ref.RefId, ref.Version, ref.MirrorVersion, ref.Stopped)
				}
			}
			world.requireRefs("re-seeded", world.currentStore(), chains)
		}
		t.Run(history.name, func(t *testing.T) { reseed(t, nil) })
		t.Run(history.name+", one path in memory", func(t *testing.T) {
			reseed(t, func(settings *sidecar.EvsSettings) { settings.ReplayOrderMaxEntryCount = 1 })
		})
	}
}
