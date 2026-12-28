package sidecar

// EvsRepo.Subscribe and catch-up (§11.10, FS-12, §22.5's prefix subscriptions, FS-4's closing case) on the stand-in
// evs of evs_world_test.go, beside a stand-in of evs's lease routes that keeps leases as {evsl_<repo_id>} does and can
// fail, crash after its write, or lose them all. The changes rows (the e2e blogger case's findings): every commit that
// passes a client's pin raises its change once to each subscriber, whichever call of the client verified it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The stand-in of POST, GET and DELETE /evs/v1/subscriptions and GET .../refs, in front of a world.
type evsTestLeases struct {
	world *evsTestWorld
	// where every other request goes, the world when nil: a push stand-in for a client that writes
	next http.Handler

	stateLock sync.Mutex
	// ref|epoch|prefix: a lease, as the hash's field names one
	leases  map[string]*protocol.EvsSubscription
	posts   []*protocol.EvsSubscriptionRequest
	deletes []*protocol.EvsSubscriptionRequest
	lists   int
	// answer the next n POSTs 503 and write nothing
	failPosts int
	// write the next n POSTs' leases, then answer 503: a crash after the Redis write and before the 200
	writeThenFailPosts int
	// answer every DELETE so and delete nothing, 0 for none
	deleteStatus int
	deleteCode   protocol.EvsRefusalCode
	// called with each request to the lease routes before it is served, outside stateLock, nil for none
	arrived func(method string)
	// GET .../refs is served (M6's listing), else 404 as before EVS1-M6-01
	serveRefs  bool
	refsListed int
}

func newEvsTestLeases(world *evsTestWorld) *evsTestLeases {
	return &evsTestLeases{world: world, leases: map[string]*protocol.EvsSubscription{}}
}

// A lease's field.
func evsTestLeaseField(refId []byte, epoch uint64, prefix []byte) string {
	return string(refId) + "|" + string(rune('0'+epoch)) + "|" + string(prefix)
}

func (self *evsTestLeases) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	refuse := func(status int, code protocol.EvsRefusalCode) {
		body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: code})
		writer.WriteHeader(status)
		writer.Write(body)
	}
	switch {
	case request.URL.Path == "/evs/v1/subscriptions":
		if self.arrived != nil {
			self.arrived(request.Method)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if request.Method == http.MethodGet {
			self.lists += 1
			reply := &protocol.EvsSubscriptionsReply{}
			for _, lease := range self.leases {
				reply.Subscriptions = append(reply.Subscriptions, lease)
			}
			body, _ := proto.Marshal(reply)
			writer.WriteHeader(http.StatusOK)
			writer.Write(body)
			return
		}
		body, _ := io.ReadAll(request.Body)
		lease := &protocol.EvsSubscriptionRequest{}
		if err := proto.Unmarshal(body, lease); err != nil || lease.GetPathEpoch() == 0 || 16 < len(lease.GetPrefixes()) {
			refuse(http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
			return
		}
		prefixes := lease.GetPrefixes()
		if len(prefixes) == 0 {
			prefixes = []*protocol.EvsTokenPath{{}}
		}
		if request.Method == http.MethodDelete {
			self.deletes = append(self.deletes, lease)
			if self.deleteStatus != 0 {
				refuse(self.deleteStatus, self.deleteCode)
				return
			}
			for _, prefix := range prefixes {
				delete(self.leases, evsTestLeaseField(lease.GetRefId(), lease.GetPathEpoch(), bytesOfTokens(prefix)))
			}
			writer.WriteHeader(http.StatusOK)
			return
		}
		self.posts = append(self.posts, lease)
		if 0 < self.failPosts {
			self.failPosts -= 1
			refuse(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
			return
		}
		for _, prefix := range prefixes {
			self.leases[evsTestLeaseField(lease.GetRefId(), lease.GetPathEpoch(), bytesOfTokens(prefix))] = &protocol.EvsSubscription{
				RefId: lease.GetRefId(), PathEpoch: lease.GetPathEpoch(), Prefix: prefix, ExpiresMs: 1,
			}
		}
		if 0 < self.writeThenFailPosts {
			self.writeThenFailPosts -= 1
			refuse(http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
			return
		}
		writer.WriteHeader(http.StatusOK)
	case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/refs"):
		self.stateLock.Lock()
		serve := self.serveRefs
		self.refsListed += 1
		self.stateLock.Unlock()
		if !serve {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, PushSequence: 1, Refs: []*protocol.EvsHeadSummary{{RefId: self.world.refId.Bytes()}}})
		writer.WriteHeader(http.StatusOK)
		writer.Write(body)
	case self.next != nil:
		self.next.ServeHTTP(writer, request)
	default:
		self.world.ServeHTTP(writer, request)
	}
}

// A prefix's bytes, its tokens joined.
func bytesOfTokens(prefix *protocol.EvsTokenPath) []byte {
	joined := []byte{}
	for _, token := range prefix.GetToken() {
		joined = append(joined, token...)
	}
	return joined
}

// The lease fields standing.
func (self *evsTestLeases) fields() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	fields := []string{}
	for field := range self.leases {
		fields = append(fields, field)
	}
	slices.Sort(fields)
	return fields
}

// Redis lost {evsl_<repo_id>}.
func (self *evsTestLeases) lose() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leases = map[string]*protocol.EvsSubscription{}
}

func (self *evsTestLeases) postCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.posts)
}

// The reads the world served.
func (self *evsTestWorld) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

// A path's token path in epoch.
func (self *evsTestWorld) tokensIn(path string, epoch uint64) EvsTokenPath {
	names := [][]byte{}
	for _, name := range strings.Split(path, "/") {
		names = append(names, []byte(name))
	}
	tokenPath, err := EvsPathTokens(evsTestPathKey(self.t, self.repoId, epoch), names)
	if err != nil {
		self.t.Fatal(err)
	}
	return tokenPath
}

// A reader of the world behind the lease stand-in, on store, its random offsets 0.
func newEvsSubscribeTest(t *testing.T, world *evsTestWorld, handler http.Handler, store SidecarStore) *evsTestClient {
	t.Helper()
	test := newEvsTestClient(t, handler, store)
	test.client.args.Gkm = world.gkm
	test.client.args.Config = func() GkmAuthView { return world.config }
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: evsTestId("subscriber"), ClientId: evsTestId("subscriber client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return 0 }
	return test
}

// The changes a listener saw.
type evsTestChanges struct {
	stateLock sync.Mutex
	changes   []*EvsRepoChange
	// how many came, for await, made on first use
	count *MonitorValue[int]
}

// The count's monitor.
func (self *evsTestChanges) counter() *MonitorValue[int] {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.count == nil {
		self.count = NewMonitorValue(len(self.changes))
	}
	return self.count
}

func (self *evsTestChanges) add(change *EvsRepoChange) {
	counter := self.counter()
	count := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.changes = append(self.changes, change)
		return len(self.changes)
	}()
	counter.Set(count)
}

// Waits until a change at version or past it came, or ctx ends: a bound on a hang, never what a test proves by.
func (self *evsTestChanges) await(ctx context.Context, version uint64) error {
	counter := self.counter()
	for {
		_, changed := counter.Get()
		if versions := self.versions(); 0 < len(versions) && version <= slices.Max(versions) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no change at version %d came, only at %v: %w", version, self.versions(), ctx.Err())
		case <-changed:
		}
	}
}

// Each change's signer, in order.
func (self *evsTestChanges) signers() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	signers := []Id{}
	for _, change := range self.changes {
		signers = append(signers, change.SignerSidecarId)
	}
	return signers
}

func (self *evsTestChanges) versions() []uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := []uint64{}
	for _, change := range self.changes {
		versions = append(versions, change.Version)
	}
	return versions
}

func (self *evsTestChanges) last() *EvsRepoChange {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.changes) == 0 {
		return nil
	}
	return self.changes[len(self.changes)-1]
}

// A hint as evs sends one for the world's head: the repo's push sequence and EvsHeadChanged.
func (self *evsTestWorld) hint(test *evsTestClient, sequence uint64) {
	version, chain := self.head()
	delta, _ := proto.Marshal(&protocol.EvsHeadChanged{RefId: self.refId.Bytes(), Version: version, Chain: chain[:]})
	test.client.ReceiveHint(self.repoId, sequence, delta)
}

// FS-12 and §22.5: a subscription tokenizes its paths in the ref's epoch and leases them; 5 s after the 200 it rereads
// the head fresh, which catches a commit made before then that no hint named; a hinted commit after it is read; each
// change names the subscribed path it touched and its signer, and a commit touching none raises nothing.
func TestEvsSubscribeLeasesItsPrefixesAndReadsWhatMoved(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	// the hourly resync half an hour on, out of this test's way
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	repo := test.client.Repo(world.repoId)
	listened := &evsTestChanges{}
	remove := test.client.AddRepoChangeListener(&world.repoId, listened.add)
	defer remove()
	own := &evsTestChanges{}
	ctx := context.Background()
	if _, err := repo.Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs", "src/main.go"}, Changes: own.add}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		evsTestLeaseField(world.refId.Bytes(), 1, world.tokens("docs").Bytes()),
		evsTestLeaseField(world.refId.Bytes(), 1, world.tokens("src/main.go").Bytes()),
	}
	slices.Sort(want)
	if got := leases.fields(); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
	// a commit after the 200 and before the reread, which no hint names
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	test.client.subscriber.runDue(ctx)
	if versions := listened.versions(); len(versions) != 0 {
		t.Fatalf("changes before the reread: %v", versions)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	readsBefore := world.readCount()
	test.client.subscriber.runDue(ctx)
	if world.readCount() != readsBefore+1 {
		t.Fatalf("the reread read %d times", world.readCount()-readsBefore)
	}
	change := listened.last()
	if change == nil || change.Version != 2 || !slices.Equal(change.Paths, []string{"docs"}) || change.SignerSidecarId != world.signer.sidecarId || change.WholeRef {
		t.Fatalf("the reread's change %+v", change)
	}
	// a commit touching no subscribed path raises nothing; a hinted one touching a subpath does
	world.push(&evsTestChange{path: "other/x", content: []byte("x")})
	world.hint(test, 100)
	test.client.subscriber.runDue(ctx)
	if versions := listened.versions(); !slices.Equal(versions, []uint64{2}) {
		t.Fatalf("an untouched commit raised %v", versions)
	}
	test.clock.advance(time.Second)
	world.push(&evsTestChange{path: "src/main.go", content: []byte("main")})
	world.hint(test, 101)
	test.client.subscriber.runDue(ctx)
	change = listened.last()
	if change == nil || change.Version != 4 || !slices.Equal(change.Paths, []string{"src/main.go"}) {
		t.Fatalf("the hinted change %+v", change)
	}
	if versions := own.versions(); !slices.Equal(versions, []uint64{2, 4}) {
		t.Errorf("the subscription's own changes %v", versions)
	}
}

// FS-12: a crash after the lease's Redis write and before the 200: the retry writes the same lease and gets its 200.
// And a device that dies with the lease owed: its record is in the sealed store, and its next start leases it.
func TestEvsSubscribeRetriesUntilTheTwoHundredAcrossARestart(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	test := newEvsSubscribeTest(t, world, leases, store)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	leases.writeThenFailPosts = 1
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	if leases.postCount() != 2 || len(leases.fields()) != 1 {
		t.Fatalf("%d posts, leases %q", leases.postCount(), leases.fields())
	}
	// a second subscription whose lease never answers before the device dies
	leases.failPosts = 100
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"src"}}); err != nil {
		t.Fatal(err)
	}
	if len(leases.fields()) != 1 {
		t.Fatalf("leases %q", leases.fields())
	}
	test.client.Close()
	leases.failPosts = 0
	restarted := newEvsSubscribeTest(t, world, leases, store)
	restarted.client.subscriber.runDue(ctx)
	want := []string{
		evsTestLeaseField(world.refId.Bytes(), 1, world.tokens("docs").Bytes()),
		evsTestLeaseField(world.refId.Bytes(), 1, world.tokens("src").Bytes()),
	}
	slices.Sort(want)
	if got := leases.fields(); !slices.Equal(got, want) {
		t.Fatalf("after the restart: leases %q, want %q", got, want)
	}
	if count := len(restarted.client.subscriber.subscriptions); count != 2 {
		t.Errorf("%d subscriptions after the restart", count)
	}
}

// The hint rows: one past the repo's sequence reads only the named ref; a skip, the first hint, or a fall reads every
// subscribed ref of the repo, a fall as a gap that raises no alarm.
func TestEvsHintSequenceChoosesWhatToRead(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName}); err != nil {
		t.Fatal(err)
	}
	subscriber := test.client.subscriber
	queued := func() *evsSyncRequest {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		request := subscriber.syncs[world.repoId]
		delete(subscriber.syncs, world.repoId)
		return request
	}
	queued()
	cases := []struct {
		sequence uint64
		all      bool
	}{
		{sequence: 50, all: true},
		{sequence: 51, all: false},
		{sequence: 53, all: true},
		{sequence: 20, all: true},
		{sequence: 21, all: false},
	}
	for _, c := range cases {
		world.hint(test, c.sequence)
		request := queued()
		if request == nil || request.all != c.all || (!c.all && !request.refIds[world.refId]) {
			t.Errorf("sequence %d: %+v", c.sequence, request)
		}
	}
	// a hint for a repo nothing subscribes reads nothing
	delta, _ := proto.Marshal(&protocol.EvsHeadChanged{RefId: world.refId.Bytes(), Version: 1})
	test.client.ReceiveHint(evsTestId("other repo"), 1, delta)
	if _, ok := subscriber.syncs[evsTestId("other repo")]; ok {
		t.Error("an unsubscribed repo queued a read")
	}
	// the fall, read through: a gap, never an alarm
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	world.hint(test, 3)
	subscriber.runDue(ctx)
	if alarms := test.eventsOf(SidecarEventHeadAlarm); len(alarms) != 0 {
		t.Errorf("a fall alarmed: %v", alarms)
	}
	// a reset that moved the topic reads at once, fresh
	test.client.ReceiveResync(world.repoId, 7)
	if request := queued(); request == nil || !request.all || !request.fresh {
		t.Errorf("the reset queued %+v", request)
	}
	if leases.refsListed != 0 {
		t.Fatalf("a named-ref-only subscription listed the repo %d times", leases.refsListed)
	}
}

// A coalesced hint requires two owned refs to be read. Response latency on
// the later ref must not delay delivery of the earlier ref's verified commits.
func TestEvsSubscriberDeliversVerifiedRefBeforeLaterRead(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "main.txt", content: []byte("existing main")})
	earlier := world.otherRef(EvsOwnedRefName(world.signer.sidecarId, "one"))
	later := world.otherRef(EvsOwnedRefName(world.signer.sidecarId, "two"))
	if later.refId.Cmp(earlier.refId) < 0 {
		earlier, later = later, earlier
	}
	earlier.owned, later.owned = true, true

	leases := newEvsTestLeases(world)
	listing := &protocol.EvsRefsReply{Format: 1, PushSequence: 10, All: true, Refs: []*protocol.EvsHeadSummary{{RefId: world.refId.Bytes()}}}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") {
			leases.ServeHTTP(writer, request)
			return
		}
		body, err := proto.Marshal(listing)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = writer.Write(body)
	})
	test := newEvsSubscribeTest(t, world, handler, newEvsTestStore(t))
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	type notice struct {
		change *EvsRepoChange
		at     time.Time
	}
	var notices []notice
	remove := test.client.AddRepoChangeListener(&world.repoId, func(change *EvsRepoChange) {
		notices = append(notices, notice{change: change, at: test.clock.Now()})
	})
	defer remove()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{}); err != nil {
		t.Fatal(err)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	subscriber.runDue(ctx)
	if len(notices) != 0 {
		t.Fatalf("the baseline read delivered %d historical notices", len(notices))
	}

	earlier.push(&evsTestChange{path: "one.txt", content: []byte("one")})
	earlier.push(&evsTestChange{path: "two.txt", content: []byte("two")})
	later.push(&evsTestChange{path: "later.txt", content: []byte("later")})
	committedAt := test.clock.Now()
	listing = &protocol.EvsRefsReply{Format: 1, PushSequence: 13, Refs: []*protocol.EvsHeadSummary{
		{RefId: earlier.refId.Bytes()}, {RefId: later.refId.Bytes()},
	}}
	const delay = 3 * time.Second
	noticesBeforeLaterRead := -1
	later.beforeRead = func(request *protocol.EvsReadRequest) {
		if noticesBeforeLaterRead == -1 {
			noticesBeforeLaterRead = len(notices)
			test.clock.advance(delay)
		}
	}
	later.hint(test, 13)
	subscriber.runDue(ctx)
	subscriber.runDue(ctx)

	wants := []struct {
		ref     *evsTestWorld
		version uint64
	}{{ref: earlier, version: 1}, {ref: earlier, version: 2}, {ref: later, version: 1}}
	if len(notices) != len(wants) {
		t.Fatalf("got %d signed notices, want %d", len(notices), len(wants))
	}
	for index, want := range wants {
		got := notices[index].change
		pushId, err := IdFromBytes(want.ref.commits[want.version-1].parsed.Push.GetPushId())
		if err != nil || got.Gap || got.RepoId != world.repoId || got.RefId != want.ref.refId ||
			got.Version != want.version || got.PushId != pushId || got.SignerSidecarId != world.signer.sidecarId {
			t.Fatalf("notice %d does not match its signed ref, version, push and signer: %+v, %v", index, got, err)
		}
	}
	if first, second := notices[0].at.Sub(committedAt), notices[1].at.Sub(committedAt); noticesBeforeLaterRead != 2 ||
		2*time.Second < first || 2*time.Second < second || notices[2].at.Sub(committedAt) < delay {
		t.Fatalf("the later ref's %v read saw %d earlier notices, which arrived after %v and %v", delay, noticesBeforeLaterRead, first, second)
	}
}

// A wildcard subscriber finishes its first daily listing before the owned
// refs exist. The service coalesces their commits to its latest hint. The
// omitted ref must still be found and independently verified.
func TestEvsSubscriberDiscoversOwnedRefsAcrossCoalescedHints(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "main.txt", content: []byte("the existing head")})
	leases := newEvsTestLeases(world)
	main := &protocol.EvsHeadSummary{RefId: world.refId.Bytes()}
	listing := &protocol.EvsRefsReply{Format: 1, PushSequence: 10, All: true, Refs: []*protocol.EvsHeadSummary{main}}
	var queries []string
	refuseListing := 0
	var refusalWait uint32
	var beforeListingReply func()
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") {
			leases.ServeHTTP(writer, request)
			return
		}
		queries = append(queries, request.URL.Query().Get("moved_after"))
		if refuseListing != 0 {
			status := refuseListing
			refuseListing = 0
			if status == http.StatusNotFound {
				writer.WriteHeader(status)
				return
			}
			code := protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE
			if status == http.StatusTooManyRequests {
				code = protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT
			}
			body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: code, RetryAfterMs: refusalWait})
			writer.WriteHeader(status)
			writer.Write(body)
			return
		}
		if beforeListingReply != nil {
			before := beforeListingReply
			beforeListingReply = nil
			before()
		}
		body, _ := proto.Marshal(listing)
		writer.Write(body)
	})
	test := newEvsSubscribeTest(t, world, handler, newEvsTestStore(t))
	test.client.settings.ReadRetryCount = 0
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	changes := map[Id][]*EvsRepoChange{}
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{Changes: func(change *EvsRepoChange) {
		changes[change.RefId] = append(changes[change.RefId], change)
	}}); err != nil {
		t.Fatal(err)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	subscriber.runDue(ctx)
	if !slices.Equal(queries, []string{""}) || len(changes) != 0 {
		t.Fatalf("the daily baseline must list one existing ref with no historical event: %v %v", queries, changes)
	}
	owned := func(label string) *evsTestWorld {
		ref := world.otherRef(EvsOwnedRefName(world.signer.sidecarId, label))
		ref.owned = true
		ref.beforeRead = func(request *protocol.EvsReadRequest) {
			if !request.GetFresh() {
				t.Errorf("a newly discovered ref %s was read from the cache", ref.refId)
			}
		}
		ref.push(&evsTestChange{path: label + ".txt", content: []byte(label)})
		return ref
	}
	check := func(ref *evsTestWorld, count int) {
		t.Helper()
		heard := changes[ref.refId]
		if len(heard) != count {
			t.Fatalf("verified %d events for signed ref %s, want %d (listing cursors %v)", len(heard), ref.refId, count, queries)
		}
		for index, notice := range heard {
			pushId, err := IdFromBytes(ref.commits[index].parsed.Push.GetPushId())
			if err != nil || notice.Gap || notice.Version != uint64(index+1) ||
				notice.PushId != pushId || notice.SignerSidecarId != world.signer.sidecarId ||
				notice.SignedAt.UnixMilli() != ref.commits[index].parsed.Push.GetTimeMs() {
				t.Fatalf("ref %s emitted a different signed receipt: %+v", ref.refId, notice)
			}
		}
	}
	omitted, latest := owned("omitted"), owned("hinted")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 12, Refs: []*protocol.EvsHeadSummary{{RefId: omitted.refId.Bytes()}, {RefId: latest.refId.Bytes()}},
	}
	refuseListing = http.StatusServiceUnavailable
	latest.hint(test, 12)
	subscriber.runDue(ctx)
	check(latest, 1)
	check(omitted, 0)
	if !slices.Equal(queries, []string{"", "10"}) {
		t.Fatalf("the gap did not list from the successful baseline: %v", queries)
	}
	test.clock.advance(test.client.settings.ReadRetryWait)
	subscriber.runDue(ctx)
	check(latest, 1)
	check(omitted, 1)
	if !slices.Equal(queries, []string{"", "10", "10"}) {
		t.Fatalf("a temporary listing failure moved the discovery cursor: %v", queries)
	}

	// The next sequence needs only its named ref. A reset or fall needs a
	// whole listing and starts discovery again at the new sequence.
	latest.beforeRead = nil
	latest.push(&evsTestChange{path: "hinted.txt", content: []byte("the next commit")})
	latest.hint(test, 13)
	subscriber.runDue(ctx)
	check(latest, 2)
	if len(queries) != 3 {
		t.Fatalf("a consecutive hint caused ref discovery: %v", queries)
	}
	afterFall := owned("after-fall")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 2, All: true, Refs: []*protocol.EvsHeadSummary{main, {RefId: afterFall.refId.Bytes()}},
	}
	latest.hint(test, 2)
	subscriber.runDue(ctx)
	check(afterFall, 1)
	afterReset := owned("after-reset")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 4, All: true, Refs: []*protocol.EvsHeadSummary{main, {RefId: afterReset.refId.Bytes()}},
	}
	test.client.ReceiveResync(world.repoId, 4)
	subscriber.runDue(ctx)
	check(afterReset, 1)
	afterNextGap := owned("after-next-gap")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 6, Refs: []*protocol.EvsHeadSummary{{RefId: afterNextGap.refId.Bytes()}},
	}
	afterNextGap.hint(test, 6)
	subscriber.runDue(ctx)
	check(afterNextGap, 1)
	if !slices.Equal(queries, []string{"", "10", "10", "", "", "4"}) {
		t.Fatalf("fall and reset did not refresh discovery, or kept the previous epoch's cursor: %v", queries)
	}

	// A quota window is independent of named reads and cannot be shortened
	// by another hint while discovery is owed.
	quotaOmitted := owned("quota-omitted")
	quotaNamed := owned("quota-named")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 8, Refs: []*protocol.EvsHeadSummary{{RefId: quotaOmitted.refId.Bytes()}, {RefId: quotaNamed.refId.Bytes()}},
	}
	refuseListing, refusalWait = http.StatusTooManyRequests, uint32((45 * time.Second).Milliseconds())
	quotaNamed.hint(test, 8)
	subscriber.runDue(ctx)
	check(quotaNamed, 1)
	check(quotaOmitted, 0)
	test.clock.advance(time.Second)
	latest.hint(test, 9)
	subscriber.runDue(ctx)
	if !slices.Equal(queries[6:], []string{"6"}) {
		t.Fatalf("a named hint retried discovery before Retry-After: %v", queries)
	}
	test.clock.advance(44 * time.Second)
	subscriber.runDue(ctx)
	check(quotaOmitted, 1)
	if !slices.Equal(queries[6:], []string{"6", "6"}) {
		t.Fatalf("the quota retry did not keep its prior cursor: %v", queries)
	}

	// A listing in flight during reset cannot restore its old cursor. A
	// terminal old-route refusal of the reset's listing allows head reads,
	// but leaves the next gap owing an unfiltered listing.
	listing.PushSequence = 11
	beforeListingReply = func() { test.client.ReceiveResync(world.repoId, 2) }
	latest.hint(test, 11)
	subscriber.runDue(ctx)
	refuseListing = http.StatusNotFound
	subscriber.runDue(ctx)
	resetRecovery := owned("reset-recovery")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 12, All: true, Refs: []*protocol.EvsHeadSummary{main, {RefId: resetRecovery.refId.Bytes()}},
	}
	latest.hint(test, 12)
	subscriber.runDue(ctx)
	check(resetRecovery, 1)
	if !slices.Equal(queries[8:], []string{"8", "", ""}) {
		t.Fatalf("a pre-reset reply or a final refusal restored the old cursor: %v", queries)
	}

	// With the hourly round out of the way, the first hint of the UTC day
	// is consecutive. The new ref needs discovery even though its hint is absent.
	now := test.clock.Now().UTC()
	tomorrow := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	subscriber.nextResyncAt = tomorrow.Add(time.Hour)
	test.clock.advance(tomorrow.Sub(now))
	rollover := owned("daily-rollover")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 13, All: true, Refs: []*protocol.EvsHeadSummary{main, {RefId: rollover.refId.Bytes()}},
	}
	scansBeforeRollover := len(queries)
	latest.hint(test, 13)
	subscriber.runDue(ctx)
	check(rollover, 1)
	if !slices.Equal(queries[scansBeforeRollover:], []string{""}) {
		t.Fatalf("the first consecutive hint of the UTC day did not list every ref: %v", queries)
	}

	// The discovery route obtains its real token before HTTP. The OAuth
	// exchange can refuse that attempt with a retry window of its own.
	serviceToken := test.client.http.serviceToken
	var exchangeErr error
	test.client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
		if exchangeErr != nil {
			err := exchangeErr
			exchangeErr = nil
			return "", err
		}
		return serviceToken(ctx, resource, scopes)
	}
	exchangeOmitted := owned("exchange-omitted")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 15, Refs: []*protocol.EvsHeadSummary{{RefId: exchangeOmitted.refId.Bytes()}},
	}
	exchangeErr = &SidecarApiError{Status: http.StatusServiceUnavailable, RetryAfterMs: 45_000}
	scansBeforeExchange := len(queries)
	latest.hint(test, 15)
	subscriber.runDue(ctx)
	if exchangeErr != nil || len(queries) != scansBeforeExchange {
		t.Fatalf("the discovery's temporary exchange refusal was not exercised: %v %v", exchangeErr, queries)
	}
	check(exchangeOmitted, 0)
	test.clock.advance(time.Second)
	latest.hint(test, 16)
	subscriber.runDue(ctx)
	if len(queries) != scansBeforeExchange {
		t.Fatalf("another hint cut short the exchange's retry window: %v", queries)
	}
	test.clock.advance(44 * time.Second)
	subscriber.runDue(ctx)
	check(exchangeOmitted, 1)
	if !slices.Equal(queries[scansBeforeExchange:], []string{"13"}) {
		t.Fatalf("the exchange retry lost the last successful listing cursor: %v", queries)
	}

	scansBeforeDenial := len(queries)
	exchangeErr = &SidecarApiError{Status: http.StatusBadRequest, Code: "invalid_grant"}
	latest.hint(test, 18)
	subscriber.runDue(ctx)
	test.clock.advance(time.Minute)
	subscriber.runDue(ctx)
	if exchangeErr != nil || len(queries) != scansBeforeDenial {
		t.Fatalf("discovery retried a definitive exchange refusal: %v %v", exchangeErr, queries)
	}

	// A final listing denial can slow ordinary retries for this UTC day.
	// It must not carry that local cooldown over to the first sync tomorrow.
	now = test.clock.Now().UTC()
	tomorrow = now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	subscriber.nextResyncAt = tomorrow.Add(time.Hour)
	for _, state := range subscriber.subscriptions {
		state.renewAt = tomorrow.Add(time.Hour)
	}
	test.clock.advance(tomorrow.Add(-time.Second).Sub(now))
	refuseListing = http.StatusNotFound
	scansBeforeLastDay := len(queries)
	test.client.ReceiveResync(world.repoId, 30)
	subscriber.runDue(ctx)
	if !slices.Equal(queries[scansBeforeLastDay:], []string{""}) {
		t.Fatalf("the before-midnight listing refusal was not exercised: %v", queries)
	}
	firstNextDay := owned("after-day-denial")
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 31, All: true, Refs: []*protocol.EvsHeadSummary{main, {RefId: firstNextDay.refId.Bytes()}},
	}
	test.clock.advance(time.Second)
	latest.hint(test, 31)
	subscriber.runDue(ctx)
	check(firstNextDay, 1)
	if !slices.Equal(queries[scansBeforeLastDay:], []string{"", ""}) {
		t.Fatalf("the local denial cooldown blocked the next UTC day's listing: %v", queries)
	}
}

// Discovery uses the same bounded scope-propagation window as other EVS
// callers. Known heads can advance while a wildcard scan waits for the gate.
func TestEvsSubscriberRefDiscoveryWaitsForNewScopeWithinGateWindow(t *testing.T) {
	for _, grant := range []bool{true, false} {
		func(t *testing.T) {
			ctx := t.Context()
			world := newEvsTestWorld(t)
			world.push(&evsTestChange{path: "main.txt", content: []byte("signed seed")})
			leases := newEvsTestLeases(world)
			listing := &protocol.EvsRefsReply{
				Format: 1, PushSequence: 10, All: true, Refs: []*protocol.EvsHeadSummary{{RefId: world.refId.Bytes()}},
			}
			var queries []string
			handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") {
					leases.ServeHTTP(writer, request)
					return
				}
				queries = append(queries, request.URL.Query().Get("moved_after"))
				body, _ := proto.Marshal(listing)
				writer.Write(body)
			})
			test := newEvsSubscribeTest(t, world, handler, newEvsTestStore(t))
			settings, subscriber := test.client.settings, test.client.subscriber
			settings.ExchangeScopeWaitTimeout = 2500 * time.Millisecond
			subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
			changes := map[Id]*EvsRepoChange{}
			if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{Changes: func(change *EvsRepoChange) {
				changes[change.RefId] = change
			}}); err != nil {
				t.Fatal(err)
			}
			test.clock.advance(settings.SubscribeRereadDelay)
			subscriber.runDue(ctx)
			if !slices.Equal(queries, []string{""}) {
				t.Fatalf("the initial daily full listing did not run: %q", queries)
			}
			omitted := world.otherRef(EvsOwnedRefName(world.signer.sidecarId, "scope"))
			omitted.owned = true
			omitted.push(&evsTestChange{path: "scope.txt", content: []byte("signed omitted head")})
			listing = &protocol.EvsRefsReply{
				Format: 1, PushSequence: 12, Refs: []*protocol.EvsHeadSummary{{RefId: omitted.refId.Bytes()}},
			}

			origin := test.clock.Now()
			var deniedAt []time.Duration
			denyNextToken := true
			serviceToken := test.client.http.serviceToken
			test.client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
				if denyNextToken {
					denyNextToken = false
					deniedAt = append(deniedAt, test.clock.Now().Sub(origin))
					return "", &SidecarApiError{Status: http.StatusBadRequest, Code: sidecarExchangeCodeInvalidScope}
				}
				return serviceToken(ctx, resource, scopes)
			}
			world.push(&evsTestChange{path: "main.txt", content: []byte("known head during the gap")})
			world.hint(test, 12)
			subscriber.runDue(ctx)
			if !slices.Equal(deniedAt, []time.Duration{0}) || changes[omitted.refId] != nil ||
				changes[world.refId] == nil || changes[world.refId].Version != 2 {
				t.Fatalf("waiting for discovery stalled the known head or yielded an unverified ref: refusals=%v changes=%v", deniedAt, changes)
			}
			if grant {
				test.clock.advance(time.Second)
				subscriber.runDue(ctx)
				change := changes[omitted.refId]
				pushId, err := IdFromBytes(omitted.commits[0].parsed.Push.GetPushId())
				if err != nil || change == nil || change.Version != 1 || change.Gap || change.PushId != pushId ||
					change.SignerSidecarId != world.signer.sidecarId || !slices.Equal(queries, []string{"", "10"}) {
					t.Fatalf("the scope grant did not recover the signed omitted ref from its previous cursor: %+v %q", change, queries)
				}
				return
			}

			for _, at := range []time.Duration{time.Second, 2 * time.Second, 2500 * time.Millisecond} {
				test.clock.advance(at - test.clock.Now().Sub(origin))
				denyNextToken = true
				if at == time.Second {
					world.push(&evsTestChange{path: "main.txt", content: []byte("another named head")})
					world.hint(test, 13)
				}
				subscriber.runDue(ctx)
			}
			test.clock.advance(time.Second)
			denyNextToken = true
			subscriber.runDue(ctx)
			if !slices.Equal(deniedAt, []time.Duration{0, time.Second, 2 * time.Second, 2500 * time.Millisecond}) ||
				!slices.Equal(queries, []string{""}) || changes[omitted.refId] != nil || changes[world.refId].Version != 3 {
				t.Fatalf("the scope wait did not end at its configured bound or stalled a named head: refusals=%v queries=%q changes=%v",
					deniedAt, queries, changes)
			}
		}(t)
	}
}

// A final reply can cross midnight. It still came from the previous day's
// full scan, so its local refusal cooldown must not postpone the first scan
// of the new UTC day. A server Retry-After follows the receipt's clock.
func TestEvsSubscriberDailyDiscoveryAfterDelayedDenial(t *testing.T) {
	ctx := t.Context()
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "main.txt", content: []byte("signed seed")})
	leases := newEvsTestLeases(world)
	main := &protocol.EvsHeadSummary{RefId: world.refId.Bytes()}
	listing := &protocol.EvsRefsReply{Format: 1, PushSequence: 10, All: true, Refs: []*protocol.EvsHeadSummary{main}}
	var queries []string
	var beforeDeny func()
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") {
			leases.ServeHTTP(writer, request)
			return
		}
		queries = append(queries, request.URL.Query().Get("moved_after"))
		if beforeDeny != nil {
			before := beforeDeny
			beforeDeny = nil
			before()
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := proto.Marshal(listing)
		writer.Write(body)
	})
	test := newEvsSubscribeTest(t, world, handler, newEvsTestStore(t))
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	changes := map[Id]*EvsRepoChange{}
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{Changes: func(change *EvsRepoChange) {
		changes[change.RefId] = change
	}}); err != nil {
		t.Fatal(err)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	subscriber.runDue(ctx)
	if !slices.Equal(queries, []string{""}) {
		t.Fatalf("no initial unfiltered listing: %q", queries)
	}
	now := test.clock.Now().UTC()
	tomorrow := now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	subscriber.nextResyncAt = tomorrow.Add(time.Hour)
	for _, state := range subscriber.subscriptions {
		state.renewAt = tomorrow.Add(time.Hour)
	}
	test.clock.advance(tomorrow.Add(-time.Second).Sub(now))
	beforeDeny = func() { test.clock.advance(2 * time.Second) }
	test.client.ReceiveResync(world.repoId, 20)
	subscriber.runDue(ctx)
	if beforeDeny != nil || !slices.Equal(queries, []string{"", ""}) || !test.clock.Now().Equal(tomorrow.Add(time.Second)) {
		t.Fatalf("the final listing refusal did not cross midnight: %q at %s", queries, test.clock.Now())
	}
	newRef := world.otherRef(EvsOwnedRefName(world.signer.sidecarId, "after-delayed-denial"))
	newRef.owned = true
	newRef.push(&evsTestChange{path: "owned.txt", content: []byte("first signed change of the day")})
	listing = &protocol.EvsRefsReply{
		Format: 1, PushSequence: 21, All: true, Refs: []*protocol.EvsHeadSummary{main, {RefId: newRef.refId.Bytes()}},
	}
	world.push(&evsTestChange{path: "main.txt", content: []byte("one-past hint on a known ref")})
	world.hint(test, 21)
	subscriber.runDue(ctx)
	change := changes[newRef.refId]
	pushId, err := IdFromBytes(newRef.commits[0].parsed.Push.GetPushId())
	if err != nil || change == nil || change.Version != 1 || change.Gap || change.PushId != pushId ||
		change.SignerSidecarId != world.signer.sidecarId || !slices.Equal(queries, []string{"", "", ""}) {
		t.Fatalf("the prior day's refusal suppressed today's signed discovery: %+v, queries %q", change, queries)
	}
}

// FS-12's loss row: the lease family lost, the hourly resync lists the caller's leases, finds them gone, re-creates
// them and reads every subscribed head fresh.
func TestEvsHourlyResyncReCreatesLostLeases(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	subscriber.runDue(ctx)
	leased := leases.fields()
	leases.lose()
	test.clock.advance(test.client.settings.SubscribeResyncInterval)
	readsBefore := world.readCount()
	subscriber.runDue(ctx)
	subscriber.runDue(ctx)
	if got := leases.fields(); !slices.Equal(got, leased) {
		t.Fatalf("after the resync: leases %q, want %q", got, leased)
	}
	if leases.lists == 0 || world.readCount() == readsBefore {
		t.Errorf("the resync listed %d times and read %d times", leases.lists, world.readCount()-readsBefore)
	}
}

// A store's endpoint whose calls handler answers.
func evsTestStoreEndpoint(test *evsTestClient, handler http.Handler, held bool) StorageEndpoint {
	endpoint := StorageEndpoint{
		Url: "https://evs.example", PeerAuthenticated: held,
		Transport: evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			recorder, served := httptest.NewRecorder(), request.Clone(request.Context())
			if served.Body == nil {
				served.Body = http.NoBody
			}
			handler.ServeHTTP(recorder, served)
			return recorder.Result(), nil
		}),
	}
	if held {
		// StorageServiceUrl, which the page Worker's leg does not name
		endpoint.Url = "http://evs-store.invalid"
	} else {
		endpoint.Token = test.client.http.serviceToken
	}
	return endpoint
}

// A network's store moves up: the hosted store has none of the leases its holder gave, so a device that goes over asks for
// each at once, and hears what the others write there without waiting for its hourly resync.
func TestEvsSubscriberLeasesAgainWhereItsStoreMovedUp(t *testing.T) {
	world := newEvsTestWorld(t)
	held, hosted := newEvsTestLeases(world), newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, hosted, newEvsTestStore(t))
	if err := test.client.SetStoreEndpoint(evsTestStoreEndpoint(test, held, true)); err != nil {
		t.Fatal(err)
	}
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	subscriber.runDue(ctx)
	leased := held.fields()
	if len(leased) == 0 || len(hosted.fields()) != 0 {
		t.Fatalf("before the move: leases %q at the holder and %q at the hosted store", leased, hosted.fields())
	}
	if err := test.client.SetStoreEndpoint(evsTestStoreEndpoint(test, hosted, false)); err != nil {
		t.Fatal(err)
	}
	subscriber.runDue(ctx)
	if got := hosted.fields(); !slices.Equal(got, leased) {
		t.Fatalf("after the move: leases %q at the hosted store, want %q", got, leased)
	}
	// the same store named anew costs nothing
	posts := hosted.postCount()
	if err := test.client.SetStoreEndpoint(evsTestStoreEndpoint(test, hosted, false)); err != nil {
		t.Fatal(err)
	}
	subscriber.runDue(ctx)
	if got := hosted.postCount(); got != posts {
		t.Errorf("the hosted store named again was asked for %d leases", got-posts)
	}
}

// A hosted store whose device follows a move up there: the repos that did not move yet are not there.
type evsTestFollowingTransport struct {
	http.RoundTripper
	follows bool
	// what the store refuses a lease with, 0 for nothing
	refuses protocol.EvsRefusalCode
}

// What the test says of the device.
func (self *evsTestFollowingTransport) followsStore() bool { return self.follows }

// No hints: nothing here listens for them.
func (self *evsTestFollowingTransport) leftHints() (StorageHintSource, <-chan struct{}) {
	return nil, nil
}

// Refuses a subscription as the test set, and passes any other request.
func (self *evsTestFollowingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if self.refuses == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED || request.URL.Path != "/evs/v1/subscriptions" {
		return self.RoundTripper.RoundTrip(request)
	}
	recorder, body := httptest.NewRecorder(), []byte(nil)
	body, _ = proto.Marshal(&protocol.EvsRefusalReply{Code: self.refuses})
	recorder.WriteHeader(evsRefusalStatuses[self.refuses])
	recorder.Write(body)
	return recorder.Result(), nil
}

// A repo that has not moved up yet has no lease at the hosted store, which is no end of its subscription: the lease stays
// owed, is asked for at a retry's pace and stands soon after the repo came. Once the move is over the refusal is final.
func TestEvsSubscriptionOutwaitsItsReposMoveUp(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	endpoint := evsTestStoreEndpoint(test, leases, false)
	transport := &evsTestFollowingTransport{RoundTripper: endpoint.Transport, follows: true}
	endpoint.Transport = transport
	if err := test.client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	subscriber, repo := test.client.subscriber, test.client.Repo(world.repoId)
	subscriber.random = func(limit time.Duration) time.Duration { return limit }
	args := &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED,
	} {
		transport.refuses = code
		subscription, err := repo.Subscribe(ctx, args)
		if err != nil {
			t.Fatalf("a subscription in a repo to come, refused %v: %v", code, err)
		}
		// what was written before the lease that the store left took is read soon after
		if request := subscriber.syncs[world.repoId]; request == nil || !request.fresh || request.dueAt.IsZero() {
			t.Fatalf("a subscription in a repo to come, refused %v, has no read queued: %+v", code, request)
		}
		for range 12 {
			test.clock.advance(test.client.settings.SubscribeRetryMaxWait)
			subscriber.runDue(ctx)
		}
		if fields := leases.fields(); len(fields) != 0 {
			t.Fatalf("a repo that is not there is leased: %q", fields)
		}
		transport.refuses = 0
		test.clock.advance(test.client.settings.SubscribeRetryMaxWait)
		subscriber.runDue(ctx)
		if fields := leases.fields(); len(fields) == 0 {
			t.Fatalf("no lease %s after the repo came, refused %v before", test.client.settings.SubscribeRetryMaxWait, code)
		}
		subscription.Close()
		subscriber.runDue(ctx)
	}
	transport.follows, transport.refuses = false, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND
	if _, err := repo.Subscribe(ctx, args); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		t.Fatalf("a subscription in a repo that is not there, no store followed: %v", err)
	}
}

// The app ends before the hosted store it went over to gave its leases, as it can on any of the days a repo is still to come
// there: what is kept says which store gave a lease, so the next start asks the hosted store for each and takes none of the
// holder's for one of its own. A lease of the store in use is asked for by no start.
func TestEvsSubscriberTakesNoHoldersLeaseForTheHostedStoresOverARestart(t *testing.T) {
	world := newEvsTestWorld(t)
	held, hosted, store := newEvsTestLeases(world), newEvsTestLeases(world), newEvsTestStore(t)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	start := func(leases *evsTestLeases, isHeld bool) *evsTestClient {
		t.Helper()
		test := newEvsSubscribeTest(t, world, leases, store)
		if err := test.client.SetStoreEndpoint(evsTestStoreEndpoint(test, leases, isHeld)); err != nil {
			t.Fatal(err)
		}
		test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
		return test
	}
	first := start(held, true)
	if _, err := first.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	leased, posts := held.fields(), held.postCount()
	if len(leased) == 0 {
		t.Fatal("the holder gave no lease")
	}
	start(held, true).client.subscriber.runDue(ctx)
	if got := held.postCount(); got != posts {
		t.Fatalf("a start on the same store asked for %d leases", got-posts)
	}

	// the repo is still to come: no lease yet, over two starts
	for range 2 {
		test := start(hosted, false)
		endpoint := evsTestStoreEndpoint(test, hosted, false)
		endpoint.Transport = &evsTestFollowingTransport{
			RoundTripper: endpoint.Transport, follows: true, refuses: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND,
		}
		if err := test.client.SetStoreEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
		test.client.subscriber.runDue(ctx)
	}
	start(hosted, false).client.subscriber.runDue(ctx)
	if got := hosted.fields(); !slices.Equal(got, leased) {
		t.Fatalf("a start after the repo came leased %q at the hosted store, want %q", got, leased)
	}
	posts = hosted.postCount()
	start(hosted, false).client.subscriber.runDue(ctx)
	if got := hosted.postCount(); got != posts {
		t.Fatalf("a start on the hosted store asked for %d leases it had", got-posts)
	}
}

// The store in use answers a lease that the repo moved, and by that answer the client goes over: its refusal is no word of
// the store in use now, which leases it in the next round, whichever of the two a device holds, or both.
func TestEvsSubscriptionOutlivesTheMovedAnswerThatSwitchesItsStore(t *testing.T) {
	for _, c := range []struct{ fromHeld, toHeld bool }{{toHeld: true}, {fromHeld: true}, {fromHeld: true, toHeld: true}} {
		world := newEvsTestWorld(t)
		left, inUse := newEvsTestLeases(world), newEvsTestLeases(world)
		test := newEvsSubscribeTest(t, world, left, newEvsTestStore(t))
		endpoint := evsTestStoreEndpoint(test, left, c.fromHeld)
		reads := endpoint.Transport
		endpoint.Transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.URL.Path != "/evs/v1/subscriptions" {
				return reads.RoundTrip(request)
			}
			// the store's observer moves the clients before the call has its answer (activeStoreHandle)
			if err := test.client.SetStoreEndpoint(evsTestStoreEndpoint(test, inUse, c.toHeld)); err != nil {
				t.Error(err)
			}
			moved, recorder := protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, httptest.NewRecorder()
			evsTestRefuse(recorder, &evsTestRefusal{status: evsRefusalStatuses[moved], reply: &protocol.EvsRefusalReply{Code: moved}})
			return recorder.Result(), nil
		})
		if err := test.client.SetStoreEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
		world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
		ctx := context.Background()
		if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
			t.Fatalf("a subscription as its store moved, %+v: %v", c, err)
		}
		test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
		test.client.subscriber.runDue(ctx)
		if len(inUse.fields()) == 0 || len(left.fields()) != 0 {
			t.Fatalf("leases %q at the store in use and %q at the one left, %+v", inUse.fields(), left.fields(), c)
		}
	}
}

// A store that calls listed once a listing under prefix is read, on the lister's goroutine.
type evsTestListedStore struct {
	SidecarStore
	prefix string
	listed func()
}

// Lists, and then has the other thing happen where the prefix is the test's.
func (self *evsTestListedStore) List(prefix string) ([]SidecarStoreEntry, error) {
	entries, err := self.SidecarStore.List(prefix)
	if prefix == self.prefix {
		self.listed()
	}
	return entries, err
}

// The client goes over to the hosted store while a start still reads the subscriptions kept: the leases its holder gave are
// not taken for the hosted store's either.
func TestEvsSubscriberTakesNoHoldersLeaseWhereItsStoreMovesUpAsItLoads(t *testing.T) {
	world := newEvsTestWorld(t)
	held, hosted, store := newEvsTestLeases(world), newEvsTestLeases(world), newEvsTestStore(t)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	first := newEvsSubscribeTest(t, world, held, store)
	if err := first.client.SetStoreEndpoint(evsTestStoreEndpoint(first, held, true)); err != nil {
		t.Fatal(err)
	}
	if _, err := first.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	leased := held.fields()
	if len(leased) == 0 {
		t.Fatal("the holder gave no lease")
	}

	listed := &evsTestListedStore{SidecarStore: store, prefix: evsSubscriptionDirectory}
	next := newEvsSubscribeTest(t, world, hosted, listed)
	if err := next.client.SetStoreEndpoint(evsTestStoreEndpoint(next, held, true)); err != nil {
		t.Fatal(err)
	}
	subscriber := next.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	// the load reads what is kept and waits for the lock, which this test lets go of
	listed.listed = subscriber.stateLock.Lock
	loaded := make(chan error, 1)
	go func() { loaded <- subscriber.load() }()
	func() {
		defer subscriber.stateLock.Unlock()
		awaitTestParked(t, "the load, its records read", "sync.Mutex.Lock", "sidecar.(*evsSubscriber).load", loaded)
		// SetStoreEndpoint up to its leaseAgain, which would take the lock before the load and find no subscription yet
		next.client.http.setEndpoint(evsTestStoreEndpoint(next, hosted, false))
	}()
	if err := <-loaded; err != nil {
		t.Fatal(err)
	}
	subscriber.runDue(ctx)
	if got := hosted.fields(); !slices.Equal(got, leased) {
		t.Fatalf("leased %q at the hosted store, want %q", got, leased)
	}
}

// §11.10's renew row: a lease over 24 h old is renewed at a random time within the next hour, and a reconnect renews
// nothing.
func TestEvsLeaseRenewsOnceOverADayAtARandomTime(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return 10 * time.Minute }
	// keep the hourly resync out of the count
	subscriber.nextResyncAt = test.clock.Now().Add(1000 * time.Hour)
	posts := leases.postCount()
	test.clock.advance(test.client.settings.SubscribeRenewAge - time.Minute)
	subscriber.runDue(ctx)
	if leases.postCount() != posts {
		t.Fatal("renewed before a day")
	}
	test.clock.advance(time.Minute)
	subscriber.runDue(ctx)
	if leases.postCount() != posts {
		t.Fatal("renewed at once, not at its random time")
	}
	test.clock.advance(10 * time.Minute)
	subscriber.runDue(ctx)
	if leases.postCount() != posts+1 {
		t.Fatalf("%d renewals", leases.postCount()-posts)
	}
}

// A renewal that its store does not answer, as on a device with no network, waits before its next try as an owed lease
// does, and does not go again as soon as each round ends.
func TestEvsLeaseRenewalThatFailsWaitsForItsNextTry(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return 10 * time.Minute }
	// keep the hourly resync out of the count
	subscriber.nextResyncAt = test.clock.Now().Add(1000 * time.Hour)
	test.clock.advance(test.client.settings.SubscribeRenewAge)
	subscriber.runDue(ctx)
	failPosts := func(count int) {
		leases.stateLock.Lock()
		defer leases.stateLock.Unlock()
		leases.failPosts = count
	}
	failPosts(1000)
	posts := leases.postCount()
	test.clock.advance(10 * time.Minute)
	subscriber.runDue(ctx)
	failed := leases.postCount()
	if failed == posts {
		t.Fatal("no renewal was tried")
	}
	next := subscriber.runDue(ctx)
	if leases.postCount() != failed || !next.After(test.clock.Now()) {
		t.Fatalf("a renewal that failed went again at once %d times, the next round %s from now", leases.postCount()-failed, next.Sub(test.clock.Now()))
	}
	failPosts(0)
	test.clock.advance(test.client.settings.SubscribeRetryMinWait)
	subscriber.runDue(ctx)
	if leases.postCount() != failed+1 {
		t.Fatalf("%d renewals once the store answered", leases.postCount()-failed)
	}
	if next := subscriber.runDue(ctx); leases.postCount() != failed+1 || !next.After(test.clock.Now()) {
		t.Fatalf("renewed again after it was renewed: %d renewals", leases.postCount()-failed)
	}
}

// FS-4's closing case: a read finding the ref's current epoch past the lease's re-tokenizes the subscription, leases
// it in the new epoch and deletes the old epoch's lease; a change in either epoch still names its path.
func TestEvsPathEpochReCreatesLeasesInTheNewEpoch(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(nil, listened.add)
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	world.stateLock.Lock()
	world.currentEpoch = 2
	world.stateLock.Unlock()
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	world.hint(test, 40)
	subscriber := test.client.subscriber
	subscriber.runDue(ctx)
	subscriber.runDue(ctx)
	want := []string{evsTestLeaseField(world.refId.Bytes(), 2, world.tokensIn("docs", 2).Bytes())}
	if got := leases.fields(); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want epoch 2's %q", got, want)
	}
	if change := listened.last(); change == nil || change.Version != 2 || !slices.Equal(change.Paths, []string{"docs"}) {
		t.Errorf("the change %+v", change)
	}
	for id := range subscriber.subscriptions {
		if epoch := subscriber.subscriptions[id].pathEpoch; epoch != 2 {
			t.Errorf("the subscription's epoch %d", epoch)
		}
	}
}

// The holder's subscriptions share a whole-ref lease. The old epoch stays
// leased until their last view moves, then an exact DELETE removes only it.
func TestEvsPathEpochRetiresOnlyUnsharedWholeRefLease(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	repo := test.client.Repo(world.repoId)
	ctx := t.Context()
	world.push(&evsTestChange{path: "docs/a", content: []byte("before the epoch change")})
	for range 2 {
		subscription, err := repo.Subscribe(ctx, &EvsSubscribeArgs{RefId: &world.refId})
		if err != nil {
			t.Fatal(err)
		}
		defer subscription.Close()
	}
	oldField := evsTestLeaseField(world.refId.Bytes(), 1, nil)
	newField := evsTestLeaseField(world.refId.Bytes(), 2, nil)
	if got := leases.fields(); !slices.Equal(got, []string{oldField}) {
		t.Fatalf("the two subscribers share leases %q, want only %q", got, oldField)
	}
	world.stateLock.Lock()
	world.currentEpoch = 2
	world.stateLock.Unlock()
	version := world.push(&evsTestChange{path: "docs/b", content: []byte("after the epoch change")})
	result, err := repo.read(ctx, world.refId, nil, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	result.objects.close()
	if result.head.Version != version || result.head.Head.GetPathEpoch().GetCurrent() != 2 {
		t.Fatalf("the reader did not verify version %d at epoch 2: %+v", version, result.head)
	}
	views := subscriber.viewsOf(world.repoId, world.refId)
	if len(views) != 2 {
		t.Fatalf("%d subscription views, want two", len(views))
	}
	// Interleave the offers so the first moved view still shares the old key.
	subscriber.followEpoch(ctx, repo, world.refId, result.head, views[:1])
	subscriber.runDue(ctx)
	if got := leases.fields(); !slices.Equal(got, []string{oldField, newField}) || len(leases.deletes) != 0 {
		t.Fatalf("moving one view left leases %q and %d deletes, want both epochs and no deletes", got, len(leases.deletes))
	}
	subscriber.followEpoch(ctx, repo, world.refId, result.head, views[1:])
	subscriber.runDue(ctx)
	if got := leases.fields(); !slices.Equal(got, []string{newField}) {
		t.Fatalf("moving the final view left leases %q, want only epoch 2's %q", got, newField)
	}
	if len(leases.deletes) != 1 {
		t.Fatalf("moving the final view sent %d deletes, want one", len(leases.deletes))
	}
	deleteRequest := leases.deletes[0]
	if deleteRequest.GetPathEpoch() != 1 || !bytes.Equal(deleteRequest.GetRepoId(), world.repoId.Bytes()) ||
		!bytes.Equal(deleteRequest.GetRefId(), world.refId.Bytes()) || len(deleteRequest.GetPrefixes()) != 1 ||
		len(deleteRequest.GetPrefixes()[0].GetToken()) != 0 {
		t.Fatalf("the DELETE did not target only the old whole-ref lease: %v", deleteRequest)
	}
}

// An ordinary Subscribe can have an earlier POST in flight when a signed
// reread moves its ref. That earlier result may not settle the newer lease.
func TestEvsPathEpochIgnoresObsoleteLeaseReplies(t *testing.T) {
	for _, scenario := range []struct {
		name          string
		newLeaseFirst bool
		refuseOld     bool
	}{
		{name: "old_success_before_new"},
		{name: "old_success_after_new", newLeaseFirst: true},
		{name: "old_refusal_after_new", newLeaseFirst: true, refuseOld: true},
	} {
		func(t *testing.T) {
			world := newEvsTestWorld(t)
			leases := newEvsTestLeases(world)
			oldStarted, finishOld := make(chan struct{}), make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/evs/v1/subscriptions" {
					body, err := io.ReadAll(r.Body)
					request := &protocol.EvsSubscriptionRequest{}
					if err != nil || proto.Unmarshal(body, request) != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					r.Body.Close()
					r.Body = io.NopCloser(bytes.NewReader(body))
					if request.GetPathEpoch() == 1 {
						close(oldStarted)
						select {
						case <-finishOld:
						case <-r.Context().Done():
							w.WriteHeader(http.StatusServiceUnavailable)
							return
						}
						if scenario.refuseOld {
							refusal, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE})
							w.WriteHeader(http.StatusForbidden)
							w.Write(refusal)
							return
						}
					}
				}
				leases.ServeHTTP(w, r)
			})
			test := newEvsSubscribeTest(t, world, handler, newEvsTestStore(t))
			subscriber := test.client.subscriber
			subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
			repo := test.client.Repo(world.repoId)
			world.push(&evsTestChange{path: "docs/a", content: []byte("before the epoch change")})
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			type subscribeResult struct {
				subscription *EvsSubscription
				err          error
			}
			subscribed := make(chan subscribeResult, 1)
			go func() {
				subscription, err := repo.Subscribe(ctx, &EvsSubscribeArgs{RefId: &world.refId})
				subscribed <- subscribeResult{subscription: subscription, err: err}
			}()
			select {
			case <-oldStarted:
			case <-ctx.Done():
				t.Fatalf("the initial lease did not reach the fixture: %v", ctx.Err())
			}
			world.stateLock.Lock()
			world.currentEpoch = 2
			world.stateLock.Unlock()
			world.push(&evsTestChange{path: "docs/b", content: []byte("after the epoch change")})
			result, err := repo.read(ctx, world.refId, nil, 0, true)
			if err != nil {
				t.Fatal(err)
			}
			result.objects.close()
			if epoch := result.head.Head.GetPathEpoch().GetCurrent(); epoch != 2 {
				t.Fatalf("the reader verified epoch %d, want 2", epoch)
			}
			subscriber.followEpoch(ctx, repo, world.refId, result.head, subscriber.viewsOf(world.repoId, world.refId))
			oldField := evsTestLeaseField(world.refId.Bytes(), 1, nil)
			newField := evsTestLeaseField(world.refId.Bytes(), 2, nil)
			if scenario.newLeaseFirst {
				subscriber.runDue(ctx)
				if got := leases.fields(); !slices.Equal(got, []string{newField}) {
					t.Fatalf("the new lease did not settle while the old request was held: %q", got)
				}
			}
			close(finishOld)
			select {
			case got := <-subscribed:
				if got.err != nil || got.subscription == nil {
					t.Fatalf("the obsolete result interrupted the public subscription: %v", got.err)
				}
				defer got.subscription.Close()
			case <-ctx.Done():
				t.Fatalf("the outstanding initial lease did not finish: %v", ctx.Err())
			}
			if !scenario.newLeaseFirst {
				if got := leases.fields(); !slices.Equal(got, []string{oldField}) {
					t.Fatalf("the older live lease was retired before its replacement: %q", got)
				}
				subscriber.runDue(ctx)
			}
			if got := leases.fields(); !slices.Equal(got, []string{newField}) {
				t.Fatalf("the obsolete result left leases %q, want only epoch 2's %q", got, newField)
			}
		}(t)
	}
}

// Close retires confirmed older epochs while a newer lease is still owed, and
// removes any successful request that arrives after the subscription ended.
func TestEvsPathEpochClosesRetiredAndLateWholeRefLeases(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	armRenewal, renewalStarted, finishRenewal := make(chan struct{}), make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/evs/v1/subscriptions" {
			select {
			case <-armRenewal:
				close(renewalStarted)
				select {
				case <-finishRenewal:
				case <-r.Context().Done():
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			default:
			}
		}
		leases.ServeHTTP(w, r)
	})
	test := newEvsSubscribeTest(t, world, handler, newEvsTestStore(t))
	subscriber := test.client.subscriber
	subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	repo := test.client.Repo(world.repoId)
	world.push(&evsTestChange{path: "docs/a", content: []byte("before the epoch change")})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	subscription, err := repo.Subscribe(ctx, &EvsSubscribeArgs{RefId: &world.refId})
	if err != nil {
		t.Fatal(err)
	}
	defer subscription.Close()
	views := subscriber.viewsOf(world.repoId, world.refId)
	if len(views) != 1 || len(leases.fields()) != 1 {
		t.Fatal("the initial whole-ref lease did not settle")
	}
	close(armRenewal)
	renewed := make(chan error, 1)
	go func() {
		_, err := subscriber.lease(ctx, views[0].id)
		renewed <- err
	}()
	select {
	case <-renewalStarted:
	case <-ctx.Done():
		t.Fatalf("the renewal did not reach the fixture: %v", ctx.Err())
	}
	world.stateLock.Lock()
	world.currentEpoch = 2
	world.stateLock.Unlock()
	world.push(&evsTestChange{path: "docs/b", content: []byte("after the epoch change")})
	result, err := repo.read(ctx, world.refId, nil, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	result.objects.close()
	if epoch := result.head.Head.GetPathEpoch().GetCurrent(); epoch != 2 {
		t.Fatalf("the reader verified epoch %d, want 2", epoch)
	}
	subscriber.followEpoch(ctx, repo, world.refId, result.head, views)
	subscription.Close()
	subscriber.runDue(ctx)
	if got := leases.fields(); len(got) != 0 {
		t.Errorf("closing while epoch 2 was owed retained the confirmed old lease %q", got)
	}
	close(finishRenewal)
	select {
	case err := <-renewed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatalf("the held renewal did not complete: %v", ctx.Err())
	}
	if got := leases.fields(); len(got) != 0 {
		t.Errorf("the accepted renewal left a lease after Close: %q", got)
	}
	if len(leases.deletes) != 2 {
		t.Fatalf("Close and the late renewal sent %d deletes, want two", len(leases.deletes))
	}
	for _, request := range leases.deletes {
		if request.GetPathEpoch() != 1 || !bytes.Equal(request.GetRefId(), world.refId.Bytes()) ||
			len(request.GetPrefixes()) != 1 || len(request.GetPrefixes()[0].GetToken()) != 0 {
			t.Fatalf("the cleanup did not target the old whole-ref lease: %v", request)
		}
	}
}

// §22.5's prefix subscriptions: more than 16 paths are refused before anything is sent; no paths leases the whole
// ref; no ref leases every ref, in main's epoch; Close drops the record and deletes the leases no other subscription
// holds.
func TestEvsSubscriptionShapes(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	test := newEvsSubscribeTest(t, world, leases, store)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	repo := test.client.Repo(world.repoId)
	paths := []string{}
	for i := range 17 {
		paths = append(paths, "dir"+string(rune('a'+i)))
	}
	if _, err := repo.Subscribe(ctx, &EvsSubscribeArgs{Paths: paths}); !errors.Is(err, ErrEvsSubscriptionInvalid) {
		t.Fatalf("17 paths: %v", err)
	}
	if leases.postCount() != 0 {
		t.Fatal("17 paths sent")
	}
	whole, err := repo.Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName})
	if err != nil {
		t.Fatal(err)
	}
	every, err := repo.Subscribe(ctx, &EvsSubscribeArgs{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{evsTestLeaseField(nil, 1, nil), evsTestLeaseField(world.refId.Bytes(), 1, nil)}
	slices.Sort(want)
	if got := leases.fields(); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
	// every ref: a sync lists the refs (404 before M6, so pins and main)
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	test.client.ReceiveResync(world.repoId, 9)
	test.client.subscriber.runDue(ctx)
	if change := listened.last(); change == nil || change.Version != 2 || !change.WholeRef {
		t.Fatalf("the whole ref's change %+v", change)
	}
	whole.Close()
	every.Close()
	if count := len(test.client.subscriber.subscriptions); count != 0 {
		t.Errorf("%d subscriptions after Close", count)
	}
	test.client.subscriber.runDue(ctx)
	if got := leases.fields(); len(got) != 0 {
		t.Errorf("leases after Close %q", got)
	}
	entries, err := store.List(evsSubscriptionDirectory)
	if err != nil || len(entries) != 0 {
		t.Errorf("the store keeps %v %v", entries, err)
	}
}

// A clock whose timers fire only when the test fires them, for the rounds' own goroutine.
type evsSubscribeLoopClock struct {
	*evsTestClock
	armed chan time.Duration
	fire  chan time.Time
}

func (self *evsSubscribeLoopClock) After(timeout time.Duration) <-chan time.Time {
	select {
	case self.armed <- timeout:
	default:
	}
	return self.fire
}

// A live round can confirm a lease while the initial caller's POST remains
// outstanding. Canceling that caller retires its lease through the rounds.
func TestEvsSubscribeCancellationRetiresOnlyUnsharedInitialLease(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		shared bool
	}{
		{name: "last_holder"},
		{name: "shared_holder", shared: true},
	} {
		func(t *testing.T) {
			world := newEvsTestWorld(t)
			leases := newEvsTestLeases(world)
			store := newEvsTestStore(t)
			test := newEvsSubscribeTest(t, world, leases, store)
			subscriber := test.client.subscriber
			subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
			test.client.clock = &evsSubscribeLoopClock{
				evsTestClock: test.clock, armed: make(chan time.Duration, 8), fire: make(chan time.Time),
			}
			world.push(&evsTestChange{path: "docs/a", content: []byte("before the subscription")})
			repo := test.client.Repo(world.repoId)
			next := test.client.http.transport
			firstPost := make(chan struct{})
			var holdFirst sync.Once
			test.client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodPost && request.URL.Path == "/evs/v1/subscriptions" {
					held := false
					holdFirst.Do(func() { held = true })
					if held {
						close(firstPost)
						<-request.Context().Done()
						request.Body.Close()
						return nil, request.Context().Err()
					}
				}
				return next.RoundTrip(request)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			callerCtx, cancelCaller := context.WithCancel(ctx)
			defer cancelCaller()
			type subscribeResult struct {
				subscription *EvsSubscription
				err          error
			}
			answer := make(chan subscribeResult, 1)
			go func() {
				subscription, err := repo.Subscribe(callerCtx, &EvsSubscribeArgs{RefId: &world.refId})
				answer <- subscribeResult{subscription: subscription, err: err}
			}()
			select {
			case <-firstPost:
			case <-ctx.Done():
				t.Fatalf("the initial caller did not reach its held POST: %v", ctx.Err())
			}
			_, roundDone := subscriber.roundCount.Get()
			if err := test.client.StartSubscriptions(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-roundDone:
			case <-ctx.Done():
				t.Fatalf("the independent subscription round did not finish: %v", ctx.Err())
			}
			field := evsTestLeaseField(world.refId.Bytes(), 1, nil)
			if got := leases.fields(); !slices.Equal(got, []string{field}) || leases.postCount() != 1 {
				t.Fatalf("the worker installed leases %q with %d backend POSTs, want only %q", got, leases.postCount(), field)
			}
			var shared *EvsSubscription
			if scenario.shared {
				var err error
				shared, err = repo.Subscribe(ctx, &EvsSubscribeArgs{RefId: &world.refId})
				if err != nil {
					t.Fatal(err)
				}
				defer shared.Close()
			}
			// Join the automatic rounds after the worker's lease has settled.
			// The cleanup round below runs with its own live context.
			test.client.Close()
			cancelCaller()
			select {
			case got := <-answer:
				if !errors.Is(got.err, context.Canceled) || got.subscription != nil {
					t.Fatalf("the initial caller returned subscription %v and error %v, want cancellation without a handle", got.subscription, got.err)
				}
			case <-ctx.Done():
				t.Fatalf("the initial caller did not return after cancellation: %v", ctx.Err())
			}
			subscriber.runDue(ctx)
			if shared != nil {
				if got := leases.fields(); !slices.Equal(got, []string{field}) || len(leases.deletes) != 0 || len(subscriber.subscriptions) != 1 {
					t.Fatalf("canceling one holder left leases %q, %d deletes and %d subscriptions, want one surviving holder",
						got, len(leases.deletes), len(subscriber.subscriptions))
				}
				shared.Close()
				subscriber.runDue(ctx)
			}
			if got := leases.fields(); len(got) != 0 || len(leases.deletes) != 1 {
				t.Fatalf("ending the final holder left leases %q and %d deletes, want no lease and one exact delete", got, len(leases.deletes))
			}
			request := leases.deletes[0]
			if request.GetPathEpoch() != 1 || !bytes.Equal(request.GetRepoId(), world.repoId.Bytes()) ||
				!bytes.Equal(request.GetRefId(), world.refId.Bytes()) || len(request.GetPrefixes()) != 1 ||
				len(request.GetPrefixes()[0].GetToken()) != 0 {
				t.Fatalf("the cleanup did not name only the worker-confirmed whole-ref lease: %v", request)
			}
			if entries, err := store.List(evsSubscriptionDirectory); err != nil || len(entries) != 0 {
				t.Fatalf("ending the final holder left durable subscriptions %v: %v", entries, err)
			}
		}(t)
	}
}

func TestEvsSubscribeWakesIdleRoundsForPostLeaseReread(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	clock := &evsSubscribeLoopClock{
		evsTestClock: test.clock, armed: make(chan time.Duration, 1), fire: make(chan time.Time),
	}
	test.client.clock = clock
	world.push(&evsTestChange{path: "docs/a", content: []byte("before the lease")})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, idle := test.client.subscriber.roundCount.Get()
	if err := test.client.StartSubscriptions(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-idle:
	case <-ctx.Done():
		t.Fatalf("the first round with no subscriptions did not finish: %v", ctx.Err())
	}
	changes := &evsTestChanges{}
	subscription, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{
		RefId: &world.refId, Changes: changes.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer subscription.Close()
	wantLease := evsTestLeaseField(world.refId.Bytes(), 1, nil)
	if fields := leases.fields(); !slices.Equal(fields, []string{wantLease}) {
		t.Fatalf("the direct subscription installed %q, want lease %q", fields, wantLease)
	}
	reads := world.readCount()
	// No hint is sent for the commit between the lease and its mandatory reread.
	version := world.push(&evsTestChange{path: "docs/b", content: []byte("after the lease")})
	pushId, err := IdFromBytes(world.commits[version-1].parsed.Push.GetPushId())
	if err != nil {
		t.Fatal(err)
	}
	delay := test.client.settings.SubscribeRereadDelay
	select {
	case wait := <-clock.armed:
		if wait != delay {
			t.Fatalf("the rounds armed a timer for %v, want the post-lease reread at %v", wait, delay)
		}
	case <-ctx.Done():
		t.Fatalf("the successful explicit lease did not wake the rounds for its reread: %v", ctx.Err())
	}
	clock.advance(delay)
	select {
	case clock.fire <- clock.Now():
	case <-ctx.Done():
		t.Fatalf("the rounds did not take the post-lease timer: %v", ctx.Err())
	}
	if err := changes.await(ctx, version); err != nil {
		t.Fatal(err)
	}
	change := changes.last()
	if change == nil || change.RepoId != world.repoId || change.RefId != world.refId || change.Version != version ||
		change.PushId != pushId || change.SignerSidecarId != world.signer.sidecarId || change.Gap || !change.WholeRef {
		t.Fatalf("the reread did not deliver the leased ref's signed commit %s at %d: %+v", pushId, version, change)
	}
	if got := world.readCount() - reads; got != 1 {
		t.Fatalf("the post-lease reread made %d reads, want one", got)
	}
}

// The rounds' goroutine: Start loads and leases what is owed, a hint wakes it to read, and Close ends it.
func TestEvsSubscriberRoundsRunOnTheirOwnGoroutine(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	loopClock := &evsSubscribeLoopClock{evsTestClock: test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	test.client.clock = loopClock
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	_, changed := test.client.subscriber.roundCount.Get()
	if err := test.client.StartSubscriptions(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-ctx.Done():
		t.Fatalf("subscriptions did not finish their first round: %v", ctx.Err())
	}
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	world.hint(test, 1)
	if err := listened.await(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if change := listened.last(); change == nil || change.Version != 2 {
		t.Errorf("the change %+v", change)
	}
	test.client.Close()
}

// A part on a lifetime of its own that asks for the rounds as the client closes, or after, begins none: they would run
// for as long as the process does, and renew the leases of a network the device has left.
func TestEvsSubscriberBeginsNoRoundsOnceItsClientClosed(t *testing.T) {
	world := newEvsTestWorld(t)
	test := newEvsSubscribeTest(t, world, newEvsTestLeases(world), newEvsTestStore(t))
	for _, before := range []string{"no rounds", "its rounds"} {
		if before == "its rounds" {
			test = newEvsSubscribeTest(t, world, newEvsTestLeases(world), newEvsTestStore(t))
			if err := test.client.StartSubscriptions(); err != nil {
				t.Fatal(err)
			}
		}
		test.client.Close()
		if err := test.client.StartSubscriptions(); !errors.Is(err, errEvsClientClosed) {
			t.Errorf("a client closed with %s began again: %v", before, err)
		}
		if test.client.subscriber.runDone != nil {
			t.Errorf("a client closed with %s has rounds nothing ends", before)
		}
		test.client.Close()
	}
}

// A client of the world that subscribes, reads and writes as a writer of its own, through a lease stand-in of its own
// in front of the push stand-in: what the blogger case's writers are. Its listener of the world's repo hears every
// change, and its subscription's callback its own.
type evsTestSubscriber struct {
	test     *evsTestClient
	signer   *evsTestSigner
	server   *evsTestPushServer
	listened *evsTestChanges
	own      *evsTestChanges
}

// A subscriber of the world signing as label, a writer and reader the world's config holds, writing through server.
func newEvsTestSubscriber(t *testing.T, world *evsTestWorld, server *evsTestPushServer, label string) *evsTestSubscriber {
	t.Helper()
	signer := newEvsTestSigner(label)
	func() {
		world.config.stateLock.Lock()
		defer world.config.stateLock.Unlock()
		world.config.identityKeys[signer.sidecarId] = signer.publicKey()
		world.config.writers = append(world.config.writers, signer.sidecarId)
		world.config.readers = append(world.config.readers, signer.sidecarId)
	}()
	leases := newEvsTestLeases(world)
	leases.next = server
	test := newEvsTestClient(t, leases, newEvsTestStore(t))
	test.client.args.Gkm = newEvsTestWriteGkm()
	test.client.args.Config = func() GkmAuthView { return world.config }
	test.client.args.Sign = signer.sign
	identity := &SidecarIdentity{NetworkId: testNetworkId, SidecarId: signer.sidecarId, ClientId: evsTestId(label + " client")}
	test.client.args.Identity = func() *SidecarIdentity { return identity }
	// the hourly resync half an hour on, out of the way of a clock no test advances that far
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	subscriber := &evsTestSubscriber{test: test, signer: signer, server: server, listened: &evsTestChanges{}, own: &evsTestChanges{}}
	test.client.AddRepoChangeListener(&world.repoId, subscriber.listened.add)
	return subscriber
}

// Subscribes to paths of the world's main ref, the subscription's changes its own.
func (self *evsTestSubscriber) subscribe(t *testing.T, world *evsTestWorld, paths ...string) {
	t.Helper()
	args := &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: paths, Changes: self.own.add}
	if _, err := self.test.client.Repo(world.repoId).Subscribe(context.Background(), args); err != nil {
		t.Fatal(err)
	}
}

// Writes content to path, answering the version it committed at.
func (self *evsTestSubscriber) write(world *evsTestWorld, path string, content []byte) (uint64, error) {
	self.server.know(path)
	result, err := self.test.client.Repo(world.repoId).Write(context.Background(), &EvsWriteArgs{
		Path: path, Content: bytes.NewReader(content), Size: int64(len(content)),
	})
	if err != nil {
		return 0, err
	}
	return result.Version, nil
}

// Reads path fresh, as a webserver's cache miss does.
func (self *evsTestSubscriber) read(world *evsTestWorld, path string) error {
	out := &bytes.Buffer{}
	_, err := self.test.client.Repo(world.repoId).ReadHead(context.Background(), &EvsReadArgs{Path: path, Fresh: true}, out)
	return err
}

// Raises client's pin of a ref as a reader that walks the ref's statements itself raises one, the sync engine's,
// record streams' and a git-mode export's (evs_pin_walk.go): the head read fresh, held to the pin it asked at, the
// log walked from that pin, and the head raised with the walk's chains alone, carrying no statement.
func evsTestWalkRaise(ctx context.Context, client *EvsClient, repoId Id, refId Id) error {
	done := client.pins.beginRead(repoId, refId)
	defer done()
	head, err := client.Repo(repoId).pinnedHead(ctx, refId)
	if err != nil {
		return err
	}
	version, chain := uint64(0), EvsChainStart(repoId, refId)
	if head.ask.pin != nil {
		version, chain = head.ask.pin.Version, head.ask.pin.Chain
	}
	trail := newEvsWalkTrail(head.ask)
	trail.start(version, chain)
	walked, err := client.verifier.Walk(ctx, repoId, refId, version, chain, head.Version)
	if err != nil {
		return err
	}
	trail.add(walked)
	raised := trail.head(head)
	if len(raised.Statements) != 0 {
		return errors.New("a walk's raise that carries statements")
	}
	return client.verifier.Pin(raised)
}

// The blogger case's finding (e2e-blogger's TestE2eBloggerChangeAfterTheReadersOwnRead): another writer's commits
// that the client's own calls verify first, a fresh read, its write's plan, a reader that walks the ref itself and so
// raises with no statement, and the mapper's tick, each raise exactly one change per commit to each subscription whose
// paths it touched and to the listener, in order, as does the commit the subscriber's own read verifies, and the
// client's own write; a commit touching no subscribed path raises none, and a round with nothing new raises nothing.
// The client's write also changes the root, whose listing the world's own pushes never write, and the root is on
// every branch, so src's subscription hears that one too. Before the fix only what the subscriber's own read brought
// past the pin was raised, so the commits the other calls verified were lost.
func TestEvsSubscriberRaisesEachCommitOnceWhicheverCallOfItsClientVerifiedIt(t *testing.T) {
	world := newEvsTestWorld(t)
	server := newEvsTestPushServer(t, world)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	subscriber := newEvsTestSubscriber(t, world, server, "subscriber")
	client := subscriber.test.client
	ctx := context.Background()
	subscriber.subscribe(t, world, "docs")
	other := &evsTestChanges{}
	if _, err := client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"src"}, Changes: other.add}); err != nil {
		t.Fatal(err)
	}
	// the leases' rereads raise nothing: the first commit stood at the pin when the subscriptions began
	subscriber.test.clock.advance(client.settings.SubscribeRereadDelay)
	client.subscriber.runDue(ctx)
	if versions := subscriber.listened.versions(); len(versions) != 0 {
		t.Fatalf("changes before any commit past the pin: %v", versions)
	}
	sequence := uint64(100)
	hinted := func() {
		sequence += 1
		world.hint(subscriber.test, sequence)
		client.subscriber.runDue(ctx)
	}
	push := func(path string) uint64 {
		return world.push(&evsTestChange{path: path, content: []byte(path)})
	}
	// verified first by the client's fresh read, as a webserver's miss does
	readFirst := push("docs/b")
	if err := subscriber.read(world, "docs/b"); err != nil {
		t.Fatal(err)
	}
	hinted()
	// crossed by the client's own write's plan, then the write's own commit
	writeCrossed := push("docs/c")
	written, err := subscriber.write(world, "docs/mine", []byte("mine"))
	if err != nil {
		t.Fatal(err)
	}
	hinted()
	// walked by a reader that raises with chains alone: these changes come from the log
	walkedDocs, walkedOther, walkedSrc := push("docs/d"), push("other/x"), push("src/main.go")
	if err := evsTestWalkRaise(ctx, client, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	hinted()
	// verified first by the mapper's tick, which the component asks of a hint
	ticked := push("docs/e")
	client.Repo(world.repoId).TickMapper(ctx, world.refId)
	hinted()
	// the subscriber's own read alone
	subscriberRead := push("docs/f")
	hinted()
	client.subscriber.runDue(ctx)
	docs := []uint64{readFirst, writeCrossed, written, walkedDocs, ticked, subscriberRead}
	if got := subscriber.own.versions(); !slices.Equal(got, docs) {
		t.Errorf("docs' subscription heard %v, want %v (%d is the commit touching no subscribed path)", got, docs, walkedOther)
	}
	if got := other.versions(); !slices.Equal(got, []uint64{written, walkedSrc}) {
		t.Errorf("src's subscription heard %v, want [%d %d]", got, written, walkedSrc)
	}
	all := []uint64{readFirst, writeCrossed, written, walkedDocs, walkedSrc, ticked, subscriberRead}
	if got := subscriber.listened.versions(); !slices.Equal(got, all) {
		t.Fatalf("the listener heard %v, want %v", got, all)
	}
	for i, signer := range subscriber.listened.signers() {
		want := world.signer.sidecarId
		if all[i] == written {
			want = subscriber.signer.sidecarId
		}
		if signer != want {
			t.Errorf("the change at %d names signer %s, want %s", all[i], signer, want)
		}
	}
	for _, change := range subscriber.listened.changes {
		paths := []string{"docs"}
		switch change.Version {
		case written:
			paths = []string{"docs", "src"}
		case walkedSrc:
			paths = []string{"src"}
		}
		if change.Gap || change.WholeRef || !slices.Equal(change.Paths, paths) {
			t.Errorf("the change at %d: %+v, want paths %v", change.Version, change, paths)
		}
	}
	if alarms := subscriber.test.eventsOf(SidecarEventHeadAlarm); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

// The root cause of the blogger case's other finding, commits that reached no subscriber though no read or write of
// the client crossed them: the evs component's hint, before its fix, ran the mapper's tick on the generation's queue
// right after noting the hint, and the tick's fresh head read raised the pin before the subscriber's round read, so
// the round's read brought nothing past it. This replays that order, the hint noted, the tick's read, then the round,
// and the round raises the commit's change.
func TestEvsSubscriberHearsACommitTheMappersTickPinnedFirst(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	test.client.subscriber.runDue(ctx)
	commit := world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	world.hint(test, 1)
	test.client.Repo(world.repoId).TickMapper(ctx, world.refId)
	if pin, _, _ := test.client.pins.Pin(world.repoId, world.refId); pin == nil || pin.Version != commit {
		t.Fatalf("the tick left the pin at %+v, not %d", pin, commit)
	}
	test.client.subscriber.runDue(ctx)
	if versions := listened.versions(); !slices.Equal(versions, []uint64{commit}) {
		t.Fatalf("the round raised %v, want [%d]", versions, commit)
	}
}

// §11.10's changes row under load (-count=20): three writers' commits, the world's and two of the subscribers' own,
// reach every subscriber exactly once each and in order, while each subscriber's rounds run on their own goroutine,
// woken by the hints and the raises, and its own fresh reads, on a goroutine of their own, raise its pin across every
// other commit before any hint names it and race the rounds for the rest; the next write's plan crosses those too.
// Before the fix the commits the reads raised first were lost.
func TestEvsSubscribersHearEveryCommitOfSeveralWritersOnce(t *testing.T) {
	commitCount := 24
	world := newEvsTestWorld(t)
	server := newEvsTestPushServer(t, world)
	world.push(&evsTestChange{path: "docs/seed", content: []byte("seed")})
	subscribers := []*evsTestSubscriber{
		newEvsTestSubscriber(t, world, server, "writer two"),
		newEvsTestSubscriber(t, world, server, "writer three"),
		newEvsTestSubscriber(t, world, server, "reader"),
	}
	for _, subscriber := range subscribers {
		subscriber.subscribe(t, world, "docs")
		// the rounds' timers fire for no one: a round runs at a hint's or a raise's wake
		subscriber.test.client.clock = &evsSubscribeLoopClock{evsTestClock: subscriber.test.clock, armed: make(chan time.Duration, 1024), fire: make(chan time.Time)}
		if err := subscriber.test.client.StartSubscriptions(); err != nil {
			t.Fatal(err)
		}
	}
	// each subscriber's own fresh read of each commit's path, on a goroutine of its own
	type evsTestReadAsk struct {
		path string
		done chan struct{}
	}
	readAsks := []chan *evsTestReadAsk{}
	readErrors := make(chan error, len(subscribers)*commitCount)
	reading := &sync.WaitGroup{}
	for _, subscriber := range subscribers {
		asks := make(chan *evsTestReadAsk, commitCount)
		readAsks = append(readAsks, asks)
		reading.Add(1)
		go func() {
			defer reading.Done()
			for ask := range asks {
				if err := subscriber.read(world, ask.path); err != nil && !errors.Is(err, ErrEvsReadStale) {
					readErrors <- fmt.Errorf("%s's read of %s: %w", subscriber.signer.sidecarId, ask.path, err)
				}
				close(ask.done)
			}
		}()
	}
	versions := []uint64{}
	sequence := uint64(0)
	for i := range commitCount {
		path := fmt.Sprintf("docs/commit-%d", i)
		version := uint64(0)
		if writer := i % 3; writer == 0 {
			version = world.push(&evsTestChange{path: path, content: []byte(path)})
		} else {
			committed, err := subscribers[writer-1].write(world, path, []byte(path))
			if err != nil {
				t.Fatalf("commit %d: %v", i, err)
			}
			version = committed
		}
		versions = append(versions, version)
		dones := []chan struct{}{}
		for _, asks := range readAsks {
			ask := &evsTestReadAsk{path: path, done: make(chan struct{})}
			asks <- ask
			dones = append(dones, ask.done)
		}
		if i%2 == 0 {
			// the reads raise every subscriber's pin across this commit before any hint names it, and the next commit's
			// hint, which covers both, finds nothing past the pin to read
			for _, done := range dones {
				<-done
			}
			continue
		}
		sequence += 1
		for _, subscriber := range subscribers {
			world.hint(subscriber.test, sequence)
		}
	}
	for _, asks := range readAsks {
		close(asks)
	}
	reading.Wait()
	close(readErrors)
	for err := range readErrors {
		t.Error(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, subscriber := range subscribers {
		if err := subscriber.listened.await(ctx, versions[len(versions)-1]); err != nil {
			t.Fatalf("%s: %v", subscriber.signer.sidecarId, err)
		}
	}
	for _, subscriber := range subscribers {
		subscriber.test.client.Close()
	}
	for _, subscriber := range subscribers {
		if got := subscriber.listened.versions(); !slices.Equal(got, versions) {
			t.Errorf("%s's listener heard %v, want %v", subscriber.signer.sidecarId, got, versions)
		}
		if got := subscriber.own.versions(); !slices.Equal(got, versions) {
			t.Errorf("%s's subscription heard %v, want %v", subscriber.signer.sidecarId, got, versions)
		}
	}
}

// Past §11.9's catch-up budget a delivery reads no further: commits another call verified, raising with no statement,
// whose log passes the budget from the mark raise one gap change at the pin naming every subscribed path; and a log
// that fails its checks, a version missing from its pages, raises a gap change too, never a change it could not
// verify. Each moves the mark to the pin, so nothing is raised twice.
func TestEvsSubscriberRaisesAGapForWhatItCannotWalk(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs", "src"}}); err != nil {
		t.Fatal(err)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	test.client.subscriber.runDue(ctx)
	statementByteCount := func(version uint64) int64 {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		return int64(len(world.commits[version-1].statement))
	}
	// four commits, a budget of two statements
	for _, path := range []string{"docs/b", "docs/c", "docs/d", "docs/e"} {
		world.push(&evsTestChange{path: path, content: []byte(path)})
	}
	test.client.settings.CatchUpByteCount = 2 * statementByteCount(2)
	if err := evsTestWalkRaise(ctx, test.client, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	test.client.subscriber.runDue(ctx)
	change := listened.last()
	if count := len(listened.versions()); count != 1 || !change.Gap || change.Version != 5 || !slices.Equal(change.Paths, []string{"docs", "src"}) {
		t.Fatalf("past the budget: %d changes, the last %+v", count, change)
	}
	// a log missing a version of those another call verified
	test.client.settings.CatchUpByteCount = DefaultEvsSettings().CatchUpByteCount
	for _, path := range []string{"docs/f", "docs/g"} {
		world.push(&evsTestChange{path: path, content: []byte(path)})
	}
	if err := evsTestWalkRaise(ctx, test.client, world.repoId, world.refId); err != nil {
		t.Fatal(err)
	}
	world.stateLock.Lock()
	world.omitVersion = 6
	world.stateLock.Unlock()
	test.client.subscriber.runDue(ctx)
	change = listened.last()
	if count := len(listened.versions()); count != 2 || !change.Gap || change.Version != 7 {
		t.Fatalf("a log missing a version: %d changes, the last %+v", count, change)
	}
	test.client.subscriber.runDue(ctx)
	if count := len(listened.versions()); count != 2 {
		t.Errorf("a round after raised %d changes", count-2)
	}
}

// The marks start at the pins after a restart: a restarted client's round raises the commit past its pin once, and
// nothing below it again.
func TestEvsSubscriberMarksStartAtThePinsAfterARestart(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	test := newEvsSubscribeTest(t, world, leases, store)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	world.hint(test, 1)
	test.client.subscriber.runDue(ctx)
	test.client.Close()
	commit := world.push(&evsTestChange{path: "docs/c", content: []byte("c")})
	restarted := newEvsSubscribeTest(t, world, leases, store)
	listened := &evsTestChanges{}
	restarted.client.AddRepoChangeListener(&world.repoId, listened.add)
	world.hint(restarted, 2)
	restarted.client.subscriber.runDue(ctx)
	if versions := listened.versions(); !slices.Equal(versions, []uint64{commit}) {
		t.Fatalf("after the restart: %v, want [%d]", versions, commit)
	}
}

// HeadCheck's catch-up (§6.4, evs_witness.go) raises the pin through the log to a replaying peer's head with no read
// of its own: the commits it passes raise their changes, once, at the next round, with no hint.
func TestEvsSubscriberHearsTheCommitsHeadChecksCatchUpPinned(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx := context.Background()
	listened := &evsTestChanges{}
	test.client.AddRepoChangeListener(&world.repoId, listened.add)
	if _, err := test.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{"docs"}}); err != nil {
		t.Fatal(err)
	}
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	test.client.subscriber.runDue(ctx)
	first := world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	second := world.push(&evsTestChange{path: "docs/c", content: []byte("c")})
	version, chain := world.head()
	through := &protocol.RefHead{RepoId: world.repoId.Bytes(), RefId: world.refId.Bytes(), Version: version, Chain: chain[:]}
	if result, err := test.client.CatchUpRef(ctx, through); result != HeadCheckCaughtUp || err != nil {
		t.Fatalf("the catch-up: %v %v", result, err)
	}
	test.client.subscriber.runDue(ctx)
	test.client.subscriber.runDue(ctx)
	if versions := listened.versions(); !slices.Equal(versions, []uint64{first, second}) {
		t.Fatalf("after HeadCheck's catch-up: %v, want [%d %d]", versions, first, second)
	}
}
