// The daemon's own Sidecar on evs, gkm and api over a real exchange (sidecartest/enginenet), as other reads of the same
// file run beside its writes (DESIGN-THIRD-PASS §53.4): what a caller had when each read sent its own request, it still
// has where they share one.
//
//	clock   a device whose clock is 10 min off, all of its tokens past their cache life: its next exchange is refused
//	        for its proof's time, set right by api's Date and sent again (§7.4, QD-757). Reads that share a request go
//	        on its token, and the push plans on that read, commits inside 5b's bound (§11.8) and is read back
//	outage  evs refuses reads for longer than a plain read asks again, as a write plans: the write rides it out
//	stuck   a read whose request gets no answer, as on a network the device has left: a read that came at once and one
//	        ten seconds later are both served
//
// evs is reached over a wire that carries only a request's method, url, headers and body, so nothing of a caller's
// context, its clock among it, is evs's. Fake clock; every wait is on a channel or a condition, a real-time guard ends
// a hang.

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A device's clock, which a test sets off from the Net's. Its waits run on the Net's.
type testUrDeviceClock struct {
	clock *sidecartest.FakeClock

	stateLock sync.Mutex
	offset    time.Duration
}

func (self *testUrDeviceClock) set(offset time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offset = offset
}

func (self *testUrDeviceClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.clock.Now().Add(self.offset)
}

func (self *testUrDeviceClock) After(timeout time.Duration) <-chan time.Time {
	return self.clock.After(timeout)
}

func (self *testUrDeviceClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	return self.clock.AfterFunc(timeout, function)
}

// The device's clock with every wait answered at once, so a client's retries follow each other.
type testUrHurriedClock struct {
	*testUrDeviceClock
}

func (self testUrHurriedClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	fired <- self.Now()
	return fired
}

// The way to evs: see the file header. A route's last word names a request: read, push.
type testUrEvsWire struct {
	next http.RoundTripper

	stateLock sync.Mutex
	// what each request waits on by its name, nil for none, and the requests waiting
	hold      func(name string) <-chan struct{}
	heldCount map[string]int
	// how many further reads are answered 503
	refuseCount int
	statuses    map[string][]int
}

func (self *testUrEvsWire) RoundTrip(request *http.Request) (*http.Response, error) {
	name := path.Base(request.URL.Path)
	body := []byte{}
	if request.Body != nil {
		var err error
		if body, err = io.ReadAll(request.Body); err != nil {
			return nil, err
		}
		request.Body.Close()
	}
	held := func() <-chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.hold == nil {
			return nil
		}
		held := self.hold(name)
		if held != nil {
			self.heldCount[name] += 1
		}
		return held
	}()
	if held != nil {
		select {
		case <-held:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	refused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if name != "read" || self.refuseCount == 0 {
			return false
		}
		self.refuseCount -= 1
		self.statuses[name] = append(self.statuses[name], http.StatusServiceUnavailable)
		return true
	}()
	if refused {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer context.AfterFunc(request.Context(), cancel)()
	sent, err := http.NewRequestWithContext(ctx, request.Method, request.URL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	sent.Header = request.Header.Clone()
	response, err := self.next.RoundTrip(sent)
	if err == nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.statuses[name] = append(self.statuses[name], response.StatusCode)
	}
	return response, err
}

// Holds each request of name from now on until release, or its own end.
func (self *testUrEvsWire) holdEach(name string) (release func()) {
	released := make(chan struct{})
	self.setHold(func(asked string) <-chan struct{} {
		if asked != name {
			return nil
		}
		return released
	})
	return func() {
		self.setHold(nil)
		close(released)
	}
}

func (self *testUrEvsWire) setHold(hold func(name string) <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hold, self.heldCount = hold, map[string]int{}
}

func (self *testUrEvsWire) held(name string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.heldCount[name]
}

// Answers the next count reads 503.
func (self *testUrEvsWire) refuseReads(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refuseCount = count
}

// The statuses of the requests of each name since the last take.
func (self *testUrEvsWire) take() map[string][]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	statuses := self.statuses
	self.statuses = map[string][]int{}
	return statuses
}

// How many callers have begun a read that is held: each waits for a request of its own, or for the one it shares
// (WorkJoin.Do).
func (self *testUrEvsWire) readerCount() int {
	stacks := make([]byte, 1<<20)
	for {
		if count := runtime.Stack(stacks, true); count < len(stacks) {
			stacks = stacks[:count]
			break
		}
		stacks = make([]byte, 2*len(stacks))
	}
	return max(self.held("read"), bytes.Count(stacks, []byte("sidecar.(*WorkJoin[...]).Do(")))
}

// A network's first device, standing on its own config, with a general repo it writes over wire.
type testUrEvsReadsWorld struct {
	t       *testing.T
	ctx     context.Context
	net     *sidecartest.Net
	engines *enginenet.Engines
	clock   *testUrDeviceClock
	laptop  *sidecartest.TestSidecar
	wire    *testUrEvsWire
	repo    *sidecar.EvsRepo
}

func newTestUrEvsReadsWorld(t *testing.T) *testUrEvsReadsWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	settings := enginenet.DefaultEnginesSettings()
	settings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, net, settings)
	networkId := sidecar.NewId()
	engines.OpenNetwork(networkId)
	engines.Api().SetPersonalOwner(networkId, sidecar.NewId())
	laptop, err := net.AddSidecarIn("laptop", networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := &testUrDeviceClock{clock: net.Clock()}
	laptop.Settings.Clock = clock
	if err := laptop.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := laptop.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	running := laptop.Sidecar()
	if _, err := startUrConfigFollower(running, sidecar.NewNoopLogger()).WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	gkm, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	// the daemon's evs client but for the wire, a store of its own and waits that end at once
	args, err := running.EvsClientArgs(gkm, testUrClientsOf(running).verifiedConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := &testUrEvsWire{next: args.Transport, heldCount: map[string]int{}, statuses: map[string][]int{}}
	args.Transport, args.Clock, args.Store = wire, testUrHurriedClock{clock}, sidecartest.NewFakeStore().Root()
	client, err := sidecar.NewEvsClient(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return &testUrEvsReadsWorld{t: t, ctx: ctx, net: net, engines: engines, clock: clock, laptop: laptop, wire: wire, repo: client.Repo(repoId)}
}

const testUrEvsReadsPath = "plan.md"

func (self *testUrEvsReadsWorld) write(content string) error {
	_, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{
		{Path: testUrEvsReadsPath, Content: bytes.NewReader([]byte(content))},
	}})
	return err
}

func (self *testUrEvsReadsWorld) read(ctx context.Context) (string, error) {
	content := &strings.Builder{}
	_, err := self.repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: testUrEvsReadsPath}, content)
	return content.String(), err
}

// Fails the test unless a read made now gives want.
func (self *testUrEvsReadsWorld) reads(want string) {
	self.t.Helper()
	if content, err := self.read(self.ctx); err != nil || content != want {
		self.t.Fatalf("read %q %v, want %q", content, err, want)
	}
}

// One read's answer.
type testUrEvsRead struct {
	content string
	err     error
}

// Begins count reads.
func (self *testUrEvsReadsWorld) begin(ctx context.Context, count int) <-chan *testUrEvsRead {
	answers := make(chan *testUrEvsRead, count)
	for range count {
		go func() {
			content, err := self.read(ctx)
			answers <- &testUrEvsRead{content: content, err: err}
		}()
	}
	return answers
}

// Begins a write.
func (self *testUrEvsReadsWorld) beginWrite(content string) <-chan error {
	written := make(chan error, 1)
	go func() { written <- self.write(content) }()
	return written
}

// Waits until done, which no hook can say.
func (self *testUrEvsReadsWorld) await(what string, done func() bool) {
	self.t.Helper()
	deadline := time.After(urTestTimeout)
	for !done() {
		select {
		case <-deadline:
			self.t.Fatalf("never came: %s", what)
		default:
			runtime.Gosched()
		}
	}
}

// A device whose clock is 10 min slow, right or 10 min fast writes a file twice as others read it, the first time with
// its plan's read held beside theirs, the second with its push held and their reads served meanwhile. Every read and
// write ends as with a right clock, and evs refuses nothing. Any answer of api's tells the device api's time, so api's
// other routes are down until the reads are under way: the first exchange is refused, corrects the clock and is sent
// again, and the reads and the write go on its token.
func TestDaemonPushesOnARightClockBesideOtherReads(t *testing.T) {
	testDaemonPushesOnAClockOff(t, 0)
}

func TestDaemonPushesOnAClockTenMinutesSlowBesideOtherReads(t *testing.T) {
	testDaemonPushesOnAClockOff(t, -10*time.Minute)
}

func TestDaemonPushesOnAClockTenMinutesFastBesideOtherReads(t *testing.T) {
	testDaemonPushesOnAClockOff(t, 10*time.Minute)
}

func testDaemonPushesOnAClockOff(t *testing.T, offset time.Duration) {
	t.Helper()
	const readerCount = 4
	world := newTestUrEvsReadsWorld(t)
	if err := world.write("first"); err != nil {
		t.Fatal(err)
	}
	world.reads("first")
	world.wire.take()

	for _, prefix := range []string{"/acl", "/auth", "/network", "/sidecar"} {
		if _, err := world.net.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpHttp, KeyPrefix: prefix, Result: sidecartest.FailBeforeApply, Repeat: -1}); err != nil {
			t.Fatal(err)
		}
	}
	// the clock goes wrong, and by it every token the device holds is past its cache life. What the device does by
	// itself at that moment may exchange first, so the counts begin before it
	api := world.engines.Api()
	exchangeCount, refusedCount := api.RouteCount("POST /oauth/token"), api.ExchangeRefusedProofCount()
	world.clock.set(offset)
	world.net.Clock().Advance(world.laptop.Settings.TokenRefreshSettings.ServiceTokenCacheTimeout + max(0, -offset) + time.Second)
	release := world.wire.holdEach("read")
	answers := world.begin(world.ctx, readerCount)
	world.await("the reads", func() bool { return world.wire.readerCount() == readerCount })
	written := world.beginWrite("second")
	world.await("the write's plan beside the reads", func() bool { return world.wire.readerCount() == readerCount+1 })
	heldCount := world.wire.held("read")
	exchangeCount, refusedCount = api.RouteCount("POST /oauth/token")-exchangeCount, api.ExchangeRefusedProofCount()-refusedCount
	world.net.Faults().Clear()
	release()
	if err := <-written; err != nil {
		t.Errorf("offset %s: the write planned beside the reads: %v", offset, err)
	}
	for range readerCount {
		if answer := <-answers; answer.err != nil || answer.content != "first" && answer.content != "second" {
			t.Errorf("offset %s: a read beside the write's plan: %q %v", offset, answer.content, answer.err)
		}
	}

	release = world.wire.holdEach("push")
	written = world.beginWrite("third")
	world.await("the push", func() bool { return world.wire.held("push") == 1 })
	answers = world.begin(world.ctx, readerCount)
	for range readerCount {
		if answer := <-answers; answer.err != nil || answer.content != "second" {
			t.Errorf("offset %s: a read beside the push: %q %v", offset, answer.content, answer.err)
		}
	}
	release()
	if err := <-written; err != nil {
		t.Errorf("offset %s: the push beside the reads: %v", offset, err)
	}
	world.reads("third")

	statuses := world.wire.take()
	for name, answered := range statuses {
		if slices.ContainsFunc(answered, func(status int) bool { return status != http.StatusOK }) {
			t.Errorf("offset %s: evs answered %s %v", offset, name, answered)
		}
	}
	// a proof of the device's own time is refused, and one by api's Date is not
	if exchangeCount == refusedCount || (offset != 0) != (0 < refusedCount) {
		t.Errorf("offset %s: %d exchanges, %d of them refused", offset, exchangeCount, refusedCount)
	}
	lateCount := api.ExchangeRefusedProofCount()
	world.net.Clock().Advance(world.laptop.Settings.TokenRefreshSettings.ServiceTokenCacheTimeout + time.Second)
	world.reads("third")
	if lateCount = api.ExchangeRefusedProofCount() - lateCount; lateCount != 0 {
		t.Errorf("offset %s: %d proofs refused after the clock was set right", offset, lateCount)
	}
	t.Logf("offset %s: %d callers held in %d read requests after %d exchanges, %d of them refused for the clock; answers %v",
		offset, readerCount+1, heldCount, exchangeCount, refusedCount, statuses)
}

// evs refuses the eight reads after a write's plan began beside a read: more than a read asks again, and far fewer than
// a write does before it gives up (PushRetryCount). The write rides them out, as it does alone.
func TestDaemonWriteRidesOutAnOutageBesideAnotherRead(t *testing.T) {
	const refusedCount = 8
	world := newTestUrEvsReadsWorld(t)
	if err := world.write("first"); err != nil {
		t.Fatal(err)
	}
	world.reads("first")
	world.wire.take()
	release := world.wire.holdEach("read")
	answers := world.begin(world.ctx, 1)
	world.await("the read", func() bool { return world.wire.readerCount() == 1 })
	written := world.beginWrite("second")
	world.await("the write's plan beside the read", func() bool { return world.wire.readerCount() == 2 })
	heldCount := world.wire.held("read")
	world.wire.refuseReads(refusedCount)
	release()
	err := <-written
	answer := <-answers
	t.Logf("2 callers held in %d read requests: the write ended %v, the read %q %v; answers %v", heldCount, err, answer.content, answer.err, world.wire.take())
	if err != nil {
		t.Fatalf("the write: %v", err)
	}
	world.wire.refuseReads(0)
	world.reads("second")
}

// A read's request gets no answer. A read that came right after it, and one ten seconds later, are served, not kept
// waiting for the first's, which goes on.
func TestDaemonReadIsServedBesideOneThatGetsNoAnswer(t *testing.T) {
	world := newTestUrEvsReadsWorld(t)
	if err := world.write("first"); err != nil {
		t.Fatal(err)
	}
	world.reads("first")
	isFirst := true
	world.wire.setHold(func(name string) <-chan struct{} {
		if name != "read" || !isFirst {
			return nil
		}
		isFirst = false
		return make(chan struct{})
	})
	ctx, cancel := context.WithCancel(world.ctx)
	defer cancel()
	stuck := world.begin(ctx, 1)
	world.await("the read with no answer", func() bool { return world.wire.held("read") == 1 })
	beside := world.begin(world.ctx, 1)
	world.await("the read right after it", func() bool { return len(beside) == 1 || world.wire.readerCount() == 2 })
	world.net.Clock().Advance(10 * time.Second)
	for name, answers := range map[string]<-chan *testUrEvsRead{"read right after": beside, "read ten seconds later": world.begin(world.ctx, 1)} {
		select {
		case answer := <-answers:
			if answer.err != nil || answer.content != "first" {
				t.Errorf("the %s: %q %v", name, answer.content, answer.err)
			}
		case answer := <-stuck:
			t.Errorf("the read with no answer ended: %q %v", answer.content, answer.err)
			return
		case <-time.After(urTestTimeout):
			t.Errorf("the %s waits for the first one's request", name)
		}
	}
	cancel()
	if answer := <-stuck; answer.err == nil {
		t.Errorf("the read with no answer gave %q", answer.content)
	}
}
