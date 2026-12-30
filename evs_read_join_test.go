//go:build !ios_extension

// Reads that overlap (DESIGN-THIRD-PASS §53.4; MANY-4, MANY-5, MANY-6; evs_read_shared.go), on the stand-in evs with
// its answers held: how many requests callers at once make, which of them never join, what each is still held to on
// its own, and what is kept, for how long and up to how much.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The client's shared reads.
func (self *evsTestClient) shares() *evsReadShares {
	return self.client.sharing.(*evsReadShares)
}

// Waits until done, which no hook can say.
func evsTestAwait(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.After(ScaledForTest(20 * time.Second))
	for !done() {
		select {
		case <-deadline:
			t.Errorf("never came: %s", what)
			return
		default:
			runtime.Gosched()
		}
	}
}

// How many callers wait for join's work, whatever it is.
func evsTestJoinedCount[V any](join *WorkJoin[evsSharedKey, V]) int {
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	count := 0
	for _, works := range join.keyWorks {
		for _, work := range works {
			count += work.callerCount
		}
	}
	return count
}

// The callers waiting for what kind of request answers.
func (self *evsReadShares) testCallerCount(kind evsTestReadKind) int {
	switch kind {
	case evsTestReadsContent:
		return evsTestJoinedCount(self.files)
	case evsTestReadsPush:
		return evsTestJoinedCount(self.pushes)
	}
	return evsTestJoinedCount(self.replies)
}

// Holds the first answer of kind, made already, until release is called or its request ends: entered closes once it
// is held.
func (self *evsTestReadCounts) holdFirst(t *testing.T, kind evsTestReadKind) (entered chan struct{}, ended chan struct{}, release func()) {
	entered, ended = make(chan struct{}), make(chan struct{})
	released := make(chan struct{})
	release = sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	var isHeld atomic.Bool
	self.hold(func(answered evsTestReadKind, request *http.Request) {
		// a later answer passes while the first is held
		if answered != kind || !isHeld.CompareAndSwap(false, true) {
			return
		}
		close(entered)
		select {
		case <-released:
		case <-request.Context().Done():
			close(ended)
		}
	})
	return entered, ended, release
}

// One read's answer.
type evsTestReadAnswer struct {
	content []byte
	info    *EvsFileInfo
	err     error
}

// Begins a read.
func evsTestBeginRead(ctx context.Context, repo *EvsRepo, args *EvsReadArgs) chan *evsTestReadAnswer {
	answers := make(chan *evsTestReadAnswer, 1)
	go func() {
		content, info, err := evsTestSharedRead(ctx, repo, args)
		answers <- &evsTestReadAnswer{content: content, info: info, err: err}
	}()
	return answers
}

// A world of one segment file, docs/plan.md, and a reader that has read the ref once.
func newEvsTestSharedWorld(t *testing.T, content []byte) (*evsTestWorld, *evsTestClient, *evsTestReadCounts) {
	t.Helper()
	world := newEvsTestWorld(t)
	world.entriesAlone = true
	world.pushTainted(t, &evsTestChange{path: "docs/plan.md", content: content, segment: true}, &evsTestChange{path: "docs/first.md", content: []byte("first")})
	reader := world.reader(t, evsTestId("reader"))
	counts := reader.countReads(world)
	if _, _, err := evsTestSharedRead(t.Context(), reader.client.Repo(world.repoId), &EvsReadArgs{Path: "docs/first.md"}); err != nil {
		t.Fatal(err)
	}
	counts.take()
	return world, reader, counts
}

// MANY-6: ten reads of one file at once make one request for its path and head, one for its content, which is opened
// once, since the work's objects start empty and each opening asks for them, and one for its push's record. Each
// caller's bytes are its own. With nothing shared, as before §53.4, they make ten of each.
func TestEvsTenReadsAtOnceMakeOneDownload(t *testing.T) {
	const callerCount = 10
	content := evsTestContent("ten readers", 200*1024)
	for _, shared := range []bool{false, true} {
		world, reader, counts := newEvsTestSharedWorld(t, content)
		want := map[evsTestReadKind]int{evsTestReadsPath: 1, evsTestReadsContent: 1, evsTestReadsPush: 1}
		if shared {
			shares := reader.shares()
			counts.hold(func(kind evsTestReadKind, request *http.Request) {
				evsTestAwait(t, fmt.Sprintf("%d callers of one %s read", callerCount, kind), func() bool {
					return shares.testCallerCount(kind) == callerCount
				})
			})
		} else {
			reader.client.sharing = nil
			want = map[evsTestReadKind]int{evsTestReadsPath: callerCount, evsTestReadsContent: callerCount, evsTestReadsPush: callerCount}
		}
		repo := reader.client.Repo(world.repoId)
		answers := []chan *evsTestReadAnswer{}
		for range callerCount {
			answers = append(answers, evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md", Provenance: true}))
		}
		for _, answer := range answers {
			read := <-answer
			if read.err != nil || !bytes.Equal(read.content, content) || !read.info.Provenance.Tainted {
				t.Fatalf("shared %t: %d bytes, %+v, %v", shared, len(read.content), read.info, read.err)
			}
			// what one caller does to its bytes reaches no other
			clear(read.content)
		}
		evsTestRequireReads(t, fmt.Sprintf("ten reads, shared %t", shared), counts.take(), want)
		if alarms := reader.alarms(); len(alarms) != 0 {
			t.Errorf("shared %t: alarms %v", shared, alarms)
		}
	}
}

// MANY-5: a read whose answer evs made before this device's push is still on its way when the device reads again. The
// later read does not join it and returns the push. Without a push between them it joins.
func TestEvsAReadAfterAnOwnPushNeverJoinsAnEarlierOne(t *testing.T) {
	first, second := evsTestContent("before the push", 100*1024), evsTestContent("the device's own push", 100*1024)
	for _, pushed := range []bool{false, true} {
		world, reader, counts := newEvsTestSharedWorld(t, first)
		repo := reader.client.Repo(world.repoId)
		entered, _, release := counts.holdFirst(t, evsTestReadsPath)
		earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
		<-entered
		if !pushed {
			later := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
			evsTestAwait(t, "the later read joining", func() bool { return evsTestJoinedCount(reader.shares().replies) == 2 })
			release()
			for _, answer := range []chan *evsTestReadAnswer{earlier, later} {
				if read := <-answer; read.err != nil || !bytes.Equal(read.content, first) {
					t.Fatalf("no push: %d bytes, %v", len(read.content), read.err)
				}
			}
			evsTestRequireReads(t, "two reads with no push between them", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 1, evsTestReadsContent: 1})
			continue
		}
		version := world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
		reader.client.epochs.noteCommitted(world.repoId, world.refId, version)
		content, info, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
		if err != nil || !bytes.Equal(content, second) || info.HeadVersion != version {
			t.Fatalf("after the push: %d bytes, %+v, %v", len(content), info, err)
		}
		release()
		// the earlier one's reply is below what the device now holds its reads to, so it asks again too
		if read := <-earlier; read.err != nil || !bytes.Equal(read.content, second) {
			t.Fatalf("the earlier read: %d bytes, %v", len(read.content), read.err)
		}
	}
}

// A notice of a ref says evs may have moved past what it answered before: a reader that a notice wakes while such an
// answer is still on its way reads the new version, whichever notice it is and whether or not it names the ref's
// version. Joined to that answer it would see the older head and wait for a next notice, which may never come.
func TestEvsAReadAfterANoticeNeverJoinsAnEarlierOne(t *testing.T) {
	first, second := evsTestContent("before the notice", 100*1024), evsTestContent("another device's push", 100*1024)
	for _, notice := range []struct {
		name    string
		receive func(client *EvsClient, repoId Id, refId Id, version uint64)
	}{
		{name: "a hint", receive: func(client *EvsClient, repoId Id, refId Id, version uint64) {
			client.ReceiveHint(repoId, version, evsTestHeadChanged(t, refId, version))
		}},
		{name: "a hint that names no ref", receive: func(client *EvsClient, repoId Id, refId Id, version uint64) {
			client.ReceiveHint(repoId, version, []byte{0xff})
		}},
		{name: "a reset's notice", receive: func(client *EvsClient, repoId Id, refId Id, version uint64) {
			client.ReceiveResync(repoId, version)
		}},
		{name: "an incomplete reset", receive: func(client *EvsClient, repoId Id, refId Id, version uint64) {
			client.NoteIncompleteReset()
		}},
	} {
		world, reader, counts := newEvsTestSharedWorld(t, first)
		repo := reader.client.Repo(world.repoId)
		entered, _, release := counts.holdFirst(t, evsTestReadsPath)
		earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
		<-entered
		version := world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
		notice.receive(reader.client, world.repoId, world.refId, version)
		later := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
		evsTestAwait(t, "the later read asking or joining", func() bool {
			return 2 <= counts.count(evsTestReadsPath) || evsTestJoinedCount(reader.shares().replies) == 2
		})
		release()
		if read := <-later; read.err != nil || !bytes.Equal(read.content, second) || read.info.HeadVersion != version {
			t.Errorf("%s: %d bytes, %+v, %v", notice.name, len(read.content), read.info, read.err)
		}
		if read := <-earlier; read.err != nil || !bytes.Equal(read.content, first) {
			t.Errorf("%s, the earlier read: %d bytes, %v", notice.name, len(read.content), read.err)
		}
		if alarms := reader.alarms(); len(alarms) != 0 {
			t.Errorf("%s: alarms %v", notice.name, alarms)
		}
	}
}

// An EvsHeadChanged as evs sends it.
func evsTestHeadChanged(t *testing.T, refId Id, version uint64) []byte {
	t.Helper()
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: refId.Bytes(), Version: version})
	if err != nil {
		t.Fatal(err)
	}
	return delta
}

// Ten readers that one notice wakes make one request between them, past evs's head cache as the notice asks, and ten
// more that the next notice wakes meanwhile make one of their own.
func TestEvsReadersWokenByOneNoticeMakeOneRequest(t *testing.T) {
	const callerCount = 10
	world, reader, counts := newEvsTestSharedWorld(t, evsTestContent("before the notices", 100*1024))
	repo := reader.client.Repo(world.repoId)
	var cachedCount atomic.Int64
	world.stateLock.Lock()
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if 0 < len(read.GetPaths()) && !read.GetFresh() {
			cachedCount.Add(1)
		}
	}
	world.stateLock.Unlock()
	release := make(chan struct{})
	counts.hold(func(kind evsTestReadKind, request *http.Request) {
		if kind == evsTestReadsPath {
			<-release
		}
	})
	contents, answers := [][]byte{}, [][]chan *evsTestReadAnswer{}
	for i := range 2 {
		content := evsTestContent(fmt.Sprint("notice ", i), 100*1024)
		version := world.push(&evsTestChange{path: "docs/plan.md", content: content, segment: true})
		reader.client.ReceiveHint(world.repoId, version, evsTestHeadChanged(t, world.refId, version))
		woken := []chan *evsTestReadAnswer{}
		for range callerCount {
			woken = append(woken, evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"}))
		}
		evsTestAwait(t, "the woken readers asking or joining", func() bool {
			joined := evsTestJoinedCount(reader.shares().replies)
			return joined == callerCount*(i+1) && counts.count(evsTestReadsPath) == i+1 || callerCount*(i+1) <= counts.count(evsTestReadsPath)
		})
		contents, answers = append(contents, content), append(answers, woken)
	}
	close(release)
	for i, woken := range answers {
		for _, answer := range woken {
			if read := <-answer; read.err != nil || !bytes.Equal(read.content, contents[i]) {
				t.Errorf("woken by notice %d: %d bytes, %v", i, len(read.content), read.err)
			}
		}
	}
	evsTestRequireReads(t, "ten readers of each of two notices", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 2, evsTestReadsContent: 2})
	if count := cachedCount.Load(); count != 0 {
		t.Errorf("%d reads a notice woke were not asked past evs's head cache", count)
	}
}

// A read whose head another read passes while it is in flight asks evs for nothing more: its head is no older than the pin
// it asked at, so no import can explain it (evs_imported.go's ask row), and it stands as read.
func TestEvsAReadThatAnotherPassesAsksForNoImport(t *testing.T) {
	first, second := evsTestContent("before", 100*1024), evsTestContent("another device's push", 100*1024)
	for _, fresh := range []bool{false, true} {
		world, reader, counts := newEvsTestSharedWorld(t, first)
		repo := reader.client.Repo(world.repoId)
		entered, _, release := counts.holdFirst(t, evsTestReadsPath)
		earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md", Fresh: fresh})
		<-entered
		version := world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
		reader.client.ReceiveHint(world.repoId, version, evsTestHeadChanged(t, world.refId, version))
		if content, info, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"}); err != nil || !bytes.Equal(content, second) || info.HeadVersion != version {
			t.Fatalf("fresh %t, the later read: %d bytes, %+v, %v", fresh, len(content), info, err)
		}
		release()
		if read := <-earlier; read.err != nil || !bytes.Equal(read.content, first) || read.info.HeadVersion != version-1 {
			t.Fatalf("fresh %t, the earlier read: %d bytes, %+v, %v", fresh, len(read.content), read.info, read.err)
		}
		evsTestRequireReads(t, fmt.Sprintf("fresh %t, a read that another passed", fresh), counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 2, evsTestReadsContent: 2})
	}
}

// Nor does one that another passes while its content is on the way, which for a large file takes far longer than its head did.
func TestEvsContentThatAnotherReadPassesAsksForNoImport(t *testing.T) {
	first, second := evsTestContent("before", 100*1024), evsTestContent("another device's push", 100*1024)
	world, reader, counts := newEvsTestSharedWorld(t, first)
	repo := reader.client.Repo(world.repoId)
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
	<-entered
	version := world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
	reader.client.ReceiveHint(world.repoId, version, evsTestHeadChanged(t, world.refId, version))
	if content, info, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"}); err != nil || !bytes.Equal(content, second) || info.HeadVersion != version {
		t.Fatalf("the later read: %d bytes, %+v, %v", len(content), info, err)
	}
	release()
	if read := <-earlier; read.err != nil || !bytes.Equal(read.content, first) || read.info.HeadVersion != version-1 {
		t.Fatalf("the earlier read: %d bytes, %+v, %v", len(read.content), read.info, read.err)
	}
	evsTestRequireReads(t, "content that another read passed", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 2, evsTestReadsContent: 2})
}

// A read whose answer another read of the device overtook, pinning a newer head while it was on its way, asks evs for
// nothing besides: its head is not below the pin it was asked at, so there is no import to explain it. It asked once a
// repo, and waited for the answer. The next head below the pin that a read asked at is still asked about.
func TestEvsAnAnswerOvertakenOnItsWayAsksForNoImport(t *testing.T) {
	world, reader, counts := newEvsTestSharedWorld(t, evsTestContent("before the pushes", 100*1024))
	repo := reader.client.Repo(world.repoId)
	overtaken, newest := evsTestContent("overtaken", 100*1024), evsTestContent("newest", 100*1024)
	notice := func(content []byte) uint64 {
		version := world.push(&evsTestChange{path: "docs/plan.md", content: content, segment: true})
		reader.client.ReceiveHint(world.repoId, version, evsTestHeadChanged(t, world.refId, version))
		return version
	}
	entered, _, release := counts.holdFirst(t, evsTestReadsPath)
	before := world.snapshot()
	notice(overtaken)
	earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
	<-entered
	version := notice(newest)
	if content, _, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"}); err != nil || !bytes.Equal(content, newest) {
		t.Fatalf("the later read: %d bytes, %v", len(content), err)
	}
	if pin, held, err := reader.client.pins.Pin(world.repoId, world.refId); err != nil || !held || pin.Version != version {
		t.Fatalf("the pin while the earlier answer is held: %+v %t %v", pin, held, err)
	}
	release()
	if read := <-earlier; read.err != nil || !bytes.Equal(read.content, overtaken) {
		t.Errorf("the earlier read: %d bytes, %v", len(read.content), read.err)
	}
	evsTestRequireReads(t, "an answer overtaken on its way", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 2, evsTestReadsContent: 2})
	if reader.client.pins.importAsked(world.repoId) {
		t.Error("the repo counts as asked about, so a head that falls below its pin later would not be")
	}
	if alarms := reader.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}

	world.restore(before)
	if _, _, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"}); !errors.Is(err, ErrEvsHeadForked) {
		t.Errorf("a store gone back below the pin: %v", err)
	}
	if asked := counts.count(evsTestReadsHead); asked != 1 || !reader.client.pins.importAsked(world.repoId) {
		t.Errorf("a head below the pin asked at: %d asks for an import", asked)
	}
}

// §32.4: a read that asks for what evs holds from now on joins nothing begun before it, another such read or one a
// notice woke included, so it sees a push another device made meanwhile.
func TestEvsAFreshReadJoinsNothing(t *testing.T) {
	first, second := evsTestContent("before", 100*1024), evsTestContent("another device's push", 100*1024)
	for _, before := range []string{"a read", "a fresh read", "a read a notice woke"} {
		world, reader, counts := newEvsTestSharedWorld(t, first)
		repo := reader.client.Repo(world.repoId)
		if before == "a read a notice woke" {
			version := world.push(&evsTestChange{path: "docs/first.md", content: []byte("noticed")})
			reader.client.ReceiveHint(world.repoId, version, evsTestHeadChanged(t, world.refId, version))
		}
		entered, _, release := counts.holdFirst(t, evsTestReadsPath)
		earlier := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md", Fresh: before == "a fresh read"})
		<-entered
		world.push(&evsTestChange{path: "docs/plan.md", content: second, segment: true})
		later := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md", Fresh: true})
		evsTestAwait(t, "the later read's own request", func() bool { return 2 <= counts.count(evsTestReadsPath) })
		release()
		if read := <-later; read.err != nil || !bytes.Equal(read.content, second) {
			t.Fatalf("a fresh read after %s: %d bytes, %v", before, len(read.content), read.err)
		}
		<-earlier
	}
}

// MANY-4 at the read: two runs ask for one file at once and the receipt gate refuses one. The refused run is answered
// while the download it might have joined is still held, with the words it gets when nobody else reads and when the
// file is already kept, no byte and no request of its own past the path's. The other gets the file from one download.
func TestEvsARefusedCallerLearnsNothingFromASharedRead(t *testing.T) {
	content := evsTestContent("shared by one", 150*1024)
	world, reader, counts := newEvsTestSharedWorld(t, content)
	repo := reader.client.Repo(world.repoId)
	refusedId, trustedId := evsTestId("refused run"), evsTestId("trusted run")
	var stateLock sync.Mutex
	runReceipts := map[Id]int{}
	reader.client.SetPreDecrypt(func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
		runId := *evsReadContextOf(ctx).RunId
		if runId == refusedId {
			return ErrEvsReceiptGate
		}
		stateLock.Lock()
		defer stateLock.Unlock()
		runReceipts[runId] += 1
		return nil
	})
	as := func(runId Id) context.Context {
		return WithEvsReadContext(t.Context(), &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId})
	}
	args := &EvsReadArgs{Path: "docs/plan.md"}
	refuse := func(when string) string {
		t.Helper()
		got, info, err := evsTestSharedRead(as(refusedId), repo, args)
		if !errors.Is(err, ErrEvsReceiptGate) || len(got) != 0 || info != nil {
			t.Fatalf("%s: %d bytes, %+v, %v", when, len(got), info, err)
		}
		evsTestRequireReads(t, when, counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 1})
		return err.Error()
	}
	alone := refuse("refused with nobody reading")
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	trusted := evsTestBeginRead(as(trustedId), repo, args)
	<-entered
	evsTestRequireReads(t, "the trusted run", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 1, evsTestReadsContent: 1})
	if during := refuse("refused during the download"); during != alone {
		t.Errorf("refused during the download: %q, alone %q", during, alone)
	}
	release()
	if read := <-trusted; read.err != nil || !bytes.Equal(read.content, content) {
		t.Fatalf("the trusted run: %d bytes, %v", len(read.content), read.err)
	}
	if kept := refuse("refused with the file kept"); kept != alone {
		t.Errorf("refused with the file kept: %q, alone %q", kept, alone)
	}
	// a use of what is kept is receipted like the first
	if _, _, err := evsTestSharedRead(as(trustedId), repo, args); err != nil {
		t.Fatal(err)
	}
	if runReceipts[trustedId] != 2 {
		t.Errorf("%d receipts for the trusted run's two reads", runReceipts[trustedId])
	}
}

// Each caller's own size bound, and the store its read began on, hold for work another caller did.
func TestEvsASharedReadKeepsEachCallersBounds(t *testing.T) {
	content := evsTestContent("bounded", 100*1024)
	world, reader, counts := newEvsTestSharedWorld(t, content)
	repo := reader.client.Repo(world.repoId)
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	whole := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
	<-entered
	bounded := &EvsReadArgs{Path: "docs/plan.md", MaxByteCount: 1024}
	if got, _, err := evsTestSharedRead(t.Context(), repo, bounded); !errors.Is(err, ErrEvsReadTooLarge) || len(got) != 0 {
		t.Fatalf("a bounded read during the download: %d bytes, %v", len(got), err)
	}
	release()
	if read := <-whole; read.err != nil || !bytes.Equal(read.content, content) {
		t.Fatalf("the whole read: %d bytes, %v", len(read.content), read.err)
	}
	if got, _, err := evsTestSharedRead(t.Context(), repo, bounded); !errors.Is(err, ErrEvsReadTooLarge) || len(got) != 0 {
		t.Fatalf("a bounded read of a kept file: %d bytes, %v", len(got), err)
	}
}

// The caller that began a download gives up while another waits: it leaves at once, the download goes on and the other
// gets the file from it. With nobody left the download ends, keeps nothing, and the next read begins again.
func TestEvsACallerThatGivesUpEndsNoOthersRead(t *testing.T) {
	content := evsTestContent("given up", 100*1024)
	world, reader, counts := newEvsTestSharedWorld(t, content)
	repo := reader.client.Repo(world.repoId)
	args := &EvsReadArgs{Path: "docs/plan.md"}
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	firstCtx, giveUp := context.WithCancel(t.Context())
	first := evsTestBeginRead(firstCtx, repo, args)
	<-entered
	second := evsTestBeginRead(t.Context(), repo, args)
	evsTestAwait(t, "the second caller joining", func() bool { return evsTestJoinedCount(reader.shares().files) == 2 })
	giveUp()
	if read := <-first; !errors.Is(read.err, context.Canceled) || len(read.content) != 0 {
		t.Fatalf("the caller that gave up: %d bytes, %v", len(read.content), read.err)
	}
	release()
	if read := <-second; read.err != nil || !bytes.Equal(read.content, content) {
		t.Fatalf("the other caller: %d bytes, %v", len(read.content), read.err)
	}
	evsTestRequireReads(t, "one download for both", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 2, evsTestReadsContent: 1})

	reader.shares().kept.drop()
	entered, ended, _ := counts.holdFirst(t, evsTestReadsContent)
	lastCtx, giveUp := context.WithCancel(t.Context())
	last := evsTestBeginRead(lastCtx, repo, args)
	<-entered
	giveUp()
	if read := <-last; !errors.Is(read.err, context.Canceled) {
		t.Fatalf("the only caller: %v", read.err)
	}
	<-ended
	evsTestAwait(t, "the download's end", func() bool { return evsTestJoinedCount(reader.shares().files) == 0 })
	counts.take()
	if read, _, err := evsTestSharedRead(t.Context(), repo, args); err != nil || !bytes.Equal(read, content) {
		t.Fatalf("the next read: %d bytes, %v", len(read), err)
	}
	evsTestRequireReads(t, "the next read", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 1, evsTestReadsContent: 1})
}

// A reader whose shared reads wait by a clock with timers.
func (self *evsTestClient) withTimers() *evsTestTimerClock {
	clock := newEvsTestTimerClock()
	self.client.clock = clock
	self.client.sharing = newEvsReadShares(self.client)
	return clock
}

// A request evs sends nothing for, as one sent before the device changed networks, holds nobody else, be it for the
// head or for the content: the read that joined it asks for itself once ReadJoinTimeout has passed, and one that comes
// after that joins the newer request or asks at once. The first request goes on for its own caller.
func TestEvsNoReadIsHeldToAnothersSilentRequest(t *testing.T) {
	content := evsTestContent("no answer", 100*1024)
	for _, kind := range []evsTestReadKind{evsTestReadsPath, evsTestReadsContent} {
		world, reader, counts := newEvsTestSharedWorld(t, content)
		clock := reader.withTimers()
		repo := reader.client.Repo(world.repoId)
		args := &EvsReadArgs{Path: "docs/plan.md"}
		timeout := reader.client.settings.ReadJoinTimeout
		entered, ended, _ := counts.holdFirst(t, kind)
		ctx, giveUp := context.WithCancel(t.Context())
		stuck := evsTestBeginRead(ctx, repo, args)
		<-entered
		clock.advance(timeout - time.Millisecond)
		joined := evsTestBeginRead(t.Context(), repo, args)
		evsTestAwait(t, "the caller in time joining", func() bool { return reader.shares().testCallerCount(kind) == 2 })
		clock.awaitTimers(t, 1)
		clock.advance(time.Millisecond)
		later := evsTestBeginRead(t.Context(), repo, args)
		for name, answers := range map[string]chan *evsTestReadAnswer{"joined": joined, "later": later} {
			select {
			case read := <-answers:
				if read.err != nil || !bytes.Equal(read.content, content) {
					t.Errorf("%s, the %s read: %d bytes, %v", kind, name, len(read.content), read.err)
				}
			case <-time.After(ScaledForTest(20 * time.Second)):
				t.Errorf("%s: the %s read waits for the first one's request", kind, name)
			}
		}
		select {
		case read := <-stuck:
			t.Errorf("%s, the first read ended: %d bytes, %v", kind, len(read.content), read.err)
		case <-ended:
			t.Errorf("%s: the first read's request was ended by the others", kind)
		default:
		}
		giveUp()
		if read := <-stuck; !errors.Is(read.err, context.Canceled) {
			t.Errorf("%s, the first read: %d bytes, %v", kind, len(read.content), read.err)
		}
		<-ended
	}
}

// evs answers 503 for longer than a read asks again. A write's plan that joined such a read is not ended by the read's
// refusal: it asks for itself, for as long as a push does, and has its answer in the end.
func TestEvsAWritesPlanOutlastsTheReadItJoined(t *testing.T) {
	content := evsTestContent("planned", 100*1024)
	world, reader, counts := newEvsTestSharedWorld(t, content)
	repo := reader.client.Repo(world.repoId)
	args := &EvsReadArgs{Path: "docs/plan.md"}
	retryCount := int64(reader.client.settings.ReadRetryCount)
	outage := reader.duringOutage(counts, retryCount+2)
	callerCount := func(count int) func() bool {
		return func() bool { return evsTestJoinedCount(reader.shares().replies) == count }
	}
	outage.before = func() { evsTestAwait(t, "both callers of one request", callerCount(2)) }
	plain := evsTestBeginRead(t.Context(), repo, args)
	evsTestAwait(t, "the plain read", callerCount(1))
	plan := evsTestBeginRead(context.WithValue(t.Context(), evsWritePlanningKey{}, struct{}{}), repo, args)
	if read := <-plan; read.err != nil || !bytes.Equal(read.content, content) {
		t.Errorf("the plan: %d bytes, %v", len(read.content), read.err)
	}
	read := <-plain
	if refusal, ok := EvsErrorOf(read.err); !ok || refusal.Status != http.StatusServiceUnavailable {
		t.Errorf("the plain read: %d bytes, %v", len(read.content), read.err)
	}
	if plainCount, planCount := outage.plainCount.Load(), outage.planCount.Load(); plainCount != 1+retryCount || planCount < retryCount+3 {
		t.Errorf("%d requests of the plain read and %d of the plan", plainCount, planCount)
	}
}

// The other way about: a read that joined a write's plan in an outage does not wait for as long as the plan does.
func TestEvsAReadGivesUpBeforeThePlanItJoined(t *testing.T) {
	world, reader, counts := newEvsTestSharedWorld(t, evsTestContent("planned", 100*1024))
	clock := reader.withTimers()
	repo := reader.client.Repo(world.repoId)
	args := &EvsReadArgs{Path: "docs/plan.md"}
	outage := reader.duringOutage(counts, 0)
	entered, release := make(chan struct{}), make(chan struct{})
	outage.before = func() {
		close(entered)
		<-release
	}
	plan := evsTestBeginRead(context.WithValue(t.Context(), evsWritePlanningKey{}, struct{}{}), repo, args)
	<-entered
	plain := evsTestBeginRead(t.Context(), repo, args)
	evsTestAwait(t, "the plain read joining", func() bool { return evsTestJoinedCount(reader.shares().replies) == 2 })
	clock.awaitTimers(t, 1)
	clock.advance(reader.client.settings.ReadJoinTimeout)
	select {
	case read := <-plain:
		if refusal, ok := EvsErrorOf(read.err); !ok || refusal.Status != http.StatusServiceUnavailable {
			t.Errorf("the plain read: %d bytes, %v", len(read.content), read.err)
		}
	case <-time.After(ScaledForTest(20 * time.Second)):
		t.Error("the plain read waits for the plan")
	}
	close(release)
	if read := <-plan; read.err != nil {
		t.Errorf("the plan: %v", read.err)
	}
}

// An evs that answers every plain read 503, and a write's plan so for planRefuseCount reads. before runs at the first.
type evsTestOutage struct {
	handler         http.Handler
	before          func()
	isBefore        atomic.Bool
	planRefuseCount int64
	planCount       atomic.Int64
	plainCount      atomic.Int64
}

// The reader's evs in an outage, handler behind it.
func (self *evsTestClient) duringOutage(handler http.Handler, planRefuseCount int64) *evsTestOutage {
	outage := &evsTestOutage{handler: handler, planRefuseCount: planRefuseCount}
	self.client.args.Transport = &evsTestTransport{handler: outage}
	self.client.http.transport = wrapSidecarApiTransport(self.client.args.Transport)
	return outage
}

func (self *evsTestOutage) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if self.isBefore.CompareAndSwap(false, true) {
		self.before()
	}
	refused := false
	if request.Context().Value(evsWritePlanningKey{}) == nil {
		self.plainCount.Add(1)
		refused = true
	} else {
		refused = self.planCount.Add(1) <= self.planRefuseCount
	}
	if refused {
		writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	self.handler.ServeHTTP(writer, request)
}

// What a shared request's failure says to its other callers: a refusal that judges what was asked is theirs too, and one
// that tells of the sender, the moment or the way there is not.
func TestEvsSharesOnlyARefusalOfWhatWasAsked(t *testing.T) {
	for status, shared := range map[int]bool{
		http.StatusBadRequest: true, http.StatusForbidden: true, http.StatusNotFound: true, http.StatusConflict: true, http.StatusGone: true,
		http.StatusUnauthorized: false, http.StatusRequestTimeout: false, http.StatusTooEarly: false, http.StatusTooManyRequests: false,
		http.StatusInternalServerError: false, http.StatusBadGateway: false, http.StatusServiceUnavailable: false,
	} {
		if evsSharesRefusal(fmt.Errorf("a read: %w", &EvsError{Status: status})) != shared {
			t.Errorf("%d is shared: %t", status, !shared)
		}
	}
	if evsSharesRefusal(io.ErrUnexpectedEOF) || evsSharesRefusal(ErrEvsUnauthorized) {
		t.Error("a failure evs did not answer with is shared")
	}
}

// Each piece of an answer tells its waiting callers that evs is sending it.
func TestEvsHttpTellsOfEachPieceOfAnAnswer(t *testing.T) {
	heardCount := 0
	body := &evsHttpBody{ReadCloser: io.NopCloser(iotest.OneByteReader(strings.NewReader("abc"))), heard: func() { heardCount += 1 }, done: func() {}}
	if data, err := io.ReadAll(body); err != nil || string(data) != "abc" || heardCount != 3 {
		t.Errorf("%q, %v, heard %d times", data, err, heardCount)
	}
}

// A read held on one store is not joined by one begun after the client moved to another, which reads its own; the held
// one, whose store is gone, releases nothing. What an identity read is not used by the identity after it.
func TestEvsASharedReadStaysWithItsStoreAndIdentity(t *testing.T) {
	content := evsTestContent("two stores", 100*1024)
	world, reader, counts := newEvsTestSharedWorld(t, content)
	repo := reader.client.Repo(world.repoId)
	args := &EvsReadArgs{Path: "docs/plan.md"}
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	held := evsTestBeginRead(t.Context(), repo, args)
	<-entered
	other := newEvsTestReadCounts(world)
	if err := reader.client.SetStoreEndpoint(StorageEndpoint{
		Url: reader.client.args.EvsUrl, Transport: &evsTestTransport{handler: other}, Token: reader.client.args.ServiceToken,
	}); err != nil {
		t.Fatal(err)
	}
	if read, _, err := evsTestSharedRead(t.Context(), repo, args); err != nil || !bytes.Equal(read, content) {
		t.Fatalf("the read on the new store: %d bytes, %v", len(read), err)
	}
	evsTestRequireReads(t, "the new store", other.take(), map[evsTestReadKind]int{evsTestReadsPath: 1, evsTestReadsContent: 1})
	release()
	if read := <-held; !errors.Is(read.err, errEvsQueueStoreChanged) || len(read.content) != 0 {
		t.Fatalf("the read on the old store: %d bytes, %v", len(read.content), read.err)
	}

	identity := *reader.client.args.Identity()
	identity.ClientId = evsTestId("another client")
	reader.client.args.Identity = func() *SidecarIdentity { return &identity }
	if read, _, err := evsTestSharedRead(t.Context(), repo, args); err != nil || !bytes.Equal(read, content) {
		t.Fatalf("the read under the new identity: %d bytes, %v", len(read), err)
	}
	evsTestRequireReads(t, "the new identity", other.take(), map[evsTestReadKind]int{evsTestReadsPath: 1, evsTestReadsContent: 1})
}

// A version a DROP takes while it is kept, or while a read of it is on its way, answers dropped to every later read:
// each caller's own check of the version (versionFields) comes before what is shared.
func TestEvsADroppedVersionIsNeverShared(t *testing.T) {
	drops := newEvsTestDropReadWorld(t, true)
	world, reader := drops.writer.world, drops.reader
	// evs before the DROP reached it: its entries without the state it gives them after
	world.stateLock.Lock()
	world.entriesAlone = true
	dropped := world.mutatePath
	world.mutatePath = nil
	world.stateLock.Unlock()
	counts := reader.countReads(drops.writer.server)
	repo := reader.client.Repo(world.repoId)
	// small enough to come in its entry, so what a read waits for is its push's record
	args := &EvsReadArgs{Path: "notes/plan.md", Version: 5, Provenance: true}
	kept, _, err := evsTestSharedRead(t.Context(), repo, args)
	if err != nil || len(kept) == 0 {
		t.Fatalf("the version before the DROP: %d bytes, %v", len(kept), err)
	}
	if reader.shares().kept.heldByteCount() == 0 {
		t.Fatal("nothing kept, so the DROP finds nothing")
	}
	reader.shares().kept.drop()
	entered, _, release := counts.holdFirst(t, evsTestReadsPush)
	earlier := evsTestBeginRead(t.Context(), repo, args)
	<-entered
	world.stateLock.Lock()
	world.mutatePath = dropped
	world.stateLock.Unlock()
	gone := func(when string) {
		t.Helper()
		if read, _, err := evsTestSharedRead(t.Context(), repo, args); !errors.Is(err, ErrEvsDropped) || len(read) != 0 {
			t.Fatalf("a dropped version %s: %d bytes, %v", when, len(read), err)
		}
	}
	gone("while a read is on its way")
	release()
	if read := <-earlier; read.err != nil {
		t.Fatalf("the read begun before the DROP: %v", read.err)
	}
	gone("once it is kept")
}

// A version a DROP waits to take is still read, and nothing of its content is kept for a later read.
func TestEvsAVersionWaitingForItsDropIsNotKept(t *testing.T) {
	drops := newEvsTestDropReadWorld(t, false)
	reader := drops.reader
	repo := reader.client.Repo(drops.writer.world.repoId)
	for range 2 {
		read, info, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: "notes/plan.md", Version: 5})
		if err != nil || len(read) == 0 || info.Drop == nil {
			t.Fatalf("a version waiting for its DROP: %d bytes, %+v, %v", len(read), info, err)
		}
		if held := reader.shares().kept.heldByteCount(); held != 0 {
			t.Fatalf("%d bytes kept of it", held)
		}
	}
}

// What is kept goes when the device locks and when the client closes, and a download that either overtakes keeps
// nothing.
func TestEvsKeptFilesGoWithALockAndAClose(t *testing.T) {
	content := evsTestContent("kept until", 100*1024)
	for _, end := range []string{"lock", "close"} {
		for _, during := range []bool{false, true} {
			world, reader, counts := newEvsTestSharedWorld(t, content)
			repo := reader.client.Repo(world.repoId)
			kept := reader.shares().kept
			instance, _, _ := sidecarInstanceOfStore(reader.client.args.Store)
			entered, _, release := counts.holdFirst(t, evsTestReadsContent)
			read := evsTestBeginRead(t.Context(), repo, &EvsReadArgs{Path: "docs/plan.md"})
			<-entered
			if !during {
				release()
				if answer := <-read; answer.err != nil {
					t.Fatal(answer.err)
				}
				if held := kept.heldByteCount(); held < int64(len(content)) {
					t.Fatalf("%d bytes kept of a file of %d", held, len(content))
				}
			}
			_, _, drops := kept.lookup("")
			if end == "lock" {
				instance.Lock()
			} else {
				reader.client.Close()
			}
			evsTestAwait(t, "the drop at a "+end, func() bool {
				_, _, dropped := kept.lookup("")
				return drops < dropped
			})
			if during {
				release()
				<-read
			}
			if held := kept.heldByteCount(); held != 0 {
				t.Errorf("%s, during a download %t: %d bytes kept", end, during, held)
			}
		}
	}
}

// What is kept stays within EvsSettings.ReadShareByteCount, the file used longest ago going first, and a file past
// ReadShareValueByteCount is neither kept nor joined.
func TestEvsKeptFilesStayWithinTheirBounds(t *testing.T) {
	world := newEvsTestWorld(t)
	world.entriesAlone = true
	names := []string{"a.bin", "b.bin", "c.bin", "d.bin"}
	for _, name := range names {
		world.push(&evsTestChange{path: name, content: evsTestContent(name, 40*1024), segment: true})
	}
	world.push(&evsTestChange{path: "large.bin", content: evsTestContent("large", 65*1024), segment: true})
	reader := world.reader(t, evsTestId("reader"))
	reader.client.settings.ReadShareByteCount, reader.client.settings.ReadShareValueByteCount = 100*1024, 64*1024
	reader.client.sharing = newEvsReadShares(reader.client)
	counts := reader.countReads(world)
	repo := reader.client.Repo(world.repoId)
	read := func(name string) int {
		t.Helper()
		if _, _, err := evsTestSharedRead(t.Context(), repo, &EvsReadArgs{Path: name}); err != nil {
			t.Fatal(err)
		}
		if held := reader.shares().kept.heldByteCount(); 100*1024 < held {
			t.Fatalf("%d bytes kept, past the bound", held)
		}
		return counts.take()[evsTestReadsContent]
	}
	for _, name := range names {
		if read(name) != 1 {
			t.Errorf("%s was not downloaded", name)
		}
	}
	if read("d.bin") != 0 || read("c.bin") != 0 || read("a.bin") != 1 {
		t.Error("the two used last are not the ones kept")
	}
	before := reader.shares().kept.heldByteCount()
	if read("large.bin") != 1 || read("large.bin") != 1 || reader.shares().kept.heldByteCount() != before {
		t.Error("a file past the bound was kept")
	}
}

// Many callers of a few files, with pushes, cancellation and drops of what is kept between them: each answer is a
// version the ref held, never below the device's own last push before the read began.
func TestEvsSharedReadsUnderChurn(t *testing.T) {
	world, reader, _ := newEvsTestSharedWorld(t, []byte("0"))
	repo := reader.client.Repo(world.repoId)
	var stateLock sync.Mutex
	committed := 0
	callers := sync.WaitGroup{}
	callers.Add(1)
	go func() {
		defer callers.Done()
		for i := 1; i <= 20; i += 1 {
			version := world.pushTainted(t, &evsTestChange{path: "docs/plan.md", content: []byte(fmt.Sprint(i)), segment: true})
			reader.client.epochs.noteCommitted(world.repoId, world.refId, version)
			stateLock.Lock()
			committed = i
			stateLock.Unlock()
		}
	}()
	for caller := range 8 {
		callers.Add(1)
		go func() {
			defer callers.Done()
			for i := range 25 {
				stateLock.Lock()
				floor := committed
				stateLock.Unlock()
				ctx, cancel := context.WithCancel(t.Context())
				if (caller+i)%7 == 0 {
					go cancel()
				}
				content, _, err := evsTestSharedRead(ctx, repo, &EvsReadArgs{Path: "docs/plan.md", Provenance: i%2 == 0})
				cancel()
				if (caller+i)%11 == 0 {
					reader.shares().kept.drop()
				}
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						t.Errorf("caller %d: %v", caller, err)
					}
					continue
				}
				got := 0
				if _, err := fmt.Sscan(string(content), &got); err != nil || got < floor {
					t.Errorf("caller %d read %q after the device's push %d", caller, content, floor)
				}
			}
		}()
	}
	callers.Wait()
	for _, count := range []int{evsTestJoinedCount(reader.shares().replies), evsTestJoinedCount(reader.shares().files), evsTestJoinedCount(reader.shares().pushes)} {
		if count != 0 {
			t.Errorf("%d callers left in flight", count)
		}
	}
}
