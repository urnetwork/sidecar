//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The git-lfs tip check's again row (§11.11; evs_lfs_tipcheck.go): a push that waited past LfsCheckMaxAge looks at its
// objects anew before it goes, a shared ref's, an owned ref's from the queue and each push of an import, so a tip never
// reaches evs after a prune took what it needs; and an age that counts the time a computer slept.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/urnetwork/sidecar/protocol"
)

// A time read before the computer slept, as at would have it: the running clock stood still meanwhile, so that reading is
// the same, while the wall clock's is earlier by the sleep. Only a sleeping computer makes one, so its bits are set here:
// a time with a running clock's reading keeps its wall seconds above the 30 bits of its nanoseconds.
func evsTestBeforeSleep(t *testing.T, at time.Time, slept time.Duration) time.Time {
	t.Helper()
	if wall := reflect.TypeFor[time.Time]().Field(0); wall.Name != "wall" || wall.Type.Kind() != reflect.Uint64 {
		t.Fatal("this Go lays its times out in another way")
	}
	before := at
	*(*uint64)(unsafe.Pointer(&before)) -= uint64(slept/time.Second) << 30
	if at.Sub(before) != 0 || at.Round(0).Sub(before.Round(0)) != slept {
		t.Fatalf("the time before a sleep of %s is %s before by the running clock and %s by the wall clock", slept,
			at.Sub(before), at.Round(0).Sub(before.Round(0)))
	}
	return before
}

// A clock that stands at one time.
type evsTestStandingClock struct {
	Clock
	now time.Time
}

// The one time.
func (self *evsTestStandingClock) Now() time.Time {
	return self.now
}

// An age counts a sleep, which the running clock leaves out, and is not cut short by a wall clock set back.
func TestEvsLfsAgeCountsASleep(t *testing.T) {
	now := time.Now()
	if age := evsLfsAge(now, evsTestBeforeSleep(t, now, 6*24*time.Hour)); age != 6*24*time.Hour {
		t.Errorf("an age over a sleep of 6 days is %s", age)
	}
	setBack := evsTestBeforeSleep(t, now.Add(2*time.Hour), 3*time.Hour)
	if age := evsLfsAge(setBack, now); age != 2*time.Hour {
		t.Errorf("an age of 2 h over a wall clock set back 3 h is %s", age)
	}
	if age := evsLfsAge(now, now.Round(0).Add(-time.Minute)); age != time.Minute {
		t.Errorf("an age from a signed time is %s", age)
	}
}

// An object this device stored before its computer slept for 6 days is as old as that: the check touches it before the
// push, where it read as fresh by the clock that stood still.
func TestEvsLfsTipCheckTouchesAnObjectOlderByASleep(t *testing.T) {
	check := newEvsTestTipCheck(t)
	content := []byte("an object stored before a sleep")
	pointer, oid := evsTestLfsPointerOf(content)
	object, err := check.lfs.put(t, oid, content)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	check.lfs.store.clock = &evsTestStandingClock{Clock: check.lfs.store.clock, now: now}
	object.SignedAt = evsTestBeforeSleep(t, now, 6*24*time.Hour)
	check.lfs.store.keep(object, check.lfs.store.dropLost())
	tip := check.repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer})
	if result := check.check(t, nil, tip); len(result.Missing) != 0 || result.FreshCount != 0 || result.TouchedCount != 1 {
		t.Fatalf("after the sleep: %+v", result)
	}
	if version := check.lfs.entry(t, oid).GetVersion(); version != 2 {
		t.Fatalf("the object stands at version %d", version)
	}
	if result := check.check(t, nil, tip); result.FreshCount != 1 || result.TouchedCount != 0 {
		t.Fatalf("a check after the touch: %+v", result)
	}
}

// A mount with a commit that needs one git-lfs object, which the store holds, and another device's hold on that store.
type evsTestLfsPush struct {
	publisher *evsTestPublisher
	receiver  *evsTestReceiver
	other     *EvsLfsStore
	content   string
	oid       EvsLfsOid
	dir       string
}

// The mount, its commit made and not pushed, over a store that holds the object.
func newEvsTestLfsPush(t *testing.T) *evsTestLfsPush {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	writer := publisher.writer
	writer.server.format2 = true
	writer.test.client.SetFormat2Source(func() bool { return true })
	writer.test.client.EnableFormat2Reader()
	writer.world.otherRef(EvsLfsRefName).mode = protocol.EvsRefMode_EVS_REF_FILE
	receiver := newEvsTestReceiver(t, publisher)
	self := &evsTestLfsPush{
		publisher: publisher, receiver: receiver, other: NewEvsLfsStore(writer.repo), content: "a large object", dir: receiver.clone(),
	}
	pointer, oid := evsTestLfsPointerOf([]byte(self.content))
	self.oid = oid
	writer.server.know(EvsLfsPath(oid))
	self.store(t)
	receiver.commit(self.dir, map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer})
	return self
}

// Stores the object.
func (self *evsTestLfsPush) store(t *testing.T) {
	t.Helper()
	if _, err := self.other.Put(context.Background(), self.oid, int64(len(self.content)), strings.NewReader(self.content)); err != nil {
		t.Fatal(err)
	}
}

// The object's newest version, as evs has it.
func (self *evsTestLfsPush) newest(t *testing.T) *EvsLfsObject {
	t.Helper()
	newest, err := self.other.Newest(context.Background(), []EvsLfsOid{self.oid}, true)
	if err != nil {
		t.Fatal(err)
	}
	return newest[0]
}

// Another device's prune takes the object, which no tip needs yet.
func (self *evsTestLfsPush) prune(t *testing.T) {
	t.Helper()
	if _, err := self.other.RemoveMany(context.Background(), []*EvsLfsObject{self.newest(t)}); err != nil {
		t.Fatal(err)
	}
}

// Runs meanwhile once, as a push reaches point of the receive path.
func (self *evsTestLfsPush) at(t *testing.T, point string, meanwhile func()) {
	t.Helper()
	ran := false
	evsLocalReceiveKillHook = func(at string) error {
		if at == point && !ran {
			ran = true
			meanwhile()
		}
		return nil
	}
	t.Cleanup(func() { evsLocalReceiveKillHook = nil })
}

// Accepts the commit on an owned ref, whose queue has yet to push it.
func (self *evsTestLfsPush) pushOwned(t *testing.T) string {
	t.Helper()
	owned := string(EvsOwnedRefName(self.publisher.writer.test.client.args.Identity().SidecarId, "lfs"))
	if out, ok := self.receiver.push(self.dir, "origin", "HEAD:refs/heads/"+owned); !ok {
		t.Fatalf("the owned push: %s", out)
	}
	return owned
}

// One push of the queue.
func (self *evsTestLfsPush) publishQueued(t *testing.T, owned string) {
	t.Helper()
	if err := self.receiver.mount.receiver.publishQueued(context.Background(), self.publisher.ref(owned).refId); err != nil {
		t.Fatal(err)
	}
}

// An owned ref's push that waited for days between its check and its first POST, its computer asleep: what a prune took
// meanwhile holds the queue, named in ur status, and nothing of the tip reaches evs until the object is stored again.
func TestEvsLocalReceiveQueueHoldsWhereAnObjectWentWhileItWaited(t *testing.T) {
	push := newEvsTestLfsPush(t)
	owned := push.pushOwned(t)
	push.at(t, "queue.send", func() {
		push.publisher.writer.test.clock.advance(8 * 24 * time.Hour)
		push.prune(t)
	})
	push.publishQueued(t, owned)
	if version := push.receiver.headVersion(owned); version != 0 {
		t.Fatalf("a tip whose object is gone is on evs at version %d", version)
	}
	git := push.receiver.mount.receiver
	statuses, err := git.JournalStatus()
	if err != nil || len(statuses) != 1 || statuses[0].HoldCode != evsLfsTipCheckRefusal || len(statuses[0].HoldLfsOids) != 1 ||
		statuses[0].HoldLfsOids[0] != push.oid.String() {
		t.Fatalf("what ur status has of the queue: %+v %v", statuses, err)
	}
	push.store(t)
	if released, err := git.Retry(context.Background(), nil); err != nil || len(released) != 1 {
		t.Fatalf("ur evs retry released %q: %v", released, err)
	}
	push.publishQueued(t, owned)
	if version := push.receiver.headVersion(owned); version != 1 {
		t.Fatalf("the push after the upload is at version %d", version)
	}
}

// Where the object still stands and only aged, the same wait costs one touch, which a prune that read it before fails on.
func TestEvsLocalReceiveQueueTouchesWhatAgedWhileItWaited(t *testing.T) {
	push := newEvsTestLfsPush(t)
	owned := push.pushOwned(t)
	push.at(t, "queue.send", func() { push.publisher.writer.test.clock.advance(6 * 24 * time.Hour) })
	push.publishQueued(t, owned)
	if version := push.receiver.headVersion(owned); version != 1 {
		t.Fatalf("the push is at version %d", version)
	}
	if object := push.newest(t); !object.Present() || object.Version != 2 {
		t.Fatalf("the aged object %+v", object)
	}
}

// A shared ref's push built again after days, evs having refused the time of its first statement, looks again too:
// refused with the command that uploads what went, nothing of it on evs and nothing of it left in the journal.
func TestEvsLocalReceiveRefusesARebuiltPushWhoseObjectWent(t *testing.T) {
	push := newEvsTestLfsPush(t)
	server := push.publisher.writer.server
	push.at(t, "publish.sent", func() {
		push.publisher.writer.test.clock.advance(8 * 24 * time.Hour)
		push.prune(t)
		server.stateLock.Lock()
		defer server.stateLock.Unlock()
		server.pushRefusals = []*evsTestRefusal{{status: http.StatusConflict,
			reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE, Recorded: true}}}
	})
	out, ok := push.receiver.push(push.dir, "origin", "HEAD:refs/heads/main")
	if ok || !strings.Contains(out, evsLfsTipCheckRefusal) || !strings.Contains(out, "git lfs push --object-id <remote> "+push.oid.String()) {
		t.Fatalf("a rebuilt push whose object went: %v %s", ok, out)
	}
	if version := push.receiver.headVersion("main"); version != 0 {
		t.Fatalf("a tip whose object is gone is on evs at version %d", version)
	}
	if statuses, err := push.receiver.mount.receiver.JournalStatus(); err != nil || len(statuses) != 0 {
		t.Fatalf("the journal %+v %v", statuses, err)
	}
}

// A foreign history of two pushes whose newest commit alone needs the git-lfs object, which its repository holds.
func newEvsTestLongLfsImport(t *testing.T) *evsTestLfsImport {
	t.Helper()
	importing := newEvsTestLfsImport(t, 0)
	pointer, _ := evsTestLfsPointerOf(importing.content)
	importing.tip = importing.publisher.foreignMerge(map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer},
		importing.publisher.foreignLine(20, "lib.c", nil))
	importing.dir = importing.publisher.sourceRepository(importing.tip)
	importing.giveSourceObject(t)
	return importing
}

// Runs the import, and meanwhile once, after its first push.
func (self *evsTestLfsImport) runWith(t *testing.T, meanwhile func()) (*EvsImportResult, error) {
	t.Helper()
	ran := false
	defer func() { evsImportKillHook = nil }()
	evsImportKillHook = func(point string) error {
		if point == "step_sent" && !ran {
			ran = true
			meanwhile()
		}
		return nil
	}
	return self.run()
}

// An import that takes days, or whose computer slept between two of its pushes, touches what aged before the push that
// needs it.
func TestEvsLocalImportTouchesWhatAgedBetweenItsPushes(t *testing.T) {
	importing := newEvsTestLongLfsImport(t)
	result, err := importing.runWith(t, func() { importing.publisher.writer.test.clock.advance(6 * 24 * time.Hour) })
	importing.checkWhole(t, result, err)
	if len(result.PushIds) != 2 {
		t.Fatalf("the import took %d pushes", len(result.PushIds))
	}
	newest, err := NewEvsLfsStore(importing.publisher.writer.repo).Newest(context.Background(), []EvsLfsOid{importing.oid}, true)
	if err != nil || newest[0].Version != 2 {
		t.Fatalf("the aged object %+v %v", newest, err)
	}
}

// An import whose object a prune took between two of its pushes stops before the push that would bring the tip without
// it, says what to do, and the same command stores the object again and ends whole. The stop is not the refusal of an
// object nobody holds, at which a left device gives its branch up.
func TestEvsLocalImportStopsWhereAnObjectWentBetweenItsPushes(t *testing.T) {
	importing := newEvsTestLongLfsImport(t)
	other := NewEvsLfsStore(importing.publisher.writer.repo)
	result, err := importing.runWith(t, func() {
		importing.publisher.writer.test.clock.advance(8 * 24 * time.Hour)
		newest, err := other.Newest(context.Background(), []EvsLfsOid{importing.oid}, true)
		if err == nil {
			_, err = other.RemoveMany(context.Background(), newest)
		}
		if err != nil {
			t.Error(err)
		}
	})
	if !errors.Is(err, errEvsImportLfsWent) || errors.Is(err, ErrEvsLfsObjectsMissing) || !strings.Contains(err.Error(), importing.oid.String()) ||
		strings.Contains(err.Error(), "big.bin") {
		t.Fatalf("an import whose object went: %v", err)
	}
	if len(result.PushIds) != 1 {
		t.Fatalf("the import sent %d pushes", len(result.PushIds))
	}
	result, err = importing.run()
	importing.checkWhole(t, result, err)
}

// An import of an older export takes what ur/lfs got since. A check that saw the object there moments before looks
// again, and refuses the push that would bring a tip to evs without it; stored again, the push goes.
func TestEvsLocalReceiveLooksAgainAtAnObjectAnImportTook(t *testing.T) {
	push := newEvsTestLfsPush(t)
	owned := push.pushOwned(t)
	push.publishQueued(t, owned)
	if version := push.receiver.headVersion(owned); version != 1 {
		t.Fatalf("the push before the import is at version %d", version)
	}
	// the export held nothing of ur/lfs, so the import lowers it to its start (evs_imported.go)
	client, world := push.publisher.writer.test.client, push.publisher.writer.world
	lfs := world.otherRef(EvsLfsRefName)
	lfs.restore(&evsTestWorldSnapshot{paths: map[string]*evsTestPath{}, generation: lfs.snapshot().generation})
	at := client.clock.Now()
	pin := &EvsPin{RepoId: world.repoId, RefId: lfs.refId, Chain: EvsChainStart(world.repoId, lfs.refId), PinnedAt: at}
	if err := client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), at, 1); err != nil {
		t.Fatal(err)
	}
	client.forgetRefHead(world.repoId, lfs.refId, 0)

	out, ok := push.receiver.push(push.dir, "origin", "HEAD:refs/heads/main")
	if ok || !strings.Contains(out, evsLfsTipCheckRefusal) || !strings.Contains(out, push.oid.String()) {
		t.Fatalf("a push whose object an import took: %v %s", ok, out)
	}
	if version := push.receiver.headVersion("main"); version != 0 {
		t.Fatalf("a tip whose object is gone is on evs at version %d", version)
	}
	push.store(t)
	if out, ok := push.receiver.push(push.dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push after the upload: %s", out)
	}
}
