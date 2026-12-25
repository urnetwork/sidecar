//go:build !sidecar_http && !js && !ios_extension

// The mail component's trash (§15.7; mail_component_trash.go) on the mail client's in-memory stand-ins, its mailbox on
// the erase store: what a person's app put in trash is erased at 30 days with no screen asking and its erasure is told;
// once a day a repo, by a time a restart keeps, and at the first pass where it is overdue, a device away the whole time
// among them, which erases by the mailbox as it stands and not as it last saw it; each consented device that may becomes
// the mailbox's admin, and one that is none erases nothing; an erasure cut off goes on at the next start, or here after
// the retry's wait; the generation's end joins the shred, and an app's pause ends its item. A clock set ahead erases
// nothing, online or offline, and set right again changes nothing of the day a message goes. A message trashed under a
// wrong clock with our server not heard goes no earlier for a clock behind, and no later than 30 days from the first
// look for one ahead, across restarts.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member's device with mail on, its mailbox on an erase store, at the state that holds it.
type mailTrashTestWorld struct {
	*mailClientTestWorld
	erase     *mailEraseTestWorld
	mailboxId Id
	events    []SidecarEvent
	// the generation's own retry times, as startTrash keeps them
	retryTimes map[Id]time.Time
}

func newMailTrashTestWorld(t *testing.T) *mailTrashTestWorld {
	t.Helper()
	return newMailTrashTestWorldOf(t, newMailEraseTestWorld(t))
}

// The same with the mailbox on erase.
func newMailTrashTestWorldOf(t *testing.T, erase *mailEraseTestWorld) *mailTrashTestWorld {
	t.Helper()
	world := &mailTrashTestWorld{mailClientTestWorld: newMailClientTestWorld(t), erase: erase}
	world.ingest = world.erase.mailIngestTestWorld
	world.mailboxId = world.enable()
	world.erases = map[Id]*mailEraseTestWorld{world.mailboxId: world.erase}
	world.restart()
	return world
}

// The device started again: a client over what its store keeps, at the state as it stands, on the world's clock.
func (self *mailTrashTestWorld) restart() {
	self.t.Helper()
	self.client = self.newClient()
	self.client.clock = self.erase.clock
	self.client.setNetworkRow(testMailIngestNetwork())
	binding, _, err := self.client.bound()
	if err != nil {
		self.t.Fatal(err)
	}
	binding.Event = func(event SidecarEvent) { self.events = append(self.events, event) }
	binding.ServerTime = func() (time.Time, bool) { return self.erase.serverTime() }
	binding.HostedStorage = func() (bool, bool) { return self.erase.hostedStorage() }
	self.retryTimes = map[Id]time.Time{}
}

// One look, as the generation's goroutine makes it, and the wait it answers.
func (self *mailTrashTestWorld) pass() time.Duration {
	return self.client.passTrash(self.t.Context(), self.retryTimes)
}

// Into trash or out of it, through what the apps' screens call.
func (self *mailTrashTestWorld) setTrash(client *MailClient, trash bool, messageId Id) {
	self.t.Helper()
	ref := MailMessageRef{Month: self.erase.month, Id: messageId}
	if _, err := client.SetMessageFlags(self.t.Context(), []MailMessageRef{ref}, &MailInboxFlags{Trash: &trash}); err != nil {
		self.t.Fatal(err)
	}
}

func (self *mailTrashTestWorld) advance(by time.Duration) {
	self.erase.clock.now = self.erase.clock.now.Add(by)
}

// What an app put in trash is there through day 29 and gone at day 30, from the lists too, with its erasure told as it
// goes; a message left alone, and one put back, stay.
func TestMailComponentErasesTrashAtThirtyDays(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Trashed", "Put back", "Kept")
	world.setTrash(world.client, true, ids[0])
	world.setTrash(world.client, true, ids[1])
	for day := range 30 {
		if wait := world.pass(); wait != 0 {
			t.Fatalf("day %d: the next look in %s", day, wait)
		}
		if day == 12 {
			world.setTrash(world.client, false, ids[1])
		}
		if rows := world.erase.rowIds(); len(rows) != 3 || len(world.events) != 0 {
			t.Fatalf("day %d: %d rows, %d events", day, len(rows), len(world.events))
		}
		world.advance(testMailTrashDay)
	}
	trash := func() int {
		page, err := world.client.List(t.Context(), &MailListArgs{Folder: MailFolderTrash})
		if err != nil {
			t.Fatal(err)
		}
		return len(page.Entries)
	}
	if count := trash(); count != 1 {
		t.Fatalf("day 30, before the look: %d in Trash", count)
	}
	if wait := world.pass(); wait != 0 {
		t.Fatalf("day 30: the next look in %s; %v", wait, world.log.snapshot())
	}
	if rows := world.erase.rowIds(); !slices.Equal(testMailIdsSorted(rows...), testMailIdsSorted(ids[1:]...)) {
		t.Errorf("day 30: %d rows, want the 2 not in trash", len(rows))
	}
	if len(world.erase.eraseStore.openableVersions(MailMessagePath(world.erase.month, ids[0]))) != 0 {
		t.Error("day 30: the erased body keeps a key")
	}
	if count := trash(); count != 0 {
		t.Errorf("day 30, after the look: %d in Trash", count)
	}
	if len(world.events) == 0 {
		t.Fatal("the erasure was told to nobody")
	}
	last := world.events[len(world.events)-1]
	if last.Kind != SidecarEventErasure || last.RepoId == nil || *last.RepoId != world.mailboxId || last.Erasure.State != SidecarErasureDone {
		t.Errorf("the last event: %+v", last)
	}
}

// A repo is shredded once a day whatever wakes the look, and across a restart; an overdue one at the first look after
// the start. A kept time ahead of the clock, as after the clock was set back, counts as none.
func TestMailComponentShredsOnceADayAndSoonWhereOverdue(t *testing.T) {
	world := newMailTrashTestWorld(t)
	count := int64(0)
	look := func(step string, due bool) {
		t.Helper()
		if due {
			count += 1
		}
		if wait := world.pass(); wait != 0 || world.eraserCount.Load() != count {
			t.Fatalf("%s: %d shreds, want %d; the next look in %s; %v", step, world.eraserCount.Load(), count, wait, world.log.snapshot())
		}
	}
	look("the first look", true)
	look("a second at once", false)
	world.advance(testMailTrashDay - time.Second)
	look("a second short of a day", false)
	world.restart()
	look("a restart the same day", false)
	world.advance(time.Second)
	look("a day after", true)
	world.advance(40 * testMailTrashDay)
	world.restart()
	look("a start after 40 days", true)
	world.advance(-20 * testMailTrashDay)
	look("a clock set back", true)
	look("and again at once", false)
}

// A device that was away while its message's 30 days ran erases by the mailbox as it stands: what another device put
// back in the meantime stays, though this one last saw it in trash, and what stands in trash goes at its first look.
func TestMailComponentAwayTheWholeTimeErasesByTheMailboxAsItStands(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Put back elsewhere", "Trashed")
	world.setTrash(world.client, true, ids[0])
	world.setTrash(world.client, true, ids[1])
	if page, err := world.client.List(t.Context(), &MailListArgs{Folder: MailFolderTrash}); err != nil || len(page.Entries) != 2 {
		t.Fatalf("the device's own view before it went away: %+v, %v", page, err)
	}
	world.pass()
	// 45 days pass with this device off, its client and what it cached kept, and another device puts one back
	world.advance(29 * testMailTrashDay)
	world.erase.trash(false, ids[0])
	world.advance(16 * testMailTrashDay)
	if wait := world.pass(); wait != 0 {
		t.Fatalf("the next look in %s; %v", wait, world.log.snapshot())
	}
	if rows := world.erase.rowIds(); !slices.Equal(rows, ids[:1]) {
		t.Errorf("%d rows, want the one put back", len(rows))
	}
}

// A consented second device of the member is no admin until the component files it one, which it does once the device
// holds the mailbox's key; until then it erases nothing, and after it does.
func TestMailComponentMakesAConsentedDeviceTheMailboxesAdmin(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Trashed")
	world.erase.trash(true, ids...)
	world.advance(31 * testMailTrashDay)
	first := world.device
	world.device = func() Id {
		world.repos.stateLock.Lock()
		defer world.repos.stateLock.Unlock()
		return world.repos.fixture.device(world.member, first.Bytes())
	}()
	world.repos.rebuild()
	// the mailbox's row lists the device as consented, as the log has it from the entry that admits the device
	rows := world.repos.fixture.rows
	listed, changed := world.repos.state().listConsentedOwnerDevices(rows.Repos)
	if !changed {
		t.Fatal("the mailbox lists the second device already")
	}
	rows.Repos = listed
	world.repos.rebuild()
	world.store = newMailClientFixtureStore(t)
	world.restart()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	look := func() int {
		world.client.passRepoAdmin(run)
		filed := world.repos.filedCount(bridge.SignedType_SIGNED_REPO_ADMIN)
		// the filing's state installed, as the engine's follower does
		world.restart()
		world.pass()
		return filed
	}
	if filed := look(); filed != 0 || world.eraserCount.Load() != 0 || len(world.erase.rowIds()) != 1 {
		t.Fatalf("a device with no key: %d filed, %d shreds", filed, world.eraserCount.Load())
	}
	world.repos.setKeyed(world.device, world.mailboxId, true)
	if filed := look(); filed != 1 || world.eraserCount.Load() != 1 || len(world.erase.rowIds()) != 0 {
		t.Fatalf("a device with the key: %d filed, %d shreds, %d rows; %v", filed, world.eraserCount.Load(), len(world.erase.rowIds()), world.log.snapshot())
	}
	if filed := look(); filed != 1 {
		t.Errorf("%d filed after a second look", filed)
	}
}

// An erasure cut off after its first ERASE is not tried at every wake, goes on after the retry's wait where the device
// stays on, and at the first look of the next start; the message is erased once.
func TestMailComponentGoesOnWithAnErasureCutOff(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		world := newMailTrashTestWorld(t)
		ids := world.erase.ingestMessages("Trashed", "Kept")
		world.setTrash(world.client, true, ids[0])
		world.advance(30 * testMailTrashDay)
		world.erase.eraseStore.failErase = errors.New("cut off between the part's closure and its erase")
		retry := world.client.settings.TrashRetryInterval
		if wait := world.pass(); wait != retry {
			t.Fatalf("restarts %t: cut off, the next look in %s, want %s", restarts, wait, retry)
		}
		if world.pass() != retry || world.eraserCount.Load() != 1 {
			t.Fatalf("restarts %t: a wake tried it again at once: %d shreds", restarts, world.eraserCount.Load())
		}
		if restarts {
			world.restart()
		} else {
			world.advance(retry)
		}
		if wait := world.pass(); wait != 0 || world.eraserCount.Load() != 2 {
			t.Fatalf("restarts %t: the next look in %s after %d shreds; %v", restarts, wait, world.eraserCount.Load(), world.log.snapshot())
		}
		if rows := world.erase.rowIds(); !slices.Equal(rows, ids[1:]) {
			t.Errorf("restarts %t: %d rows", restarts, len(rows))
		}
		testMailTrashErasedOnce(t, world.erase, ids[:1])
		erasures := world.erase.eraseStore.committedErasures()
		if len(erasures) == 0 || !erasures[len(erasures)-1].Complete {
			t.Errorf("restarts %t: the erasure was left open: %d erases", restarts, len(erasures))
		}
	}
}

// An erasure with a part that evs doesn't show is not the mailbox's last: the day's look ends whole, the trash due later
// goes, and the open one is tried again each day until it ends.
func TestMailComponentGoesOnBesideAnErasureWithAPartLeft(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Short", "Later", "Kept")
	path := MailMessagePath(world.erase.month, ids[0])
	store := world.erase.eraseStore.mailVaultTestStore
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	store.withheldPath, store.withheldBelow = path, 100
	world.setTrash(world.client, true, ids[0])
	world.advance(testMailTrashDay)
	world.setTrash(world.client, true, ids[1])

	world.advance(29 * testMailTrashDay)
	if wait := world.pass(); wait != 0 || len(world.erase.rowIds()) != 2 {
		t.Fatalf("day 30: the next look in %s, %d rows; %v", wait, len(world.erase.rowIds()), world.log.snapshot())
	}
	if last := world.events[len(world.events)-1].Erasure; last.State != SidecarErasureRewriting || !last.Unreached.Equal(world.erase.clock.now) {
		t.Errorf("day 30, the event: %+v", last)
	}
	if len(store.openableVersions(path)) == 0 {
		t.Fatal("day 30: nothing was left open")
	}
	world.advance(testMailTrashDay)
	if wait := world.pass(); wait != 0 || !slices.Equal(world.erase.rowIds(), ids[2:]) {
		t.Fatalf("day 31: the next look in %s, %d rows; %v", wait, len(world.erase.rowIds()), world.log.snapshot())
	}
	store.withheldPath, store.withheldBelow = "", 0
	world.advance(testMailTrashDay)
	if wait := world.pass(); wait != 0 || len(store.openableVersions(path)) != 0 {
		t.Fatalf("day 32: the next look in %s, %d versions open; %v", wait, len(store.openableVersions(path)), world.log.snapshot())
	}
	if last := world.events[len(world.events)-1].Erasure; last.State != SidecarErasureDone {
		t.Errorf("day 32, the event: %+v", last)
	}
}

// What Status says of the trash.
func (self *mailTrashTestWorld) told() *MailTrashStatus {
	self.t.Helper()
	status, err := self.client.Status(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return status.Trash
}

// How many lines the log holds with text in them.
func (self *mailTrashTestWorld) logged(text string) int {
	count := 0
	for _, line := range self.log.snapshot() {
		if strings.Contains(line, text) {
			count += 1
		}
	}
	return count
}

// In a format-2 mailbox an erasure whose index file does not read ends short with no time to try again. The next day's
// trash goes all the same, and the person is told of the message left, across a restart too, until its erasure ends.
func TestMailComponentGoesOnBesideAnErasureThatIsNotProven(t *testing.T) {
	index := newMailEraseIndexTestWorld(t)
	world := newMailTrashTestWorldOf(t, index.mailEraseTestWorld)
	world.eraserOf = func(repoId Id, args *MailEraserArgs) *MailEraser {
		eraser, _ := index.format2Eraser(args.SidecarId, args.Journal, nil)
		return eraser
	}
	ids := world.erase.ingestMessages("Not proven", "Later", "Kept")
	index.holdIndexFile()
	index.unproven = true
	world.setTrash(world.client, true, ids[0])
	world.advance(testMailTrashDay)
	world.setTrash(world.client, true, ids[1])

	world.advance(29 * testMailTrashDay)
	if wait := world.pass(); wait != 0 || !slices.Equal(testMailIdsSorted(world.erase.rowIds()...), testMailIdsSorted(ids[1:]...)) || index.completeCount() != 0 {
		t.Fatalf("day 30: the next look in %s, %d rows, %d complete; %v", wait, len(world.erase.rowIds()), index.completeCount(), world.log.snapshot())
	}
	want := &MailTrashStatus{UnerasedCount: 1}
	if told := world.told(); told == nil || *told != *want {
		t.Fatalf("day 30, told: %+v", told)
	}
	world.restart()
	if wait := world.pass(); wait != 0 {
		t.Fatalf("a restart the same day: the next look in %s", wait)
	}
	if told := world.told(); told == nil || *told != *want {
		t.Fatalf("after a restart the same day, told: %+v", told)
	}
	index.unproven = false
	world.advance(testMailTrashDay)
	if wait := world.pass(); wait != 0 || !slices.Equal(world.erase.rowIds(), ids[2:]) {
		t.Fatalf("day 31: the next look in %s, %d rows; %v", wait, len(world.erase.rowIds()), world.log.snapshot())
	}
	if told := world.told(); told != nil || index.completeCount() != 2 {
		t.Errorf("day 31, told: %+v, %d complete", told, index.completeCount())
	}
	if count := world.logged("could not be erased whole"); count != 1 {
		t.Errorf("%d lines of the message left: %v", count, world.log.snapshot())
	}
}

// An erasure set that stays full stops neither the next day's trash nor reads as busy: the person is told how many
// messages are left, until the set has room.
func TestMailComponentGoesOnBesideAFullErasureSet(t *testing.T) {
	index := newMailEraseIndexTestWorld(t)
	world := newMailTrashTestWorldOf(t, index.mailEraseTestWorld)
	world.eraserOf = func(repoId Id, args *MailEraserArgs) *MailEraser {
		eraser, _ := index.format2Eraser(args.SidecarId, args.Journal, nil)
		return eraser
	}
	ids := world.erase.ingestMessages("First", "Later", "Kept")
	index.holdIndexFile()
	index.setFull = true
	world.setTrash(world.client, true, ids[0])
	world.advance(testMailTrashDay)
	world.setTrash(world.client, true, ids[1])

	world.advance(29 * testMailTrashDay)
	for count := 1; count < 6; count += 1 {
		if wait := world.pass(); wait != 0 || index.completeCount() != 0 {
			t.Fatalf("look %d: the next in %s, %d complete; %v", count, wait, index.completeCount(), world.log.snapshot())
		}
		if told := world.told(); told == nil || *told != (MailTrashStatus{UnerasedCount: min(count, 2)}) {
			t.Fatalf("look %d, told: %+v", count, told)
		}
		world.advance(testMailTrashDay)
	}
	if !slices.Equal(world.erase.rowIds(), ids[2:]) {
		t.Fatalf("%d rows stay; %v", len(world.erase.rowIds()), world.log.snapshot())
	}
	index.setFull = false
	if wait := world.pass(); wait != 0 || world.told() != nil || index.completeCount() != 2 {
		t.Fatalf("once the set has room: the next look in %s, told %+v, %d complete", wait, world.told(), index.completeCount())
	}
}

// A change that waits in this device's queue leaves its own month, and a due message of a later one goes. After three
// days of looks the person is told that the trash is not emptied, since when and why, though the app starts again
// before each look, and once the change is delivered it is over.
func TestMailComponentTellsATrashThatStandsStill(t *testing.T) {
	world := newMailTrashTestWorld(t)
	store := &mailTrashQueuedTestStore{mailEraseTestStore: world.erase.eraseStore}
	world.eraserOf = func(repoId Id, args *MailEraserArgs) *MailEraser {
		return newMailEraser(repoId, store, world.erase.repo, args)
	}
	ids := world.erase.ingestMessages("Trashed", "Kept")
	earlier := testMailTrashEarlierMonth(t, world.erase)
	world.setTrash(world.client, true, ids[0])
	world.advance(29 * testMailTrashDay)
	if wait := world.pass(); wait != 0 {
		t.Fatalf("day 29: the next look in %s; %v", wait, world.log.snapshot())
	}
	emptied := world.erase.clock.now
	store.queued = []string{MailFlagPath(earlier, 0)}
	for day := 30; day < 33; day += 1 {
		world.advance(testMailTrashDay)
		world.restart()
		if wait := world.pass(); wait != world.client.settings.TrashRetryInterval || !slices.Equal(world.erase.rowIds(), ids[1:]) {
			t.Fatalf("day %d: the next look in %s, %d rows; %v", day, wait, len(world.erase.rowIds()), world.log.snapshot())
		}
		if told := world.told(); told != nil {
			t.Fatalf("day %d, told: %+v", day, told)
		}
	}
	world.advance(testMailTrashDay)
	world.pass()
	if told := world.told(); told == nil || told.Left != MailTrashLeftQueued || told.SinceTime.UnixMilli() != emptied.UnixMilli() || told.UnerasedCount != 0 {
		t.Fatalf("day 33, told: %+v, want since %s", told, emptied)
	}
	world.advance(world.client.settings.TrashRetryInterval)
	world.pass()
	if count := world.logged("not emptied since"); count != 1 {
		t.Errorf("%d lines of the trash that stands still: %v", count, world.log.snapshot())
	}
	store.queued = nil
	world.advance(world.client.settings.TrashRetryInterval)
	if wait := world.pass(); wait != 0 {
		t.Fatalf("after the delivery: the next look in %s; %v", wait, world.log.snapshot())
	}
	if told := world.told(); told != nil {
		t.Errorf("after the delivery, told: %+v", told)
	}
}

// An open erasure of a month that does not read is left, and the other months' trash goes on beside it.
func TestMailComponentGoesOnBesideAnErasureOfAMonthThatDoesNotRead(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Trashed", "Kept")
	earlier := testMailTrashEarlierMonth(t, world.erase)
	// an erasure of a message of the earlier month, cut off after its first ERASE, whose i/ segment does not parse
	slotId := NewEvsSlotId()
	world.erase.eraseStore.holdSlot(slotId)
	note := mailErasureNote([]mailErasedMessage{{MessageId: NewId(), Month: earlier}}, nil)
	if err := world.erase.eraseStore.Erase(t.Context(), &EvsEraseArgs{ErasureId: NewId(), Keys: []*EvsErasedKey{{SlotId: slotId}}, Note: note}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.erase.eraseStore.Write(t.Context(), []*mailStoreWrite{{Path: MailIndexPath(earlier, 0), Content: []byte{0x0a, 0x7f, 1}}}); err != nil {
		t.Fatal(err)
	}
	world.setTrash(world.client, true, ids[0])
	world.advance(30 * testMailTrashDay)
	if wait := world.pass(); wait != world.client.settings.TrashRetryInterval || !slices.Equal(world.erase.rowIds(), ids[1:]) {
		t.Fatalf("day 30: the next look in %s, %d rows; %v", wait, len(world.erase.rowIds()), world.log.snapshot())
	}
	world.advance(3 * testMailTrashDay)
	world.pass()
	if told := world.told(); told == nil || told.Left != MailTrashLeftUnreadable {
		t.Errorf("day 33, told: %+v; %v", told, world.log.snapshot())
	}
}

// A phone whose clock is ahead is told so at the first look, since only the person can set it, and one that is offline
// not before three days of looks nor as the app starts.
func TestMailComponentTellsAClockAheadAtOnceAndAPhoneOfflineLater(t *testing.T) {
	phone := newMailTrashTestPhone(t)
	phone.ask()
	phone.setAhead(40 * testMailTrashDay)
	phone.pass()
	if told := phone.told(); told == nil || told.Left != MailTrashLeftClock {
		t.Fatalf("the clock ahead, told: %+v; %v", told, phone.log.snapshot())
	}
	phone.setAhead(0)
	phone.restart()
	phone.ask()
	if wait := phone.pass(); wait != 0 {
		t.Fatalf("set right: the next look in %s; %v", wait, phone.log.snapshot())
	}
	if told := phone.told(); told != nil {
		t.Fatalf("set right, told: %+v", told)
	}

	phone.online = false
	for day := range 4 {
		phone.advance(testMailTrashDay)
		phone.start()
		phone.pass()
		if told := phone.told(); told != nil {
			t.Fatalf("offline day %d, as the app starts, told: %+v", day, told)
		}
	}
	phone.advance(phone.client.settings.TrashRetryInterval)
	phone.pass()
	if told := phone.told(); told == nil || told.Left != MailTrashLeftOffline {
		t.Fatalf("offline for days, told: %+v; %v", told, phone.log.snapshot())
	}
	phone.online = true
	phone.ask()
	phone.advance(phone.client.settings.TrashRetryInterval)
	phone.pass()
	if told := phone.told(); told != nil {
		t.Errorf("online again, told: %+v; %v", told, phone.log.snapshot())
	}
}

// An erasure begun while the clock was confirmed is finished though it no longer is, since its messages are half gone;
// nothing else in trash is erased by that clock.
func TestMailComponentFinishesAnErasureWhateverTheClockSays(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Old", "Later")
	world.setTrash(world.client, true, ids[0])
	world.advance(29 * testMailTrashDay)
	world.setTrash(world.client, true, ids[1])
	world.advance(testMailTrashDay)
	world.erase.eraseStore.failErase = errors.New("cut off between the part's closure and its erase")
	retry := world.client.settings.TrashRetryInterval
	if wait := world.pass(); wait != retry {
		t.Fatalf("cut off, the next look in %s, want %s", wait, retry)
	}
	serverTime := world.erase.clock.now
	world.erase.serverTime = func() (time.Time, bool) { return serverTime, true }
	world.advance(40 * testMailTrashDay)
	if wait := world.pass(); wait != retry {
		t.Fatalf("the clock ahead, the next look in %s, want %s; %v", wait, retry, world.log.snapshot())
	}
	testMailTrashErasedOnce(t, world.erase, ids[:1])
	if rows := world.erase.rowIds(); !slices.Equal(rows, ids[1:]) {
		t.Errorf("%d rows, want the one trashed later", len(rows))
	}
}

// A person's phone with a clock they can set, on a plan whose storage is the phone itself, so that no other clock dates
// a push or an ERASE. Its clock's readings carry a monotonic one of their own, as the system's do, which setting the
// clock does not move, and our server's time comes as it does in the app, by the dates of SidecarApi's answers.
type mailTrashTestPhone struct {
	*mailTrashTestWorld
	api       *SidecarApi
	trueTime  time.Time
	monotonic time.Duration
	ahead     time.Duration
	online    bool
}

func newMailTrashTestPhone(t *testing.T) *mailTrashTestPhone {
	t.Helper()
	world := newMailTrashTestWorld(t)
	phone := &mailTrashTestPhone{mailTrashTestWorld: world, trueTime: world.erase.clock.now, monotonic: time.Hour, online: true}
	phone.start()
	return phone
}

// The app started again, with no answer of our server yet.
func (self *mailTrashTestPhone) start() {
	self.t.Helper()
	self.setAhead(self.ahead)
	transport := &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if !self.online {
			return nil, errors.New("offline")
		}
		return syntheticResponse(request, http.StatusOK, "{}", http.Header{"Date": {self.trueTime.UTC().Format(http.TimeFormat)}}), nil
	}}
	api, err := newSidecarApi(validSidecarSettings(), transport, self.erase.clock.Now)
	if err != nil {
		self.t.Fatal(err)
	}
	api.SetByJwt(testByJwt)
	self.api = api
	self.erase.serverTime = api.serverTime
	self.restart()
}

// Sets the phone's clock ahead of the true time, 0 being right.
func (self *mailTrashTestPhone) setAhead(ahead time.Duration) {
	self.t.Helper()
	self.ahead = ahead
	self.erase.clock.now = testClockReading(self.t, self.trueTime.Add(ahead), self.monotonic)
}

func (self *mailTrashTestPhone) advance(by time.Duration) {
	self.t.Helper()
	self.trueTime = self.trueTime.Add(by)
	self.monotonic += by
	self.setAhead(self.ahead)
}

// One request of the app's to our server, which answers where the phone is online.
func (self *mailTrashTestPhone) ask() {
	self.t.Helper()
	if err := self.api.RemoveClient(self.t.Context(), NewId()); (err == nil) != self.online {
		self.t.Fatalf("online %t: %v", self.online, err)
	}
}

// A phone's clock set 40 days ahead, with yesterday's message in Trash, erases nothing: not online, not offline after an
// answer, and not offline since the app started, when the server's time is not known at all. Set right again, the
// message goes on its own day, by the server's answer or by the time since the last one.
func TestMailComponentErasesNoTrashByAClockSetAhead(t *testing.T) {
	for _, item := range []struct {
		name     string
		online   bool
		restarts bool
	}{
		{name: "online", online: true},
		{name: "offline after an answer"},
		{name: "offline since the start", restarts: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			phone := newMailTrashTestPhone(t)
			ids := phone.erase.ingestMessages("Yesterday's", "Kept")
			phone.ask()
			phone.setTrash(phone.client, true, ids[0])
			phone.advance(testMailTrashDay)
			phone.online = item.online
			if item.restarts {
				phone.start()
			}
			retry := phone.client.settings.TrashRetryInterval
			refused := func(step string) {
				t.Helper()
				for range 3 {
					phone.ask()
					if wait := phone.pass(); wait != retry {
						t.Fatalf("%s: the next look in %s, want %s", step, wait, retry)
					}
					phone.advance(retry)
				}
				if rows, kept := phone.erase.rowIds(), phone.client.trashShredTimes(); len(rows) != 2 || len(phone.events) != 0 || len(kept) != 0 {
					t.Fatalf("%s: %d rows, %d events, %d kept times", step, len(rows), len(phone.events), len(kept))
				}
			}
			phone.setAhead(40 * testMailTrashDay)
			refused("40 days ahead")
			phone.setAhead(0)
			if item.restarts {
				refused("set right, the server not heard yet")
				phone.online = true
			}
			for day := 1; day < 30; day += 1 {
				phone.ask()
				if wait := phone.pass(); wait != 0 || len(phone.erase.rowIds()) != 2 || len(phone.events) != 0 {
					t.Fatalf("day %d: the next look in %s, %d rows, %d events; %v", day, wait, len(phone.erase.rowIds()), len(phone.events), phone.log.snapshot())
				}
				phone.advance(testMailTrashDay)
			}
			phone.ask()
			if wait := phone.pass(); wait != 0 || !slices.Equal(phone.erase.rowIds(), ids[1:]) {
				t.Fatalf("day 30: the next look in %s, %d rows; %v", wait, len(phone.erase.rowIds()), phone.log.snapshot())
			}
		})
	}
}

// A flag is dated by our server's time alone where the app has heard it, whatever the phone's clock says. Where it has
// not, by the latest of the phone's clock, the newest push it verified in the mailbox and its last whole shred.
func TestMailFlagClockKnowsWhatIsPast(t *testing.T) {
	const day = testMailTrashDay
	for _, item := range []struct {
		name   string
		online bool
		// the phone's clock from the true time, and the days since the newest push and the last shred, 0 for none
		ahead time.Duration
		push  int
		shred int
		want  time.Duration
	}{
		{name: "online, right", online: true},
		{name: "online, a month behind", online: true, ahead: -30 * day},
		{name: "online, a year ahead", online: true, ahead: 365 * day},
		{name: "offline, right", push: 2, shred: 1},
		{name: "offline, a year ahead", ahead: 365 * day, push: 2, shred: 1, want: 365 * day},
		{name: "offline, a month behind the push", ahead: -30 * day, push: 2, shred: 3, want: -2 * day},
		{name: "offline, a month behind the shred", ahead: -30 * day, push: 3, shred: 2, want: -2 * day},
		{name: "offline, behind and nothing known", ahead: -30 * day, want: -30 * day},
	} {
		t.Run(item.name, func(t *testing.T) {
			phone := newMailTrashTestPhone(t)
			now := phone.trueTime
			before := func(days int) time.Time { return now.Add(-time.Duration(days) * day) }
			if item.push != 0 {
				phone.erase.eraseStore.pushes["a path"] = []*mailEraseTestPush{{time: before(item.push + 1)}, {time: before(item.push)}}
			}
			if item.shred != 0 {
				// by the device's own time the shred was long ago, which says nothing
				kept := mailTrashShredTime{deviceTime: before(90), serverTime: before(item.shred)}
				if err := phone.client.keepTrashShredTimes(map[Id]mailTrashShredTime{phone.mailboxId: kept, NewId(): {serverTime: before(-9)}}); err != nil {
					t.Fatal(err)
				}
			}
			phone.setAhead(item.ahead)
			phone.online = item.online
			phone.start()
			phone.ask()
			// an answer's date holds whole seconds
			if got := phone.client.flagClock(phone.mailboxId).Now().Sub(now); time.Second < (got - item.want).Abs() {
				t.Errorf("the time is %s from the true one, want %s", got, item.want)
			}
		})
	}
}

// A phone whose clock is a month behind, with our server not heard since the app started, trashes a message: it is
// dated by what the phone knows to be past, its newest push or its last shred, and not by the clock, so it is not gone
// at the first look once the clock is right. The shred's time is our server's, so it holds for a phone whose clock was
// as far behind when it shredded.
func TestMailComponentTrashesOfflineAMonthBehind(t *testing.T) {
	for _, known := range []string{"push", "shred", "shred with the clock behind"} {
		t.Run(known, func(t *testing.T) {
			phone := newMailTrashTestPhone(t)
			ids := phone.erase.ingestMessages("Trashed", "Kept")
			phone.advance(40 * testMailTrashDay)
			phone.ask()
			switch known {
			case "push":
				seen := true
				ref := MailMessageRef{Month: phone.erase.month, Id: ids[1]}
				if _, err := phone.client.SetMessageFlags(t.Context(), []MailMessageRef{ref}, &MailInboxFlags{Seen: &seen}); err != nil {
					t.Fatal(err)
				}
			case "shred", "shred with the clock behind":
				if known != "shred" {
					phone.setAhead(-31 * testMailTrashDay)
				}
				if wait := phone.pass(); wait != 0 {
					t.Fatalf("the first look: the next in %s; %v", wait, phone.log.snapshot())
				}
			}
			phone.advance(testMailTrashDay)
			phone.setAhead(-31 * testMailTrashDay)
			phone.online = false
			phone.start()
			phone.setTrash(phone.client, true, ids[0])

			// a day later the clock is right and the server answers: by the clock at the trashing it would be 32 days
			phone.advance(testMailTrashDay)
			phone.setAhead(0)
			phone.online = true
			// dated at day 40, so gone at day 70: 28 days after day 42
			for day := 42; day <= 70; day += 1 {
				phone.start()
				phone.ask()
				wait := phone.pass()
				if rows, want := phone.erase.rowIds(), day < 70; wait != 0 || slices.Contains(rows, ids[0]) != want || !slices.Contains(rows, ids[1]) {
					t.Fatalf("day %d: the next look in %s, %d rows; %v", day, wait, len(rows), phone.log.snapshot())
				}
				phone.advance(testMailTrashDay)
			}
		})
	}
}

// A phone whose clock is a year ahead, with our server not heard, trashes a message: once the clock is right it goes 30
// days after the first look, not in a year and a month. The app starts again before every look, so the date is one it
// kept.
func TestMailComponentTrashesOfflineAYearAhead(t *testing.T) {
	phone := newMailTrashTestPhone(t)
	ids := phone.erase.ingestMessages("Trashed", "Kept")
	phone.setAhead(365 * testMailTrashDay)
	phone.online = false
	phone.start()
	phone.setTrash(phone.client, true, ids[0])
	if wait := phone.pass(); wait != phone.client.settings.TrashRetryInterval || len(phone.erase.rowIds()) != 2 {
		t.Fatalf("offline: the next look in %s, %d rows", wait, len(phone.erase.rowIds()))
	}
	phone.setAhead(0)
	phone.online = true
	phone.advance(testMailTrashDay)
	for day := 1; day <= 31; day += 1 {
		phone.start()
		phone.ask()
		wait := phone.pass()
		if rows, want := phone.erase.rowIds(), day < 31; wait != 0 || slices.Contains(rows, ids[0]) != want || !slices.Contains(rows, ids[1]) {
			t.Fatalf("day %d: the next look in %s, %d rows; %v", day, wait, len(rows), phone.log.snapshot())
		}
		phone.advance(testMailTrashDay)
	}
}

// A computer that holds the network's storage itself, its clock two months slow and our server never heard, trashes a
// message and dates op and push alike. Once its clock is right the message stands 30 days from the first look, though
// both say it stood there for two months, and the app starts again before every look. Until api told who holds the
// storage, the next look comes within seconds and nothing is dated.
func TestMailComponentOnItsOwnStorageBelievesNoSlowClock(t *testing.T) {
	phone := newMailTrashTestPhone(t)
	ids := phone.erase.ingestMessages("Trashed", "Kept")
	phone.setAhead(-60 * testMailTrashDay)
	phone.online = false
	phone.start()
	phone.setTrash(phone.client, true, ids[0])
	phone.advance(testMailTrashDay)
	phone.setAhead(0)
	phone.online = true
	phone.erase.hostedStorage = func() (bool, bool) { return false, false }
	phone.start()
	phone.ask()
	for range 3 {
		if wait := phone.pass(); wait != mailTrashStorageWait || len(phone.erase.rowIds()) != 2 || len(phone.client.trashShredTimes()) != 0 {
			t.Fatalf("not known yet: the next look in %s, %d rows", wait, len(phone.erase.rowIds()))
		}
		phone.advance(mailTrashStorageWait)
	}
	phone.erase.hostedStorage = func() (bool, bool) { return false, true }
	for day := 1; day <= 31; day += 1 {
		phone.start()
		phone.ask()
		wait := phone.pass()
		if rows, want := phone.erase.rowIds(), day < 31; wait != 0 || slices.Contains(rows, ids[0]) != want || !slices.Contains(rows, ids[1]) {
			t.Fatalf("day %d: the next look in %s, %d rows; %v", day, wait, len(rows), phone.log.snapshot())
		}
		phone.advance(testMailTrashDay)
	}
}

// Who holds the mail's storage is known by api's answer for this enrollment since the app started and by the store this
// device reaches, and by nothing kept from an earlier run.
func TestSidecarMailStorageHostedIsApisAnswerSinceTheStart(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	yes, no := true, false
	hosted := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	peer := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	if err := peer.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: http.DefaultTransport, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name   string
		limits *QuotaLimits
		evs    *EvsClient
		hosted bool
		known  bool
	}{
		{name: "no answer", evs: hosted},
		{name: "an answer that says nothing", limits: &QuotaLimits{}, evs: hosted},
		{name: "no store reached", limits: &QuotaLimits{Tier: storageTierTeam}},
		{name: "a Team", limits: &QuotaLimits{Tier: storageTierTeam}, evs: hosted, hosted: true, known: true},
		{name: "a Pro network whose storage stays with us", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &yes}, evs: hosted, hosted: true, known: true},
		{name: "a Pro network's own", limits: &QuotaLimits{Tier: storageTierPro, StorageHosted: &no}, evs: peer, known: true},
		{name: "Community's own", limits: &QuotaLimits{Tier: storageTierCommunity}, evs: peer, known: true},
		{name: "hosted by its plan, reached at a device still", limits: &QuotaLimits{Tier: storageTierTeam}, evs: peer, known: true},
	} {
		sidecar := newTestStorageSidecar(t, instance, NewId())
		if item.limits != nil {
			sidecar.setStorageLimits(item.limits)
		}
		if hosted, known := sidecar.mailStorageHosted(item.evs); hosted != item.hosted || known != item.known {
			t.Errorf("%s: hosted %t, known %t", item.name, hosted, known)
		}
		// the app started again: the kept mode says nothing until api answers
		if hosted, known := newTestStorageSidecar(t, instance, NewId()).mailStorageHosted(item.evs); hosted || known {
			t.Errorf("%s, started again: hosted %t, known %t", item.name, hosted, known)
		}
	}
}

// A mailbox that waits, read-only in a downgrade's grace, is not shredded and no time is kept for it, so its trash goes
// at the first look after it moved.
func TestMailComponentLeavesTheTrashOfAMailboxThatWaits(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Trashed")
	world.setTrash(world.client, true, ids[0])
	world.advance(30 * testMailTrashDay)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	grace := &MailGrace{Kind: StorageGraceKindChosen, End: world.erase.clock.now.Add(testMailTrashDay), Hosted: true}
	binding.Grace = func() *MailGrace { return grace }
	if world.pass(); world.eraserCount.Load() != 0 || len(world.erase.rowIds()) != 1 {
		t.Fatalf("a mailbox that waits: %d shreds", world.eraserCount.Load())
	}
	grace = nil
	if world.pass(); world.eraserCount.Load() != 1 || len(world.erase.rowIds()) != 0 {
		t.Fatalf("after it moved: %d shreds, %d rows", world.eraserCount.Load(), len(world.erase.rowIds()))
	}
}

// The generation's end waits for a shred under way to stop, so nothing is erased once it is over; and a look that comes
// as it ends does nothing.
func TestMailComponentsEndJoinsTheShred(t *testing.T) {
	world := newMailTrashTestWorld(t)
	ids := world.erase.ingestMessages("Trashed")
	world.setTrash(world.client, true, ids[0])
	world.advance(30 * testMailTrashDay)
	reached, release := make(chan struct{}), make(chan struct{})
	world.erase.eraseStore.beforeErase = func() {
		close(reached)
		<-release
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	stop := world.client.startTrash(run)
	testAwait(t, reached, "the shred's first ERASE")
	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Error("the generation ended with its shred under way")
	case <-time.After(20 * time.Millisecond):
	}
	run.wakeTrash()
	run.wakeTrash()
	close(release)
	testAwait(t, stopped, "the shred to stop")
	if count := world.eraserCount.Load(); count != 1 {
		t.Errorf("%d shreds, want the one the end cut off", count)
	}
}

// An app's work policy a test opens and shuts.
type mailTrashTestBoundary struct {
	stateLock sync.Mutex
	paused    bool
}

func (self *mailTrashTestBoundary) allowsItem() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.paused
}

func (self *mailTrashTestBoundary) beginItem() (func(), bool) {
	return func() {}, self.allowsItem()
}

func (self *mailTrashTestBoundary) close() {}

func (self *mailTrashTestBoundary) pause() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.paused = true
}

// An item that can stop anywhere ends as the app pauses, not with other wakes; without an app's policy, and once
// stopped, it follows its caller alone.
func TestSidecarUntilWorkPausesEndsAnItemAtThePause(t *testing.T) {
	boundary := &mailTrashTestBoundary{}
	core := &Sidecar{ctx: t.Context(), wakes: NewMonitorValue(uint64(0)), workBoundary: boundary}
	itemCtx, stop := core.untilWorkPauses(t.Context())
	core.wake()
	if itemCtx.Err() != nil {
		t.Fatal("a wake of an app that runs ended the item")
	}
	boundary.pause()
	core.wake()
	testAwait(t, itemCtx.Done(), "the item to end at the pause")
	stop()

	already, stopAlready := core.untilWorkPauses(t.Context())
	testAwait(t, already.Done(), "an item that began as the app paused")
	stopAlready()

	free, stopFree := (&Sidecar{ctx: t.Context(), wakes: NewMonitorValue(uint64(0))}).untilWorkPauses(t.Context())
	if free.Err() != nil {
		t.Error("a host without an app's policy ended the item")
	}
	stopFree()
	if free.Err() == nil {
		t.Error("stop left the item open")
	}
}

// The person's own copies go with the message: the body an agent just read is let go wherever its month.
func TestMailTrashPurgeLetsAnErasedMessagesKeptReadGo(t *testing.T) {
	world := newMailTrashTestWorld(t)
	erased, kept, elsewhere := NewId(), NewId(), NewId()
	reads := world.client.keptReads
	keys := []mailReadKey{{repoId: world.mailboxId, id: erased}, {repoId: world.mailboxId, id: kept}, {repoId: elsewhere, id: erased}}
	for _, key := range keys {
		load := func(ctx context.Context) (*mailMessageRead, error) {
			return &mailMessageRead{parsed: &MailParsed{}}, nil
		}
		if _, err := reads.read(t.Context(), key, load); err != nil {
			t.Fatal(err)
		}
	}
	purge := &mailTrashPurge{client: world.client}
	if err := purge.PurgeMail(t.Context(), world.mailboxId, []Id{erased}); err != nil {
		t.Fatal(err)
	}
	reads.stateLock.Lock()
	defer reads.stateLock.Unlock()
	if !slices.Equal(reads.keys, keys[1:]) {
		t.Errorf("%d reads kept, want the 2 others", len(reads.keys))
	}
}
