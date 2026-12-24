//go:build !ios_extension

// §15.7's trash shred at the eraser (D-MAIL-5, MAIL-M7-16; mail_erase_trash.go): 30 days counted from the push that put
// a message in trash, whatever its device's clock said and whatever else of the month changed since; a message put
// back stays, up to the read before its own erasure; nothing goes by a clock our server does not confirm; a group's message in a member's trash, a body no key destroys and a
// month that does not read hold back nothing else; and two admins' devices at once erase a message once. The mail
// component's part is mail_component_trash_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Sets or clears a flag of one message, its op clocked by clock, as another device's app does.
func testMailTrashFlag(t *testing.T, store mailStore, clock Clock, month MailYearMonth, messageId Id, kind protocol.MailFlagKind, set bool) {
	t.Helper()
	writer := NewMailFlagWriter(store, NewMailHlc(clock), NewId(), DefaultMailStoreSettings())
	if _, err := writer.Apply(context.Background(), []*MailFlagChange{{Month: month, MessageId: messageId, Kind: kind, Set: set}}); err != nil {
		t.Fatal(err)
	}
}

// Puts messages in trash, or takes them out, at the world's clock.
func (self *mailEraseTestWorld) trash(set bool, messageIds ...Id) {
	self.t.Helper()
	for _, messageId := range messageIds {
		testMailTrashFlag(self.t, self.eraseStore, self.clock, self.month, messageId, protocol.MailFlagKind_MAIL_FLAG_TRASH, set)
	}
}

// The messages a shred's erasures took, by id.
func testMailTrashShredded(shred *MailTrashShred) []Id {
	messageIds := []Id{}
	for _, erasure := range shred.Erasures {
		messageIds = append(messageIds, erasure.MessageIds...)
	}
	slices.SortFunc(messageIds, mailIdCompare)
	return messageIds
}

// messageIds by id.
func testMailIdsSorted(messageIds ...Id) []Id {
	sorted := slices.Clone(messageIds)
	slices.SortFunc(sorted, mailIdCompare)
	return sorted
}

const testMailTrashDay = 24 * time.Hour

// A message in trash for 30 days goes and one there for 29 stays, each from the push that put it there: other flags
// changing in the month put none off, and a device whose clock is 60 days slow has none erased early. One taken out of
// trash stays.
func TestMailShredTrashCountsThirtyDaysFromThePushThatTrashed(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("First", "Second", "Restored", "Slow clock", "Kept")
	first, second, restored, slow, kept := ids[0], ids[1], ids[2], ids[3], ids[4]
	start := world.clock.Now()
	at := func(days int) { world.clock.now = start.Add(time.Duration(days) * testMailTrashDay) }

	world.trash(true, first, restored)
	at(5)
	testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: world.clock.now.Add(-60 * testMailTrashDay)}, world.month, slow, protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
	at(10)
	world.trash(false, restored)
	at(20)
	world.trash(true, second)

	for _, step := range []struct {
		day     int
		erased  []Id
		waiting int
	}{
		{day: 29, waiting: 3},
		{day: 30, erased: []Id{first}, waiting: 2},
		{day: 34, waiting: 2},
		{day: 35, erased: []Id{slow}, waiting: 1},
		{day: 49, waiting: 1},
		{day: 50, erased: []Id{second}},
		{day: 80},
	} {
		at(step.day)
		// the month's flags never rest
		testMailTrashFlag(t, world.eraseStore, world.clock, world.month, kept, protocol.MailFlagKind_MAIL_FLAG_SEEN, step.day%2 == 0)
		shred, err := world.eraser().ShredTrash(ctx)
		if err != nil || !slices.Equal(testMailTrashShredded(shred), testMailIdsSorted(step.erased...)) || shred.Waiting != step.waiting {
			t.Fatalf("day %d: %d erased, %d waiting, %v; want %d and %d", step.day, len(testMailTrashShredded(shred)), shred.Waiting, err, len(step.erased), step.waiting)
		}
		if 0 < len(step.erased) && (shred.Erasures[0].State != MailErasureDone || !slices.Equal(shred.Months, []MailYearMonth{world.month})) {
			t.Fatalf("day %d: %+v", step.day, shred)
		}
	}
	if rows := world.rowIds(); !slices.Equal(testMailIdsSorted(rows...), testMailIdsSorted(restored, kept)) {
		t.Errorf("%d rows left, want the restored and the kept", len(rows))
	}
	for _, messageId := range []Id{first, second, slow} {
		if len(world.eraseStore.openableVersions(MailMessagePath(world.month, messageId))) != 0 {
			t.Error("an erased message's body keeps a key")
		}
	}
}

// A trash whose device's clock runs fast is erased once that clock's 30 days have passed, never earlier.
func TestMailShredTrashOfAFastClockIsOnlyLater(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("Fast clock")
	start := world.clock.Now()
	testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.Add(3 * testMailTrashDay)}, world.month, ids[0], protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
	world.clock.now = start.Add(32 * testMailTrashDay)
	if shred, err := world.eraser().ShredTrash(ctx); err != nil || len(shred.Erasures) != 0 || shred.Waiting != 1 {
		t.Fatalf("day 32: %+v, %v", shred, err)
	}
	world.clock.now = start.Add(33 * testMailTrashDay)
	if shred, err := world.eraser().ShredTrash(ctx); err != nil || !slices.Equal(testMailTrashShredded(shred), ids) {
		t.Fatalf("day 33: %+v, %v", shred, err)
	}
}

// Nothing is erased by a clock our server has not confirmed, or that is more than 10 minutes ahead of the server's; one
// behind it erases what its own 30 days say.
func TestMailShredTrashErasesOnlyByAClockTheServerConfirms(t *testing.T) {
	at := func(offset time.Duration) func(world *mailEraseTestWorld) func() (time.Time, bool) {
		return func(world *mailEraseTestWorld) func() (time.Time, bool) {
			return func() (time.Time, bool) { return world.clock.now.Add(-offset), true }
		}
	}
	for _, item := range []struct {
		name       string
		serverTime func(world *mailEraseTestWorld) func() (time.Time, bool)
		erases     bool
	}{
		{name: "no server", serverTime: func(world *mailEraseTestWorld) func() (time.Time, bool) { return nil }},
		{name: "no answer yet", serverTime: func(world *mailEraseTestWorld) func() (time.Time, bool) {
			return func() (time.Time, bool) { return time.Time{}, false }
		}},
		{name: "40 days ahead", serverTime: at(40 * testMailTrashDay)},
		{name: "past 10 minutes ahead", serverTime: at(10*time.Minute + time.Second)},
		{name: "10 minutes ahead", serverTime: at(10 * time.Minute), erases: true},
		{name: "3 days behind", serverTime: at(-3 * testMailTrashDay), erases: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			world := newMailEraseTestWorld(t)
			ids := world.ingestMessages("Trashed")
			world.trash(true, ids...)
			world.clock.now = world.clock.now.Add(30 * testMailTrashDay)
			world.serverTime = item.serverTime(world)
			shred, err := world.eraser().ShredTrash(context.Background())
			if item.erases {
				if err != nil || !slices.Equal(testMailTrashShredded(shred), ids) {
					t.Fatalf("shred: %+v, %v", shred, err)
				}
				return
			}
			if !errors.Is(err, ErrMailTrashClockUnsure) || shred != nil || !slices.Equal(world.rowIds(), ids) || len(world.events) != 0 {
				t.Fatalf("shred: %+v, %v; %d rows, %d events", shred, err, len(world.rowIds()), len(world.events))
			}
		})
	}
}

// A clock set ahead while a shred is under way erases nothing more, though by that clock every message is past its days.
func TestMailShredTrashStopsWhereItsClockGoesAhead(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Old", "Yesterday's")
	world.trash(true, ids[0])
	world.clock.now = world.clock.now.Add(29 * testMailTrashDay)
	world.trash(true, ids[1])
	world.clock.now = world.clock.now.Add(testMailTrashDay)
	serverTime := world.clock.now
	settings := DefaultMailEraseSettings()
	settings.ShredMessageMaxCount = 1
	eraser := newMailEraser(world.repoId, world.eraseStore, world.repo, &MailEraserArgs{
		SidecarId: NewId(), Authority: world.authority, Clock: world.clock, Settings: settings,
		ServerTime: func() (time.Time, bool) { return serverTime, true },
		Progress:   func(erasure *SidecarErasure) { world.clock.now = serverTime.Add(40 * testMailTrashDay) },
	})
	shred, err := eraser.ShredTrash(context.Background())
	if !errors.Is(err, ErrMailTrashClockUnsure) || !slices.Equal(testMailTrashShredded(shred), ids[:1]) {
		t.Fatalf("shred: %+v, %v", shred, err)
	}
	if !slices.Equal(world.rowIds(), ids[1:]) {
		t.Errorf("%d rows, want yesterday's", len(world.rowIds()))
	}
}

// A message put back while the shred is at the messages before it stays: the flags are read again before each erasure.
func TestMailShredTrashLeavesAMessagePutBackBeforeItsErasure(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := testMailIdsSorted(world.ingestMessages("One", "Two", "Three")...)
	world.trash(true, ids...)
	world.clock.now = world.clock.now.Add(31 * testMailTrashDay)
	settings := DefaultMailEraseSettings()
	settings.ShredMessageMaxCount = 1
	restored := false
	eraser := newMailEraser(world.repoId, world.eraseStore, world.repo, &MailEraserArgs{
		SidecarId: NewId(), Authority: world.authority, Clock: world.clock, ServerTime: world.serverTime, Settings: settings,
		Progress: func(erasure *SidecarErasure) {
			if !restored {
				restored = true
				world.trash(false, ids[1])
			}
		},
	})
	shred, err := eraser.ShredTrash(ctx)
	if err != nil || !slices.Equal(testMailTrashShredded(shred), []Id{ids[0], ids[2]}) {
		t.Fatalf("shred: %d erased, %v", len(testMailTrashShredded(shred)), err)
	}
	if !slices.Equal(world.rowIds(), []Id{ids[1]}) || len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[1]))) == 0 {
		t.Error("the message put back did not stay")
	}
}

// What this repo cannot erase holds back nothing it can: a group's message, whose flag is the member's and whose body
// is the group repo's, stays in the member's trash, and a body whose key is in no slot is passed over. The next shred
// meets both again and still erases what is new.
func TestMailShredTrashDecidesMessageByMessage(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two", "Three", "Slotless", "Later")
	slotless, later := ids[3], ids[4]
	world.eraseStore.slotlessPaths[MailMessagePath(world.month, slotless)] = true
	groupMessageId := NewId()
	world.trash(true, ids[0], ids[1], ids[2], slotless, groupMessageId)
	world.clock.now = world.clock.now.Add(10 * testMailTrashDay)
	world.trash(true, later)

	world.clock.now = world.clock.now.Add(20 * testMailTrashDay)
	shred, err := world.eraser().ShredTrash(ctx)
	if err != nil || !slices.Equal(testMailTrashShredded(shred), testMailIdsSorted(ids[:3]...)) || shred.Elsewhere != 1 || shred.Refused != 1 || shred.Waiting != 1 {
		t.Fatalf("shred: %+v, %d erased, %v", shred, len(testMailTrashShredded(shred)), err)
	}
	world.clock.now = world.clock.now.Add(10 * testMailTrashDay)
	shred, err = world.eraser().ShredTrash(ctx)
	if err != nil || !slices.Equal(testMailTrashShredded(shred), []Id{later}) || shred.Elsewhere != 1 || shred.Refused != 1 {
		t.Fatalf("the next shred: %+v, %v", shred, err)
	}
	if !slices.Equal(world.rowIds(), []Id{slotless}) {
		t.Errorf("%d rows left", len(world.rowIds()))
	}
}

// A month whose flags do not read whole is left, since what follows the fault may take a message out of trash, and the
// months after it are erased all the same. The shred says so.
func TestMailShredTrashPassesOverAMonthThatDoesNotRead(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	earlier := MailYearMonthOf(testMailIngestReceiveMillis - uint64((60 * testMailTrashDay).Milliseconds()))
	if world.month <= earlier {
		t.Fatal("the unreadable month does not come first")
	}
	if _, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: MailFlagPath(earlier, 0), Content: []byte{0x0a, 0x7f, 1}}}); err != nil {
		t.Fatal(err)
	}
	world.trash(true, ids...)
	world.clock.now = world.clock.now.Add(30 * testMailTrashDay)
	shred, err := world.eraser().ShredTrash(ctx)
	if !errors.Is(err, ErrMailSegmentInvalid) || !slices.Equal(testMailTrashShredded(shred), ids) {
		t.Fatalf("shred: %+v, %v", shred, err)
	}
}

// A second admin's device whose own ERASE comes a moment after the first's finds the keys gone, commits nothing and
// ends done, with its erasure of nobody's messages neither reported nor left open.
func TestMailShredTrashSecondAdminsEraseComesTooLate(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two", "Kept")
	world.trash(true, ids[:2]...)
	world.clock.now = world.clock.now.Add(30 * testMailTrashDay)
	first, second := world.eraser(), world.eraser()
	world.eraseStore.beforeErase = func() {
		if shred, err := first.ShredTrash(ctx); err != nil || !slices.Equal(testMailTrashShredded(shred), testMailIdsSorted(ids[:2]...)) {
			t.Errorf("the first device's: %+v, %v", shred, err)
		}
	}
	shred, err := second.ShredTrash(ctx)
	if err != nil || len(shred.Erasures) != 0 || len(shred.Months) != 0 {
		t.Fatalf("the second device's: %+v, %v", shred, err)
	}
	testMailTrashErasedOnce(t, world, ids[:2])
	if !slices.Equal(world.rowIds(), ids[2:]) {
		t.Errorf("%d rows left", len(world.rowIds()))
	}
	if resumed, err := world.eraser().Resume(ctx); err != nil || len(resumed) != 0 {
		t.Errorf("left to resume: %+v, %v", resumed, err)
	}
}

// Each of messageIds is named by one committed ERASE, and no other message by any.
func testMailTrashErasedOnce(t *testing.T, world *mailEraseTestWorld, messageIds []Id) {
	t.Helper()
	named := []Id{}
	for _, erasure := range world.eraseStore.committedErasures() {
		messages, _, _ := parseMailErasureNote(erasure.Note)
		for _, message := range messages {
			named = append(named, message.MessageId)
		}
	}
	if !slices.Equal(testMailIdsSorted(named...), testMailIdsSorted(messageIds...)) {
		t.Errorf("the ERASEs name %d messages, want each of %d once", len(named), len(messageIds))
	}
}

// Two admins' devices shredding at once leave every due message erased, each body's key destroyed by one ERASE, and
// both end without an error.
func TestMailShredTrashOnTwoAdminDevicesAtOnce(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := context.Background()
	subjects := []string{}
	for range 24 {
		subjects = append(subjects, "Message")
	}
	ids := world.ingestMessages(append(subjects, "Kept")...)
	world.trash(true, ids[:24]...)
	world.clock.now = world.clock.now.Add(30 * testMailTrashDay)
	settings := DefaultMailEraseSettings()
	settings.ShredMessageMaxCount = 5
	start := make(chan struct{})
	errs := make([]error, 2)
	wait := sync.WaitGroup{}
	for index := range errs {
		eraser := newMailEraser(world.repoId, world.eraseStore, world.repo, &MailEraserArgs{
			SidecarId: NewId(), Authority: world.authority, Clock: world.clock, ServerTime: world.serverTime, Settings: settings,
		})
		wait.Go(func() {
			<-start
			_, errs[index] = eraser.ShredTrash(ctx)
		})
	}
	close(start)
	wait.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(world.rowIds(), ids[24:]) {
		t.Errorf("%d rows left, want the one kept", len(world.rowIds()))
	}
	destroyed := map[EvsErasedKey]int{}
	for _, messageId := range ids[:24] {
		if len(world.eraseStore.openableVersions(MailMessagePath(world.month, messageId))) != 0 {
			t.Error("a body keeps its key")
		}
	}
	for _, erasure := range world.eraseStore.committedErasures() {
		for _, key := range erasure.Keys {
			destroyed[*key] += 1
		}
	}
	for _, messageId := range ids[:24] {
		for _, slotId := range world.eraseStore.slotIdsOf(MailMessagePath(world.month, messageId)) {
			if destroyed[EvsErasedKey{SlotId: slotId, KeyIndex: mailVaultSlotKeyIndex}] == 0 {
				t.Error("no ERASE names a body's key")
			}
		}
	}
}

// What dates a trash, over evs's own history: a path's content at the newest push of a time or before it, however many
// versions came after, and absent before the first.
func TestMailEraseStoreReadsAPathAsItStoodAtATime(t *testing.T) {
	ctx := t.Context()
	writer := newEvsTestWriter(t)
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	store := &mailEraseEvsStore{mailVaultEvsStore: &mailVaultEvsStore{mailEvsStore: newMailEvsStore(writer.repo, nil, nil)}}
	path := MailFlagPath(MailYearMonthOf(testMailIngestReceiveMillis), 0)
	content := func(version int) []byte { return bytes.Repeat([]byte("op"), version) }
	if _, err := store.ReadPushedBy(ctx, path, writer.test.clock.Now(), 1024); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("a path never pushed: %v", err)
	}
	// 9 versions, a day apart
	times := []time.Time{}
	for version := 1; version <= 9; version += 1 {
		if _, err := writer.write(t, path, content(version)); err != nil {
			t.Fatal(err)
		}
		times = append(times, writer.test.clock.Now())
		writer.test.clock.advance(testMailTrashDay)
	}
	if _, err := store.ReadPushedBy(ctx, path, times[0].Add(-time.Millisecond), 1024); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("before the first push: %v", err)
	}
	for index, pushTime := range times {
		for _, by := range []time.Time{pushTime, pushTime.Add(testMailTrashDay - time.Millisecond)} {
			if got, err := store.ReadPushedBy(ctx, path, by, 1024); err != nil || !bytes.Equal(got, content(index+1)) {
				t.Errorf("version %d at %s: %d bytes, %v", index+1, by.Sub(pushTime), len(got), err)
			}
		}
	}
}
