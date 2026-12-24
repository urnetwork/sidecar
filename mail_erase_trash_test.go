//go:build !ios_extension

// §15.7's trash shred at the eraser (D-MAIL-5, MAIL-M7-16; mail_erase_trash.go): 30 days counted from the push that put
// a message in trash, whatever its device's clock said and whatever else of the month changed since, and from the first
// look that meets it where a clock that ran ahead dated it, kept across a restart; a message put back stays, up to the
// read before its own erasure; nothing goes by a clock our server does not confirm; a group's message in a member's
// trash, a body no key destroys and a month that does not read hold back nothing else; and two admins' devices at once
// erase a message once. The mail component's part is mail_component_trash_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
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

// A trash dated ahead of our server's time counts its 30 days from the first look that meets it, whether the op's own
// time says so, the push that carries it, or both, and by any later edit of the month it goes no sooner. That first
// look's date outlives the eraser, so each day's look is a restarted app's.
func TestMailShredTrashDatedAheadCountsFromItsFirstLook(t *testing.T) {
	for _, item := range []struct {
		name string
		// how far ahead the trashing device's clock dated the op, and the push
		op   time.Duration
		push time.Duration
	}{
		{name: "the op a year", op: 365 * testMailTrashDay},
		{name: "the push a year", push: 365 * testMailTrashDay},
		{name: "both a year", op: 365 * testMailTrashDay, push: 365 * testMailTrashDay},
		{name: "both an hour", op: 25 * time.Hour, push: 25 * time.Hour},
	} {
		for _, edited := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, edited %t", item.name, edited), func(t *testing.T) {
				world := newMailEraseTestWorld(t)
				ctx := t.Context()
				ids := world.ingestMessages("Trashed ahead", "Kept")
				start := world.clock.Now()
				world.eraseStore.pushClock = &mailTestClock{now: start.Add(item.push)}
				testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.Add(item.op)}, world.month, ids[0], protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
				world.eraseStore.pushClock = world.clock
				for day := 1; day <= 31; day += 1 {
					world.clock.now = start.Add(time.Duration(day) * testMailTrashDay)
					shred, err := world.eraser().ShredTrash(ctx)
					if err != nil {
						t.Fatalf("day %d: %v", day, err)
					}
					if day < 31 && (len(shred.Erasures) != 0 || shred.Waiting != 1) || day == 31 && !slices.Equal(testMailTrashShredded(shred), ids[:1]) {
						t.Fatalf("day %d: %d erased, %d waiting", day, len(testMailTrashShredded(shred)), shred.Waiting)
					}
					if edited {
						testMailTrashFlag(t, world.eraseStore, world.clock, world.month, ids[1], protocol.MailFlagKind_MAIL_FLAG_SEEN, day%2 == 0)
					}
				}
				if rows := world.rowIds(); !slices.Equal(rows, ids[1:]) {
					t.Errorf("%d rows left, want the kept", len(rows))
				}
			})
		}
	}
}

// A device that keeps no dates erases nothing a clock ahead dated, at any look. One that starts to keep them counts
// from there.
func TestMailShredTrashDatedAheadWaitsWhereNoDateIsKept(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Trashed ahead")
	start := world.clock.Now()
	testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.AddDate(1, 0, 0)}, world.month, ids[0], protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
	kept := world.trashDates
	look := func(day int, store SidecarStore, erased int) {
		t.Helper()
		world.clock.now = start.Add(time.Duration(day) * testMailTrashDay)
		world.trashDates = store
		if shred, err := world.eraser().ShredTrash(t.Context()); err != nil || len(testMailTrashShredded(shred)) != erased {
			t.Fatalf("day %d: %+v, %v", day, shred, err)
		}
	}
	look(0, nil, 0)
	look(100, nil, 0)
	look(200, kept, 0)
	look(229, kept, 0)
	look(230, kept, 1)
}

// A date is one trashing's: a message put back and trashed again, by a clock ahead both times, counts from the first
// look after the second.
func TestMailShredTrashDatedAheadAgainCountsAgain(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Trashed twice")
	start := world.clock.Now()
	ahead := func(year int, set bool) {
		t.Helper()
		testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.AddDate(year, 0, 0)}, world.month, ids[0], protocol.MailFlagKind_MAIL_FLAG_TRASH, set)
	}
	look := func(day int, erased int) {
		t.Helper()
		world.clock.now = start.Add(time.Duration(day) * testMailTrashDay)
		if shred, err := world.eraser().ShredTrash(t.Context()); err != nil || len(testMailTrashShredded(shred)) != erased {
			t.Fatalf("day %d: %+v, %v", day, shred, err)
		}
	}
	ahead(1, true)
	look(0, 0)
	ahead(2, false)
	look(20, 0)
	ahead(3, true)
	look(25, 0)
	look(30, 0)
	look(54, 0)
	look(55, 1)
}

// Two devices whose clocks differ trash one message: the later date holds, at most the first look that meets it ahead.
func TestMailShredTrashOfTwoClocksTakesTheLaterDate(t *testing.T) {
	const day = testMailTrashDay
	for _, item := range []struct {
		name string
		// what each device's clock says of its trashing
		first  time.Duration
		second time.Duration
		// the first look, and the day the message goes
		look   int
		erased int
	}{
		{name: "both right", first: 0, second: 5 * day, look: 6, erased: 35},
		{name: "one a month behind", first: -30 * day, second: 5 * day, look: 6, erased: 35},
		{name: "one a year ahead", first: 0, second: 365 * day, look: 6, erased: 36},
		{name: "one a year ahead, trashed first", first: 365 * day, second: 5 * day, look: 6, erased: 36},
		{name: "both ahead, by a year and by 3 days", first: 365 * day, second: 8 * day, look: 6, erased: 36},
	} {
		t.Run(item.name, func(t *testing.T) {
			world := newMailEraseTestWorld(t)
			ids := world.ingestMessages("Trashed on two devices")
			start := world.clock.Now()
			trash := func(at time.Duration, clock time.Duration) {
				t.Helper()
				world.clock.now = start.Add(at)
				testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.Add(clock)}, world.month, ids[0], protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
			}
			trash(0, item.first)
			trash(5*day, item.second)
			for now := item.look; now <= item.erased; now += 1 {
				world.clock.now = start.Add(time.Duration(now) * day)
				shred, err := world.eraser().ShredTrash(t.Context())
				if want := now == item.erased; err != nil || (len(testMailTrashShredded(shred)) == 1) != want {
					t.Fatalf("day %d: %+v, %v", now, shred, err)
				}
			}
		})
	}
}

// In a storage of the network's own, where a device's clock dates the op and the push alike, a message goes 30 days
// after the first look that met it and at no earlier one, whatever either says: right, two months slow, or a year ahead.
// Each look is a restarted app's, other flags of the month change all the while, and a message put back stays. In our
// own storage the same slow op and a slow push would go at the first look.
func TestMailShredTrashInTheNetworksOwnStorageCountsFromTheFirstLook(t *testing.T) {
	const day = testMailTrashDay
	for _, item := range []struct {
		name string
		op   time.Duration
		push time.Duration
	}{
		{name: "right"},
		{name: "two months slow", op: -60 * day, push: -60 * day},
		{name: "a slow op", op: -60 * day},
		{name: "a slow push", push: -60 * day},
		{name: "a year ahead", op: 365 * day, push: 365 * day},
		{name: "an hour ahead", op: time.Hour, push: time.Hour},
	} {
		t.Run(item.name, func(t *testing.T) {
			world := newMailEraseTestWorld(t)
			world.hostedStorage = func() (bool, bool) { return false, true }
			ids := world.ingestMessages("Trashed", "Put back", "Kept")
			start := world.clock.Now()
			world.eraseStore.pushClock = &mailTestClock{now: start.Add(item.push)}
			testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.Add(item.op)}, world.month, ids[0], protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
			testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.Add(item.op)}, world.month, ids[1], protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
			world.eraseStore.pushClock = world.clock
			// the first look comes on day 2
			for now := 2; now <= 33; now += 1 {
				world.clock.now = start.Add(time.Duration(now) * day)
				if now == 20 {
					testMailTrashFlag(t, world.eraseStore, &mailTestClock{now: start.AddDate(2, 0, 0)}, world.month, ids[1], protocol.MailFlagKind_MAIL_FLAG_TRASH, false)
				}
				testMailTrashFlag(t, world.eraseStore, world.clock, world.month, ids[2], protocol.MailFlagKind_MAIL_FLAG_SEEN, now%2 == 0)
				shred, err := world.eraser().ShredTrash(t.Context())
				if want := now == 32; err != nil || (len(testMailTrashShredded(shred)) != 0) != want {
					t.Fatalf("day %d: %+v, %v", now, shred, err)
				}
			}
			if rows := world.rowIds(); !slices.Equal(testMailIdsSorted(rows...), testMailIdsSorted(ids[1:]...)) {
				t.Errorf("%d rows left, want the put back and the kept", len(rows))
			}
			if dates := openMailTrashDates(world.trashDates); len(dates.dates) != 0 {
				t.Errorf("%d dates left with nothing in trash", len(dates.dates))
			}
		})
	}
}

// Until it is known who holds the storage nothing is erased and nothing dated, so the answer finds every trash as it
// was: in our own storage what has stood its days goes at once, in the network's own its days begin then.
func TestMailShredTrashWaitsUntilItIsKnownWhoHoldsTheStorage(t *testing.T) {
	for _, hosted := range []bool{true, false} {
		t.Run(fmt.Sprintf("hosted %t", hosted), func(t *testing.T) {
			world := newMailEraseTestWorld(t)
			ids := world.ingestMessages("Trashed", "Kept")
			world.trash(true, ids[0])
			start := world.clock.Now()
			look := func(day int, storage func() (bool, bool)) (*MailTrashShred, error) {
				world.clock.now = start.Add(time.Duration(day) * testMailTrashDay)
				world.hostedStorage = storage
				return world.eraser().ShredTrash(t.Context())
			}
			for name, storage := range map[string]func() (bool, bool){
				"unknown":                           func() (bool, bool) { return false, false },
				"a hosted answer that is not known": func() (bool, bool) { return true, false },
				"none to ask":                       nil,
			} {
				if shred, err := look(40, storage); !errors.Is(err, ErrMailTrashStorageUnsure) || shred != nil || len(world.rowIds()) != 2 || len(world.events) != 0 {
					t.Fatalf("%s: %+v, %v", name, shred, err)
				}
				if dates := openMailTrashDates(world.trashDates); len(dates.dates) != 0 {
					t.Fatalf("%s: %d dates kept", name, len(dates.dates))
				}
			}
			known := func() (bool, bool) { return hosted, true }
			erasedDay := 40
			if !hosted {
				erasedDay = 70
				for _, day := range []int{40, 41, 69} {
					if shred, err := look(day, known); err != nil || len(shred.Erasures) != 0 || shred.Waiting != 1 {
						t.Fatalf("day %d: %+v, %v", day, shred, err)
					}
				}
			}
			if shred, err := look(erasedDay, known); err != nil || !slices.Equal(testMailTrashShredded(shred), ids[:1]) {
				t.Fatalf("day %d: %+v, %v", erasedDay, shred, err)
			}
		})
	}
}

// The storage moves with a message in trash. From ours to the network's own, its days count from the first look there,
// though our servers dated it before. From the network's own to ours, the date the device kept there holds.
func TestMailShredTrashOfAStorageThatMovedIsNeverEarly(t *testing.T) {
	for _, item := range []struct {
		name   string
		hosted bool
		erased int
	}{
		{name: "to the network's own", hosted: true, erased: 59},
		{name: "to ours", erased: 31},
	} {
		t.Run(item.name, func(t *testing.T) {
			world := newMailEraseTestWorld(t)
			ids := world.ingestMessages("Trashed", "Kept")
			start := world.clock.Now()
			world.trash(true, ids[0])
			for day := 1; day <= item.erased; day += 1 {
				world.clock.now = start.Add(time.Duration(day) * testMailTrashDay)
				hosted := item.hosted == (day < 29)
				world.hostedStorage = func() (bool, bool) { return hosted, true }
				shred, err := world.eraser().ShredTrash(t.Context())
				if want := day == item.erased; err != nil || (len(testMailTrashShredded(shred)) == 1) != want {
					t.Fatalf("day %d: %+v, %v", day, shred, err)
				}
			}
		})
	}
}

// Nothing is erased where our server has not said the time, or by a device whose own clock is more than 10 minutes
// ahead of it. What is 30 days old, the server's time says, on a device whose clock is behind it too.
func TestMailShredTrashErasesOnlyByAClockTheServerConfirms(t *testing.T) {
	const month = 30 * testMailTrashDay
	for _, item := range []struct {
		name string
		// the time since the trashing by our server's clock and by the device's
		server  time.Duration
		device  time.Duration
		unknown bool
		erases  bool
		refused bool
	}{
		{name: "no answer yet", server: month, device: month, unknown: true, refused: true},
		{name: "40 days ahead", server: testMailTrashDay, device: 41 * testMailTrashDay, refused: true},
		{name: "past 10 minutes ahead", server: month, device: month + 10*time.Minute + time.Second, refused: true},
		{name: "10 minutes ahead", server: month, device: month + 10*time.Minute, erases: true},
		{name: "10 minutes ahead, a minute early", server: month - time.Minute, device: month + 9*time.Minute},
		{name: "3 days behind", server: month, device: month - 3*testMailTrashDay, erases: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			world := newMailEraseTestWorld(t)
			ids := world.ingestMessages("Trashed")
			world.trash(true, ids...)
			start := world.clock.now
			world.clock.now = start.Add(item.device)
			world.serverTime = func() (time.Time, bool) { return start.Add(item.server), !item.unknown }
			shred, err := world.eraser().ShredTrash(context.Background())
			if item.refused {
				if !errors.Is(err, ErrMailTrashClockUnsure) || shred != nil || !slices.Equal(world.rowIds(), ids) || len(world.events) != 0 {
					t.Fatalf("shred: %+v, %v; %d rows, %d events", shred, err, len(world.rowIds()), len(world.events))
				}
				return
			}
			if want := map[bool][]Id{true: ids, false: {}}[item.erases]; err != nil || !slices.Equal(testMailTrashShredded(shred), want) {
				t.Fatalf("shred: %+v, %v", shred, err)
			}
		})
	}
	world := newMailEraseTestWorld(t)
	world.trash(true, world.ingestMessages("Trashed")...)
	world.clock.now = world.clock.now.Add(month)
	world.serverTime = nil
	if shred, err := world.eraser().ShredTrash(context.Background()); !errors.Is(err, ErrMailTrashClockUnsure) || shred != nil {
		t.Fatalf("no server: %+v, %v", shred, err)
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
		ServerTime: func() (time.Time, bool) { return serverTime, true }, HostedStorage: world.hostedStorage,
		Progress: func(erasure *SidecarErasure) { world.clock.now = serverTime.Add(40 * testMailTrashDay) },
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
		SidecarId: NewId(), Authority: world.authority, Clock: world.clock, ServerTime: world.serverTime, HostedStorage: world.hostedStorage,
		Settings: settings,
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

// The erase store as another device's holder keeps it, with changes of this device waiting in its queue.
type mailTrashQueuedTestStore struct {
	*mailEraseTestStore
	queued []string
}

func (self *mailTrashQueuedTestStore) readAtHolder(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	return self.Read(ctx, path, maxByteCount)
}

func (self *mailTrashQueuedTestStore) writeAtHolder(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	return self.Write(ctx, writes)
}

func (self *mailTrashQueuedTestStore) listAtHolder(ctx context.Context, directory string) ([]string, error) {
	return self.List(ctx, directory)
}

func (self *mailTrashQueuedTestStore) queuedPaths(ctx context.Context, directory string) ([]string, error) {
	paths := []string{}
	for _, path := range self.queued {
		if strings.HasPrefix(path, directory+"/") {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// A message put back while the holder was away waits in this device's queue, in a new segment where the newest was
// full, which the holder's own listing does not show. Nothing of its month goes until the queue is delivered, and then
// it stays.
func TestMailShredTrashWaitsForAPutBackInTheQueue(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Put back", "Trashed")
	world.trash(true, ids...)
	world.clock.now = world.clock.now.Add(31 * testMailTrashDay)
	store := &mailTrashQueuedTestStore{mailEraseTestStore: world.eraseStore, queued: []string{MailFlagPath(world.month, 1)}}
	eraser := world.eraser()
	eraser.store = store
	if shred, err := eraser.ShredTrash(t.Context()); !errors.Is(err, ErrMailStoreQueued) || len(shred.Erasures) != 0 || len(world.rowIds()) != 2 {
		t.Fatalf("with a change waiting: %+v, %v", shred, err)
	}
	store.queued = nil
	world.trash(false, ids[0])
	if shred, err := eraser.ShredTrash(t.Context()); err != nil || !slices.Equal(testMailTrashShredded(shred), ids[1:]) || !slices.Equal(world.rowIds(), ids[:1]) {
		t.Fatalf("after its delivery: %+v, %v", shred, err)
	}
}

// A month 60 days before the world's own, with a message in trash that is not in the repo: the shred goes through it
// first.
func testMailTrashEarlierMonth(t *testing.T, world *mailEraseTestWorld) MailYearMonth {
	t.Helper()
	earlier := MailYearMonthOf(testMailIngestReceiveMillis - uint64((60 * testMailTrashDay).Milliseconds()))
	if world.month <= earlier {
		t.Fatal("the earlier month does not come first")
	}
	testMailTrashFlag(t, world.eraseStore, world.clock, earlier, NewId(), protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
	return earlier
}

// A month with a change in this device's queue is left, and the months after it are erased all the same, since the
// change may never be delivered. The shred says so.
func TestMailShredTrashPassesOverAMonthWithAChangeInTheQueue(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Trashed", "Kept")
	earlier := testMailTrashEarlierMonth(t, world)
	world.trash(true, ids[0])
	world.clock.now = world.clock.now.Add(30 * testMailTrashDay)
	eraser := world.eraser()
	eraser.store = &mailTrashQueuedTestStore{mailEraseTestStore: world.eraseStore, queued: []string{MailFlagPath(earlier, 0)}}
	shred, err := eraser.ShredTrash(t.Context())
	if !errors.Is(err, ErrMailStoreQueued) || !slices.Equal(testMailTrashShredded(shred), ids[:1]) || !slices.Equal(world.rowIds(), ids[1:]) {
		t.Fatalf("shred: %+v, %v, %d rows", shred, err, len(world.rowIds()))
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

// An erasure with a part that evs doesn't show stays open and holds up no other: the next message goes in the same shred
// and one due later in a later one, and the first ends once evs shows its history whole.
func TestMailShredTrashGoesOnBesideAPartLeft(t *testing.T) {
	world := newMailEraseTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("Short", "Whole", "Later")
	slices.SortFunc(ids[:2], mailIdCompare)
	short, whole, later := ids[0], ids[1], ids[2]
	path := MailMessagePath(world.month, short)
	store := world.eraseStore.mailVaultTestStore
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	store.withheldPath, store.withheldBelow = path, 100
	world.trash(true, short, whole)
	world.clock.now = world.clock.now.Add(testMailTrashDay)
	world.trash(true, later)

	world.clock.now = world.clock.now.Add(29 * testMailTrashDay)
	eraser := world.eraser()
	settings := *eraser.settings
	settings.ShredMessageMaxCount = 1
	eraser.settings = &settings
	shred, err := eraser.ShredTrash(ctx)
	if err != nil || len(shred.Erasures) != 2 || !slices.Equal(testMailTrashShredded(shred), testMailIdsSorted(short, whole)) || shred.Waiting != 1 {
		t.Fatalf("shred: %+v, %v", shred, err)
	}
	if left := shred.Erasures[0]; left.State != MailErasureRewriting || !left.Unreached.Equal(world.clock.now) || shred.Erasures[1].State != MailErasureDone {
		t.Fatalf("the erasures: %+v and %+v", left, shred.Erasures[1])
	}
	if !slices.Equal(world.rowIds(), []Id{later}) {
		t.Errorf("%d rows left", len(world.rowIds()))
	}

	world.clock.now = world.clock.now.Add(testMailTrashDay)
	shred, err = world.eraser().ShredTrash(ctx)
	if err != nil || !slices.Equal(testMailTrashShredded(shred), []Id{later}) || shred.Erasures[0].State != MailErasureDone {
		t.Fatalf("the next shred: %+v, %v", shred, err)
	}
	store.withheldPath, store.withheldBelow = "", 0
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || len(store.openableVersions(path)) != 0 {
		t.Fatalf("the resume with the history whole: %+v, %d open, %v", resumed, len(store.openableVersions(path)), err)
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
			SidecarId: NewId(), Authority: world.authority, Clock: world.clock, ServerTime: world.serverTime, HostedStorage: world.hostedStorage,
			Settings: settings,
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
// versions came after, and none before the first. Pushes that a clock ahead dated between the others are passed over,
// so what they hide stands at the next push with a time of its own; a run of them too long to pass over says so.
func TestMailEraseStoreReadsAPathAsItStoodAtATime(t *testing.T) {
	const day = testMailTrashDay
	aheadRun := []time.Duration{0, 1 * day}
	for range 3 * mailPushedAheadMaxCount {
		aheadRun = append(aheadRun, 400*day)
	}
	aheadRun = append(aheadRun, 2*day, 3*day)
	for _, item := range []struct {
		name string
		// each version's push, from the first
		pushes []time.Duration
		cut    bool
	}{
		{name: "a day apart", pushes: []time.Duration{0, 1 * day, 2 * day, 3 * day, 4 * day, 5 * day, 6 * day, 7 * day, 8 * day}},
		{name: "one version", pushes: []time.Duration{0}},
		{name: "ahead at the end", pushes: []time.Duration{0, 1 * day, 2 * day, 400 * day}},
		{name: "ahead between", pushes: []time.Duration{0, 1 * day, 400 * day, 401 * day, 2 * day, 3 * day, 400 * day, 4 * day, 5 * day}},
		{name: "ahead at first", pushes: []time.Duration{400 * day, 1 * day, 2 * day, 3 * day}},
		{name: "ahead throughout", pushes: []time.Duration{400 * day, 401 * day, 402 * day}},
		{name: "a long run ahead", pushes: aheadRun, cut: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			ctx := t.Context()
			writer := newEvsTestWriter(t)
			writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
			store := &mailEraseEvsStore{mailVaultEvsStore: &mailVaultEvsStore{mailEvsStore: newMailEvsStore(writer.repo, nil, nil)}}
			path := MailFlagPath(MailYearMonthOf(testMailIngestReceiveMillis), 0)
			content := func(version int) []byte { return bytes.Repeat([]byte("op"), version) }
			start := writer.test.clock.Now()
			present := start.Add(100 * day)
			if _, err := store.ReadPushedBy(ctx, path, start, present, 1024); !errors.Is(err, ErrEvsPathAbsent) {
				t.Fatalf("a path never pushed: %v", err)
			}
			for index, at := range item.pushes {
				writer.test.clock.advance(start.Add(at).Sub(writer.test.clock.Now()))
				if _, err := writer.write(t, path, content(index+1)); err != nil {
					t.Fatal(err)
				}
			}
			newest, pushTime, err := store.ReadNewest(ctx, path, 1024)
			if last := len(item.pushes) - 1; err != nil || !bytes.Equal(newest, content(last+1)) || !pushTime.Equal(start.Add(item.pushes[last])) {
				t.Fatalf("the newest: %d bytes pushed at %s, %v", len(newest), pushTime.Sub(start), err)
			}
			cut := false
			for _, by := range []time.Duration{-time.Millisecond, 0, day - time.Millisecond, day, 2 * day, 3*day - time.Millisecond, 3 * day, 5 * day, 99 * day} {
				want := 0
				for index, at := range item.pushes {
					if at <= by {
						want = index + 1
					}
				}
				got, err := store.ReadPushedBy(ctx, path, start.Add(by), present, 1024)
				if err != nil {
					t.Fatalf("by %s: %v", by, err)
				}
				cut = cut || got.Cut
				if got.Cut && len(got.Content) <= len(content(want)) {
					// it may answer an older version, never a newer one
					continue
				}
				if got.Stood != (0 < want) || !bytes.Equal(got.Content, content(want)) {
					t.Errorf("by %s: %d bytes, stood %t, want version %d", by, len(got.Content), got.Stood, want)
				}
			}
			if cut != item.cut {
				t.Errorf("a run cut: %t, want %t", cut, item.cut)
			}
		})
	}
}
