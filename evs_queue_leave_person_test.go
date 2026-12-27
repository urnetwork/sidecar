//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The queue of a device its store left beside what the person writes on the island meanwhile: theirs is the newer,
// and no change of the queue goes over it or is lost by it.

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A device its network's store left, and the island it goes on with, whose one repo is the test world's.
type evsQueueTestIsland struct {
	*evsQueueTestWriter
	left  [32]byte
	own   [32]byte
	count int
}

// The device with its store's holder away, nothing waiting yet.
func newEvsQueueTestIsland(t *testing.T) *evsQueueTestIsland {
	t.Helper()
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	return &evsQueueTestIsland{evsQueueTestWriter: writer, left: writer.holder.genesis, own: [32]byte{3}}
}

// One more change that waits for the store that will leave, nil content for a removal.
func (self *evsQueueTestIsland) waits(t *testing.T, path string, content []byte) Id {
	t.Helper()
	self.count += 1
	return self.queue(t, path, content, self.count, nil)
}

// The store with genesis leaves the device.
func (self *evsQueueTestIsland) leave(t *testing.T, genesis [32]byte) {
	t.Helper()
	if err := self.test.client.writeQueue().noteLeft(genesis, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
}

// The device started again, its own island its store.
func (self *evsQueueTestIsland) start(t *testing.T) {
	t.Helper()
	self.restart(t)
	endpoint := StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: self.server}, PeerAuthenticated: true}
	if err := self.test.client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
}

// One pass of what goes onto the island, stopped as point is met for the nth time, 0 for no stop.
func (self *evsQueueTestIsland) take(t *testing.T, point string, nth int) {
	t.Helper()
	queue, met := self.test.client.writeQueue(), 0
	queue.killAt = func(at string) error {
		if at == point {
			if met += 1; met == nth {
				return errEvsQueueKilled
			}
		}
		return nil
	}
	defer func() { queue.killAt = nil }()
	taken, err := queue.takeLeft(t.Context(), self.own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
		repo.IslandRepoId = self.world.repoId
		return nil
	})
	if nth != 0 && (taken || !errors.Is(err, errEvsQueueKilled)) || nth == 0 && (!taken || err != nil) {
		t.Fatalf("a pass to be stopped at %q, time %d, leaves the queue taken %t, %v", point, nth, taken, err)
	}
}

// Requires stays, in the order made, and nothing else, to be left over, and the status to count them so.
func (self *evsQueueTestIsland) requireStays(t *testing.T, stays ...Id) {
	t.Helper()
	records, _, err := self.test.client.writeQueue().leftBehind(self.own, true)
	if err != nil {
		t.Fatal(err)
	}
	left := map[Id]bool{}
	for _, record := range records {
		left[record.QueueId] = true
	}
	for _, change := range stays {
		if !left[change] {
			t.Errorf("change %s does not stay: %+v", change, self.entry(t, change))
		}
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if self.test.client.fillQueueStatus(state); len(records) != len(stays) || state.Queued != 0 || state.Left != len(stays) {
		t.Errorf("%d changes stay, not %d; the status counts %d on their way and %d left", len(records), len(stays), state.Queued, state.Left)
	}
}

// What the person writes on the island may read as an older change does, a box unticked again, say. It is hers all the
// same: the changes made before it, and those that would come after, go over it no more than over any other.
func TestEvsQueueTakesNoWriteOfThePersonsForItsOwnOnTheIsland(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	device.waits(t, "list.txt", []byte("[x] bread"))
	stays := []Id{device.waits(t, "list.txt", []byte("[ ] bread")), device.waits(t, "list.txt", []byte("[x] bread"))}
	device.leave(t, device.left)
	device.start(t)
	device.take(t, "left.apply", 2)
	device.requireRead(t, "list.txt", []byte("[x] bread"))
	device.start(t)
	device.commit(t, "list.txt", []byte("[ ] bread"))
	device.take(t, "", 0)
	device.requireRead(t, "list.txt", []byte("[ ] bread"))
	device.requireStays(t, stays...)
}

// A stop between a removal the queue made on the island and its note of it is the queue's own: the change of the path that
// comes after the removal still comes.
func TestEvsQueueComesPastARemovalAStopCutShortOnTheIsland(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	for _, content := range [][]byte{[]byte("at first"), nil, []byte("made again")} {
		device.waits(t, "again.txt", content)
	}
	device.leave(t, device.left)
	device.start(t)
	device.take(t, "left.pushed", 2)
	device.start(t)
	device.take(t, "", 0)
	device.requireRead(t, "again.txt", []byte("made again"))
	device.requireStays(t)
}

// A directory of the person's stands on the island where an older change wrote a file: the file stays, and the change
// after it, of another path, comes.
func TestEvsQueueKeepsAFileWhereThePersonMadeADirectory(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	stays := device.waits(t, "trip", []byte("a file"))
	device.waits(t, "draft.txt", []byte("a draft"))
	device.leave(t, device.left)
	device.start(t)
	device.commit(t, "trip/plan.txt", []byte("the person's own"))
	device.take(t, "", 0)
	device.requireRead(t, "trip/plan.txt", []byte("the person's own"))
	device.requireRead(t, "draft.txt", []byte("a draft"))
	device.requireStays(t, stays)
}

// An older change that the island takes at no try, a file below a path where the person keeps a file since, stays with what
// it holds. It does not end refused, which would drop the text.
func TestEvsQueueKeepsAChangeTheIslandTakesAtNoTry(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	stays := device.waits(t, "trip/plan.txt", []byte("the older plan"))
	device.waits(t, "draft.txt", []byte("a draft"))
	device.leave(t, device.left)
	device.start(t)
	device.commit(t, "trip", []byte("the person's own"))
	device.take(t, "", 0)
	device.requireRead(t, "trip", []byte("the person's own"))
	device.requireRead(t, "draft.txt", []byte("a draft"))
	device.requireStays(t, stays)
	records, _, err := device.test.client.writeQueue().leftBehind(device.own, true)
	if err != nil || len(records) != 1 {
		t.Fatalf("%d changes are left over, %v", len(records), err)
	}
	record := records[0]
	if err := device.test.client.writeQueue().checkContent(record.RepoId, record.QueueId, record.Writes[0].Content); err != nil {
		t.Errorf("what the change that stays holds does not read: %v", err)
	}
}

// The island becomes the network's store, which another device holds, and this device writes away from it: what the queue
// brought there once is no base of that write, for the person has written the file on the island since.
func TestEvsQueueBasesNoWriteOnWhatItBroughtOntoTheIslandOnce(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	device.waits(t, "notes.txt", []byte("the older line"))
	device.leave(t, device.left)
	device.start(t)
	device.take(t, "", 0)
	device.commit(t, "notes.txt", []byte("the person's line"))

	device.holder.genesis = device.own
	device.holder.comeBack()
	device.hold(t)
	device.holder.goAway()
	change := device.queue(t, "notes.txt", []byte("a line made away"), 1, nil)
	device.holder.comeBack()
	device.deliverAll(t, 4, true)
	device.requireCommitted(t, change)
	device.requireRead(t, "notes.txt", []byte("a line made away"))
}

// The store left takes the device back when some of its changes had gone onto the island and later ones had not. It never
// had the ones that went, so each later one is held to what those were held to, and is judged there by that alone.
func TestEvsQueueDeliversWhatFollowedAChangeTheIslandTook(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	base := uint64(7)
	device.waits(t, "notes.txt", []byte("the first"))
	device.waits(t, "notes.txt", []byte("the second"))
	device.count += 1
	device.queue(t, "based.txt", []byte("the first"), device.count, func(args *EvsWriteArgs) { args.IfBaseVersion = &base })
	notes := device.waits(t, "notes.txt", []byte("the third"))
	based := device.waits(t, "based.txt", []byte("the second"))
	device.leave(t, device.left)
	device.start(t)
	device.take(t, "left.apply", 4)
	device.start(t)
	records, _, err := device.test.client.writeQueue().leftBehind(device.own, false)
	if err != nil || len(records) != 2 || records[0].QueueId != notes || records[1].QueueId != based {
		t.Fatalf("%d changes still wait, %v", len(records), err)
	}
	if write := records[0].Writes[0]; write.After != nil || write.IfVersion != nil || write.IfBaseVersion != nil {
		t.Errorf("the change of a file this device never read is held to %+v", write)
	}
	if write := records[1].Writes[0]; write.After != nil || write.IfVersion != nil || write.IfBaseVersion == nil || *write.IfBaseVersion != base {
		t.Errorf("the change after one made on version %d is held to %+v", base, write)
	}

	// the world's repo stands in for the store left's, which holds no version 7 of the second file
	device.hold(t)
	device.holder.comeBack()
	device.deliverAll(t, 4, false)
	device.requireCommitted(t, notes)
	device.requireRead(t, "notes.txt", []byte("the third"))
	if entry := device.entry(t, based); entry.State != EvsQueueConflict || entry.Code == EvsQueueCodeBase {
		t.Errorf("the change after one made on version %d ended %s %s", base, entry.State, entry.Code)
	}
}

// The device with a file the store holds, that a person made a directory of while the store was away. The store left, the
// island took the removal, and a stop kept the later file from it. Answers the later change and the file's version.
func newEvsQueueTestIslandOfATrip(t *testing.T) (*evsQueueTestIsland, Id, uint64) {
	t.Helper()
	device := newEvsQueueTestIsland(t)
	device.holder.comeBack()
	base := device.commit(t, "trip", []byte("a file")).PathVersion
	device.holder.goAway()
	device.count += 1
	device.queue(t, "trip", nil, device.count, func(args *EvsWriteArgs) { args.IfBaseVersion = &base })
	plan := device.waits(t, "trip/plan.txt", []byte("the plan"))
	device.leave(t, device.left)
	device.start(t)
	device.take(t, "left.apply", 2)
	device.start(t)
	return device, plan, base
}

// A store that takes the device back never had the removal that went onto the island, and takes no file below one: the file
// goes first, then what the person wrote below it lands, wherever a stop cuts the two apart.
func TestEvsQueueMakesADirectoryOfAFileTheStoreLeftStillHolds(t *testing.T) {
	for _, stop := range []string{"", "clear.sent", "clear.pushed"} {
		device, plan, _ := newEvsQueueTestIslandOfATrip(t)
		// the world's repo stands in for the store left's
		device.requireRead(t, "trip", []byte("a file"))
		device.hold(t)
		device.holder.comeBack()
		if stop != "" {
			device.test.client.writeQueue().killAt = func(point string) error {
				if point == stop {
					return errEvsQueueKilled
				}
				return nil
			}
			if err := device.test.client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueKilled) {
				t.Fatalf("a round to be stopped at %s ended %v", stop, err)
			}
			device.restart(t)
		}
		device.deliverAll(t, 4, false)
		device.requireCommitted(t, plan)
		device.requireRead(t, "trip/plan.txt", []byte("the plan"))
	}
}

// What another device wrote into the file since the person took it away is newer than the removal: it stays, and what the
// person wrote below it ends as a conflict, which keeps its text.
func TestEvsQueueRemovesNoNewerFileInTheStoreLeft(t *testing.T) {
	device, plan, base := newEvsQueueTestIslandOfATrip(t)
	if newer := device.commit(t, "trip", []byte("another device's")).PathVersion; newer <= base {
		t.Fatalf("version %d follows %d", newer, base)
	}
	device.hold(t)
	device.holder.comeBack()
	device.deliverAll(t, 4, false)
	if entry := device.entry(t, plan); entry.State != EvsQueueConflict {
		t.Errorf("the change below a file another device changed ended %s %s", entry.State, entry.Code)
	}
	device.requireRead(t, "trip", []byte("another device's"))
}

// A file the person made in a directory's place needs the directory gone there too, with what she took out of it.
func TestEvsQueueMakesAFileOfADirectoryTheStoreLeftStillHolds(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	device.waits(t, "trip/plan.txt", nil)
	device.waits(t, "trip", nil)
	trip := device.waits(t, "trip", []byte("a file"))
	device.leave(t, device.left)
	device.start(t)
	device.take(t, "left.apply", 3)
	device.start(t)
	// the world's repo stands in for the store left's
	device.commit(t, "trip/plan.txt", []byte("the plan"))
	device.hold(t)
	device.holder.comeBack()
	device.deliverAll(t, 4, false)
	device.requireCommitted(t, trip)
	device.requireRead(t, "trip", []byte("a file"))
}

// A removal made after a change that stays, stays with it, of the file or of the directory it is in: should the store left
// take the device back, it would get the older text with nothing to remove it again, and a file the person deleted would
// come back. A removal that follows no such change has nothing left to do.
func TestEvsQueueKeepsARemovalMadeAfterAChangeThatStays(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	stays := []Id{
		device.waits(t, "notes.txt", []byte("the older line")), device.waits(t, "notes.txt", nil),
		device.waits(t, "trip/plan.txt", []byte("the older plan")), device.waits(t, "trip", nil),
	}
	done := device.waits(t, "hers.txt", nil)
	device.leave(t, device.left)
	device.start(t)
	for _, path := range []string{"notes.txt", "trip/plan.txt", "hers.txt"} {
		device.commit(t, path, []byte("the person's own"))
	}
	device.take(t, "", 0)
	for _, path := range []string{"notes.txt", "trip/plan.txt", "hers.txt"} {
		device.requireRead(t, path, []byte("the person's own"))
	}
	device.requireStays(t, stays...)
	if entry := device.entry(t, done); entry.State != EvsQueueCommitted {
		t.Errorf("a removal of what the island holds as the person wrote it ended %s %s", entry.State, entry.Code)
	}
}

// A change stays for what the person wrote on one island. The store left takes the device back, is away again before the
// change lands there, and leaves once more: the island the device goes to now holds nothing of the person's, so the change
// goes onto it as every other does.
func TestEvsQueueBringsOntoTheNextIslandWhatStayedForTheLast(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	stays := device.waits(t, "notes.txt", []byte("the older line"))
	device.leave(t, device.left)
	device.start(t)
	device.commit(t, "notes.txt", []byte("the person's own"))
	device.take(t, "", 0)
	device.requireStays(t, stays)

	device.hold(t)
	for range 2 {
		// again after a stop
		device.leave(t, device.left)
	}
	device.start(t)
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if device.test.client.fillQueueStatus(state); state.Queued != 1 || state.Left != 0 {
		t.Errorf("once the store left again %d changes are on their way and %d stay", state.Queued, state.Left)
	}
}

// A second store leaves the device before everything made for the first came onto the island, and more waits for it as well.
// The island the device goes to now takes the changes of both, what stayed for the person's on the island before among
// them, the first store's first.
func TestEvsQueueBringsTheChangesOfTwoStoresOntoTheNextIsland(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	stayed := device.waits(t, "notes.txt", []byte("the older line"))
	first := device.waits(t, "draft.txt", []byte("a draft for the first"))
	device.leave(t, device.left)
	device.start(t)
	device.commit(t, "notes.txt", []byte("the person's own"))
	device.take(t, "left.apply", 2)

	joined := [32]byte{5}
	device.holder.genesis = joined
	device.hold(t)
	second := device.waits(t, "plan.txt", []byte("a plan for the second"))
	for range 2 {
		// again after a stop
		device.leave(t, joined)
	}
	device.own = [32]byte{6}
	device.start(t)
	queue := device.test.client.writeQueue()
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil || left == nil || len(left.Repos) != 2 {
		t.Fatalf("the note is %+v, %v", left, err)
	}
	for i, genesis := range [][32]byte{device.left, joined} {
		if repo := left.Repos[i]; left.genesisOf(repo) != genesis || repo.Name != "notes" || repo.Begun || repo.Made {
			t.Errorf("the repo of store %d is noted as %+v", i, repo)
		}
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if device.test.client.fillQueueStatus(state); state.Queued != 3 || state.Left != 0 {
		t.Errorf("%d changes are on their way and %d stay", state.Queued, state.Left)
	}
	device.take(t, "", 0)
	for _, change := range []Id{first, second} {
		if entry := device.entry(t, change); entry.State != EvsQueueCommitted {
			t.Errorf("change %s ended %+v", change, entry)
		}
	}
	device.requireRead(t, "draft.txt", []byte("a draft for the first"))
	device.requireRead(t, "plan.txt", []byte("a plan for the second"))
	// the one world stands in for both islands, so the person's line is on this one too
	device.requireStays(t, stayed)
}

// The island's store refuses an older change for good at every try, a file more than its directory takes, say. The change
// stays with its text once it has had its tries, counted across a restart, and what waits behind it comes: it held back
// every later change of its repo without end. The tries that the store left gives it, should it take the device back, are
// its own.
func TestEvsQueueKeepsAChangeTheIslandsStoreRefusesEachTime(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	stays := device.waits(t, "trip/plan.txt", []byte("the older plan"))
	comes := device.waits(t, "draft.txt", []byte("a draft"))
	device.leave(t, device.left)
	const tries = 3
	refused := &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL}}
	for try := range tries {
		device.start(t)
		device.test.client.settings.QueueFailureCount = tries
		func() {
			device.server.stateLock.Lock()
			defer device.server.stateLock.Unlock()
			device.server.pushRefusals = append(device.server.pushRefusals, refused)
		}()
		if try == tries-1 {
			break
		}
		taken, err := device.test.client.writeQueue().takeLeft(t.Context(), device.own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			repo.IslandRepoId = device.world.repoId
			return nil
		})
		if taken || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL) {
			t.Fatalf("try %d leaves the queue taken %t, %v", try, taken, err)
		}
		if records, _, err := device.test.client.writeQueue().leftBehind(device.own, true); err != nil || len(records) != 0 {
			t.Fatalf("after try %d %d changes stay, %v", try, len(records), err)
		}
	}
	device.take(t, "", 0)
	if entry := device.entry(t, comes); entry.State != EvsQueueCommitted {
		t.Errorf("the change behind the one refused ended %+v", entry)
	}
	device.requireRead(t, "draft.txt", []byte("a draft"))
	device.requireStays(t, stays)
	records, _, err := device.test.client.writeQueue().leftBehind(device.own, true)
	if err != nil || len(records) != 1 {
		t.Fatalf("%d changes are left over, %v", len(records), err)
	}
	record := records[0]
	if record.Failures != 0 || record.IslandFailures != 0 {
		t.Errorf("the store left would count %d failures of the island's, and the next island %d", record.Failures, record.IslandFailures)
	}
	if err := device.test.client.writeQueue().checkContent(record.RepoId, record.QueueId, record.Writes[0].Content); err != nil {
		t.Errorf("what the change that stays holds does not read: %v", err)
	}
}

// The store left failed a change as often as a change is tried, with a push of it unanswered, so it waits still. The
// island's store refuses it once, as a race with what the person writes does: that is the first of its own tries, and the
// next brings the change.
func TestEvsQueueCountsTheIslandsRefusalsApart(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	change := device.waits(t, "trip/plan.txt", []byte("the plan"))
	record := device.waitingRecord(t, change)
	record.Failures = device.test.client.settings.QueueFailureCount
	if err := device.test.client.writeQueue().keep(record); err != nil {
		t.Fatal(err)
	}
	device.leave(t, device.left)
	device.start(t)
	func() {
		device.server.stateLock.Lock()
		defer device.server.stateLock.Unlock()
		device.server.pushRefusals = append(device.server.pushRefusals, &evsTestRefusal{
			status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL},
		})
	}()
	taken, err := device.test.client.writeQueue().takeLeft(t.Context(), device.own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
		repo.IslandRepoId = device.world.repoId
		return nil
	})
	if taken || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL) {
		t.Fatalf("one refusal leaves the queue taken %t, %v", taken, err)
	}
	device.take(t, "", 0)
	device.requireStays(t)
	device.requireRead(t, "trip/plan.txt", []byte("the plan"))
}

// A full store refuses nothing for good: a change waits for room on the island past any count of tries, and none stays.
func TestEvsQueueWaitsForRoomOnTheIsland(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	change := device.waits(t, "draft.txt", []byte("a draft"))
	device.leave(t, device.left)
	device.start(t)
	device.test.client.settings.QueueFailureCount = 2
	for try := range 4 {
		device.refuseForRoom("store_disk", 1)
		taken, err := device.test.client.writeQueue().takeLeft(t.Context(), device.own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			repo.IslandRepoId = device.world.repoId
			return nil
		})
		if taken || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
			t.Fatalf("try %d leaves the queue taken %t, %v", try, taken, err)
		}
	}
	device.take(t, "", 0)
	if entry := device.entry(t, change); entry.State != EvsQueueCommitted {
		t.Errorf("once there is room the change ended %+v", entry)
	}
	device.requireRead(t, "draft.txt", []byte("a draft"))
	device.requireStays(t)
}
