//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The changes that a device the store left still holds queued, on their way onto its own island, and how they are
// counted.

import (
	"context"
	"errors"
	"testing"
)

// What a device holds waiting for the store that left it becomes the first content of its own island: each path's last
// content under a new repo, a removal of what the island never held done, each change once across a kill between its
// push and its end. A change for another store waits as before.
func TestEvsQueueGoesOntoTheIslandOfALeftDevice(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, other := writer.holder.genesis, [32]byte{2}
	writer.holder.goAway()
	changes := []Id{
		writer.queue(t, "notes.txt", []byte("the first line"), 1, nil),
		writer.queue(t, "notes.txt", []byte("the first line and a second"), 2, nil),
		writer.queue(t, "draft.txt", []byte("a draft"), 3, nil),
		writer.queue(t, "draft.txt", nil, 4, nil),
		writer.queue(t, "never here.txt", nil, 5, nil),
	}
	writer.holder.genesis = other
	writer.hold(t)
	waits := writer.queue(t, "elsewhere.txt", []byte("for another store"), 6, nil)

	client := writer.test.client
	queue := client.writeQueue()
	for range 2 {
		// noted twice, as after a stop before the store in use changed
		if err := queue.noteLeft(left, func(repoId Id) (string, evsQueueLeftFate) {
			if repoId != writer.world.repoId {
				return "", evsQueueLeftStays
			}
			return "notes", evsQueueLeftGoes
		}); err != nil {
			t.Fatal(err)
		}
	}
	own := StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: writer.server}, PeerAuthenticated: true}
	if err := client.SetStoreEndpoint(own); err != nil {
		t.Fatal(err)
	}
	placed, kills := 0, map[string]int{"left.apply": 1, "left.pushed": 1, "left.applied": 1}
	queue.killAt = func(point string) error {
		if 0 < kills[point] {
			kills[point] -= 1
			return errEvsQueueKilled
		}
		return nil
	}
	take := func() (bool, error) {
		return queue.takeLeft(context.Background(), [32]byte{3}, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			placed += 1
			if repo.RepoId != writer.world.repoId || repo.Name != "notes" || repo.IslandRepoId == repo.RepoId || repo.IslandRepoId == (Id{}) {
				t.Errorf("the island's repo is made as %+v", repo)
			}
			// the world's one repo stands in for the island's
			if unnamed := (&evsQueueLeftRepo{RepoId: repo.RepoId}); repo.islandName() != "notes" ||
				unnamed.islandName() != "changes of "+repo.RepoId.String()[:8] {
				t.Fatalf("on the island it is called %q, and without a name %q", repo.islandName(), unnamed.islandName())
			}
			repo.IslandRepoId = writer.world.repoId
			return nil
		})
	}
	for range 3 {
		if taken, err := take(); taken || !errors.Is(err, errEvsQueueKilled) {
			t.Fatalf("a kill left the queue taken %t, %v", taken, err)
		}
	}
	for range 2 {
		if taken, err := take(); err != nil || !taken {
			t.Fatalf("the queue is taken %t, %v", taken, err)
		}
	}
	if placed != 1 {
		t.Errorf("the island's repo was made %d times", placed)
	}
	for _, change := range changes {
		if entry := writer.entry(t, change); entry.State != EvsQueueCommitted {
			t.Errorf("change %s ended %+v", change, entry)
		}
	}
	if entry := writer.entry(t, waits); entry.State != EvsQueueWaiting {
		t.Errorf("another store's change is %+v", entry)
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 1 {
		t.Errorf("the queue still waits with %+v, %v", status, err)
	}
	writer.requireRead(t, "notes.txt", []byte("the first line and a second"))
	for _, path := range []string{"draft.txt", "never here.txt", "elsewhere.txt"} {
		if content, _, err := writer.read(t, path); err == nil {
			t.Errorf("%s stands on the island with %q", path, content)
		}
	}
}

// No repo of the island was deleted there.
func evsQueueTestNoneGone(Id) bool {
	return false
}

// The storage status counts each change where it is: on its way onto the island, or left over, which is what `ur storage
// left` lists. A repo the person deleted on the island while its changes still came is made there no second time, and what
// had not come is left over, under the name it had.
func TestEvsQueueCountsWhatIsOnItsWayApartFromWhatStays(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, own := writer.holder.genesis, [32]byte{3}
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	writer.queue(t, "draft.txt", []byte("a draft"), 2, nil)
	counted := func(when string, going int, stays int) {
		t.Helper()
		client := writer.test.client
		// the island by either name: its own, and the network's store's, which its person gave it in place
		for _, state := range []*SidecarStorageState{{Mode: string(StorageModeIsland)}, {Mode: string(StorageModeNetwork), HolderThis: true, takesLeft: true}} {
			client.fillQueueStatus(state)
			if state.Queued != going || state.Left != stays {
				t.Errorf("%s the status of a store named %s counts %d on their way and %d left, not %d and %d", when, state.Mode, state.Queued, state.Left, going, stays)
			}
		}
		if records, _, err := client.writeQueue().leftBehind(own, true); err != nil || len(records) != stays {
			t.Errorf("%s %d changes are listed, not %d, %v", when, len(records), stays, err)
		}
	}
	if err := writer.test.client.writeQueue().noteLeft(left, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	counted("as the store left", 2, 0)
	writer.holder.genesis = own
	writer.restart(t)
	counted("after a restart", 2, 0)

	islandRepoId := Id{}
	stop := errors.New("the test's stop")
	take := func(gone func(Id) bool) (bool, error) {
		return writer.test.client.writeQueue().takeLeft(t.Context(), own, gone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			islandRepoId = repo.IslandRepoId
			return stop
		})
	}
	if taken, err := take(evsQueueTestNoneGone); taken || !errors.Is(err, stop) {
		t.Fatalf("a repo that is not made leaves the queue taken %t, %v", taken, err)
	}
	counted("once a repo could not be made", 2, 0)
	made := islandRepoId
	islandRepoId = Id{}
	for range 2 {
		if taken, err := take(func(repoId Id) bool { return repoId == made }); err != nil || !taken || islandRepoId != (Id{}) {
			t.Fatalf("a deleted repo leaves the queue taken %t, %v, and is made as %s", taken, err, islandRepoId)
		}
	}
	counted("once the person deleted the repo", 0, 2)
	if _, names, err := writer.test.client.writeQueue().leftBehind(own, true); err != nil || names[writer.world.repoId.String()] != "notes" {
		t.Errorf("the changes left are named %v, %v", names, err)
	}
	writer.restart(t)
	counted("after one more restart", 0, 2)
}

// A change on its way onto the island that an import of an older export sets aside goes there no more: it is left over.
func TestEvsQueueCountsAChangeAnImportSetAsideAsLeft(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left := writer.holder.genesis
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	client := writer.test.client
	queue := client.writeQueue()
	if err := queue.noteLeft(left, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	if _, waited, err := queue.asideOf(writer.world.repoId, NewId(), left[:]); err != nil || waited != 1 {
		t.Fatalf("the import sets %d changes aside, %v", waited, err)
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if client.fillQueueStatus(state); state.Queued != 0 || state.Left != 1 {
		t.Errorf("the status counts %d on their way and %d left", state.Queued, state.Left)
	}
}

// A device that came to another network's store holds what waits for the one it left all the same: the storage status
// counts it as left over and `ur storage left` lists it, what was still on its way onto the island among it, and only what
// that network's store will take counts as queued.
func TestEvsQueueOnAnotherNetworksStoreCountsWhatWaitsForTheOneLeft(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, joined := writer.holder.genesis, [32]byte{5}
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	writer.queue(t, "draft.txt", []byte("a draft"), 2, nil)
	queue := func() *evsQueue { return writer.test.client.writeQueue() }
	if err := queue().noteLeft(left, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	writer.holder.genesis = joined
	writer.hold(t)
	counted := func(when string, queued int, stays int) {
		t.Helper()
		client := writer.test.client
		config := client.args.Config
		client.args.Config = func() GkmAuthView { return &ConfigState{genesisChain: joined} }
		defer func() { client.args.Config = config }()
		state := &SidecarStorageState{Mode: string(StorageModeNetwork)}
		if client.fillQueueStatus(state); state.Queued != queued || state.Left != stays {
			t.Errorf("%s the status counts %d queued and %d left, not %d and %d", when, state.Queued, state.Left, queued, stays)
		}
		if status, err := client.QueueStatus(); err != nil || status.Count != queued || (status.Text == "") != (queued == 0) {
			t.Errorf("%s the sync status says %+v, not %d waiting: %v", when, status, queued, err)
		}
		if records, names, err := queue().leftBehind(joined, false); err != nil || len(records) != stays || names[writer.world.repoId.String()] != "notes" {
			t.Errorf("%s %d changes are listed, not %d, of the repos %v, %v", when, len(records), stays, names, err)
		}
	}
	counted("at the network's store", 0, 2)
	change := writer.queue(t, "elsewhere.txt", []byte("for the network's store"), 3, nil)
	counted("with a change of its own", 1, 2)
	writer.restart(t)
	counted("after a restart", 1, 2)
	if _, waited, err := queue().asideOf(writer.world.repoId, NewId(), left[:]); err != nil || waited != 2 {
		t.Fatalf("the import sets %d changes aside, %v", waited, err)
	}
	counted("once an import set them aside", 1, 2)
	writer.holder.comeBack()
	// the two left over stay in the queue, so it does not empty as deliverAll has it
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, change)
	counted("once its own is delivered", 0, 2)
}

// A change for a store that this device left is counted between the two reads the sync status takes: none waits for the
// holder, never fewer than none.
func TestEvsQueueStatusCountsNeverBelowNone(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	queue := client.writeQueue()
	if status, err := client.QueueStatus(); err != nil || status.Count != 0 {
		t.Fatalf("an empty queue: %+v, %v", status, err)
	}
	client.args.Config = func() GkmAuthView {
		// asked between the two reads
		waiting := queue.waitingCount.Add(1)
		queue.waitingBySource.Store(&map[[32]byte]int{{9}: int(waiting)})
		return &ConfigState{genesisChain: [32]byte{5}}
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 0 || status.Text != "" {
		t.Errorf("the sync status says %+v: %v", status, err)
	}
}

// A device that a second store left with nothing waiting for it goes to one more island: what still waits for the first
// store has its repo made anew there, since the one made is on the island it had before, and a repo nothing waits for any
// more is not made.
func TestEvsQueueOfADeviceASecondStoreLeftMakesItsReposAnew(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	queue := writer.test.client.writeQueue()
	goes := func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }
	if err := queue.noteLeft(writer.holder.genesis, goes); err != nil {
		t.Fatal(err)
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	note := func() *evsQueueLeft {
		t.Helper()
		left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
		if err != nil || left == nil {
			t.Fatalf("the note is %+v, %v", left, err)
		}
		return left
	}
	first := note()
	first.Repos[0].Made, first.Repos[0].GitDone = true, true
	first.Repos = append(first.Repos, &evsQueueLeftRepo{RepoId: evsTestId("a repo all of whose changes came"), Name: "done", IslandRepoId: NewId(), Made: true})
	if err := evsCacheWriteJson(store, evsQueueLeftName, first); err != nil {
		t.Fatal(err)
	}
	if err := queue.noteLeft([32]byte{5}, goes); err != nil {
		t.Fatal(err)
	}
	second := note()
	if len(second.Repos) != 1 || second.GenesisSha256 != first.GenesisSha256 {
		t.Fatalf("the second island is to have %d repos, for the store %x", len(second.Repos), second.GenesisSha256[:2])
	}
	if repo := second.Repos[0]; repo.RepoId != writer.world.repoId || repo.Name != "notes" || repo.Made || repo.GitDone || repo.IslandRepoId == first.Repos[0].IslandRepoId {
		t.Errorf("the second island's repo is noted as %+v", repo)
	}
	if going := queue.goingCount.Load(); going != 1 {
		t.Errorf("%d changes are on their way", going)
	}
}

// What the person writes or deletes on the island while older changes still come is newer than each of them: a change
// whose path they went past stays, is listed as left over and comes at no later pass, and a removal of what they wrote
// there since removes nothing. The other changes come, a path the queue removed itself among them.
func TestEvsQueueGoesOverNoNewerChangeOnTheIsland(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, own := writer.holder.genesis, [32]byte{3}
	writer.holder.goAway()
	count := 0
	queue := func(path string, content []byte) Id {
		count += 1
		return writer.queue(t, path, content, count, nil)
	}
	for _, path := range []string{"notes.txt", "gone.txt", "draft.txt", "again.txt"} {
		queue(path, []byte(path+" at first"))
	}
	queue("again.txt", nil)
	const before = 5
	stays := []Id{queue("notes.txt", []byte("the older second")), queue("gone.txt", []byte("the older second"))}
	comes := []Id{queue("draft.txt", []byte("the second")), queue("again.txt", []byte("the second")), queue("hers.txt", nil)}
	if err := writer.test.client.writeQueue().noteLeft(left, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	ownEndpoint := func() {
		endpoint := StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: writer.server}, PeerAuthenticated: true}
		if err := writer.test.client.SetStoreEndpoint(endpoint); err != nil {
			t.Fatal(err)
		}
	}
	take := func() (bool, error) {
		return writer.test.client.writeQueue().takeLeft(t.Context(), own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			// the world's one repo stands in for the island's
			repo.IslandRepoId = writer.world.repoId
			return nil
		})
	}
	ownEndpoint()
	applied := 0
	writer.test.client.writeQueue().killAt = func(point string) error {
		if point == "left.apply" {
			if applied += 1; before < applied {
				return errEvsQueueKilled
			}
		}
		return nil
	}
	if taken, err := take(); taken || !errors.Is(err, errEvsQueueKilled) {
		t.Fatalf("a stop left the queue taken %t, %v", taken, err)
	}
	writer.restart(t)
	ownEndpoint()
	writer.commit(t, "notes.txt", []byte("the person's own"))
	writer.commit(t, "gone.txt", nil)
	writer.commit(t, "hers.txt", []byte("the person's own"))
	for range 2 {
		if taken, err := take(); err != nil || !taken {
			t.Fatalf("the queue is taken %t, %v", taken, err)
		}
	}
	writer.requireRead(t, "notes.txt", []byte("the person's own"))
	writer.requireRead(t, "hers.txt", []byte("the person's own"))
	writer.requireRead(t, "draft.txt", []byte("the second"))
	writer.requireRead(t, "again.txt", []byte("the second"))
	if content, _, err := writer.read(t, "gone.txt"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("what the person deleted reads %q, %v", content, err)
	}
	for _, change := range comes {
		if entry := writer.entry(t, change); entry.State != EvsQueueCommitted {
			t.Errorf("change %s ended %+v", change, entry)
		}
	}
	records, _, err := writer.test.client.writeQueue().leftBehind(own, true)
	if err != nil || len(records) != len(stays) || records[0].QueueId != stays[0] || records[1].QueueId != stays[1] {
		t.Errorf("%d changes are left over, %v", len(records), err)
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	if writer.test.client.fillQueueStatus(state); state.Queued != 0 || state.Left != len(stays) {
		t.Errorf("the status counts %d on their way and %d left", state.Queued, state.Left)
	}
}

// A repo that cannot be made or written yet keeps no other's changes back.
func TestEvsQueueBringsTheOthersPastARepoThatCannotCome(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left, own := writer.holder.genesis, [32]byte{3}
	writer.holder.goAway()
	change := writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	client := writer.test.client
	queue := client.writeQueue()
	if err := queue.noteLeft(left, func(Id) (string, evsQueueLeftFate) { return "notes", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	note, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil {
		t.Fatal(err)
	}
	stuckId := NewId()
	note.Repos = append([]*evsQueueLeftRepo{{RepoId: stuckId, Name: "stuck", IslandRepoId: NewId()}}, note.Repos...)
	if err := evsCacheWriteJson(store, evsQueueLeftName, note); err != nil {
		t.Fatal(err)
	}
	endpoint := StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: writer.server}, PeerAuthenticated: true}
	if err := client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("the test's stop")
	placed := map[Id]int{}
	for _, stuck := range []error{stop, stop, nil} {
		taken, err := queue.takeLeft(t.Context(), own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			placed[repo.RepoId] += 1
			if repo.RepoId == stuckId {
				return stuck
			}
			// the world's one repo stands in for the island's
			repo.IslandRepoId = writer.world.repoId
			return nil
		})
		if !errors.Is(err, stuck) || taken != (stuck == nil) {
			t.Fatalf("with %v at one repo the queue is taken %t, %v", stuck, taken, err)
		}
		if entry := writer.entry(t, change); entry.State != EvsQueueCommitted {
			t.Errorf("with %v at one repo the other's change is %+v", stuck, entry)
		}
	}
	if placed[stuckId] != 3 || placed[writer.world.repoId] != 1 {
		t.Errorf("the repos were made %v times", placed)
	}
	writer.requireRead(t, "notes.txt", []byte("a line"))
}

// A device that uses the store again, before its changes went onto an island, has them delivered there.
func TestEvsQueueStaysForAStoreThatTookTheDeviceBack(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	change := writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	queue := writer.test.client.writeQueue()
	if err := queue.noteLeft(writer.holder.genesis, func(Id) (string, evsQueueLeftFate) { return "", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	taken, err := queue.takeLeft(context.Background(), writer.holder.genesis, evsQueueTestNoneGone, func(context.Context, *evsQueueLeftRepo) error {
		t.Error("a repo was made in the store the changes are for")
		return nil
	})
	if err != nil || !taken {
		t.Fatalf("the queue is taken %t, %v", taken, err)
	}
	writer.holder.comeBack()
	writer.deliverAll(t, 4, false)
	writer.requireCommitted(t, change)
	writer.requireRead(t, "notes.txt", []byte("a line"))
}

// A change of the list a device keeps of what it listens on ends as the store leaves: the device writes its own again in
// the store it uses. A change of another repo the network makes stays, and is listed.
func TestEvsQueueEndsTheListenersListOfALeftDevice(t *testing.T) {
	for fate, waits := range map[evsQueueLeftFate]int{evsQueueLeftEnds: 0, evsQueueLeftStays: 1} {
		writer := newEvsQueueTestWriter(t)
		writer.holder.goAway()
		change := writer.queue(t, ListenersFilePath(writer.world.signer.sidecarId), []byte("a list"), 1, nil)
		queue := writer.test.client.writeQueue()
		for range 2 {
			// again after a stop
			if err := queue.noteLeft(writer.holder.genesis, func(Id) (string, evsQueueLeftFate) { return "", fate }); err != nil {
				t.Fatal(err)
			}
		}
		if records, _, err := queue.leftBehind([32]byte{3}, true); err != nil || len(records) != waits || writer.test.client.QueueCount() != waits {
			t.Errorf("fate %d leaves %d changes listed and %d waiting, %v", fate, len(records), writer.test.client.QueueCount(), err)
		}
		if state := writer.entry(t, change).State; (state == EvsQueueWaiting) != (waits == 1) {
			t.Errorf("fate %d leaves the change %s", fate, state)
		}
	}
}

// A device that was off as the store left it starts with no evs client and reads no head: what it holds is noted from the
// queue as it is kept, under the name its repo had when the change was made, and goes onto the island once a client
// stands.
func TestEvsQueueOfADeviceThatWasOffIsNotedWithNoClient(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	left := writer.holder.genesis
	writer.test.client.args.QueueRepoName = func(repoId Id) string {
		if repoId != writer.world.repoId {
			t.Errorf("a change of repo %s asks for the name of %s", writer.world.repoId, repoId)
		}
		return "the trip"
	}
	writer.holder.goAway()
	change := writer.queue(t, "notes.txt", []byte("made on the way"), 1, nil)

	args := writer.test.client.args
	kept := evsQueueKept(args.Store, writer.test.client.clock, writer.test.client.log, writer.test.client.settings)
	if err := kept.noteLeft(left, func(Id) (string, evsQueueLeftFate) { return "", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}

	writer.holder.genesis = [32]byte{3}
	writer.restart(t)
	stop := errors.New("the test's stop")
	var noted []evsQueueLeftRepo
	_, err := writer.test.client.writeQueue().takeLeft(t.Context(), writer.holder.genesis, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
		noted = append(noted, *repo)
		return stop
	})
	if !errors.Is(err, stop) || len(noted) != 1 || noted[0].Name != "the trip" || noted[0].RepoId != writer.world.repoId {
		t.Fatalf("change %s is noted as %+v, %v", change, noted, err)
	}
}
