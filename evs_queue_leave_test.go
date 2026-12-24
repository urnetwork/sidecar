//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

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
	placed, kills := 0, map[string]int{"left.apply": 1, "left.applied": 1}
	queue.killAt = func(point string) error {
		if 0 < kills[point] {
			kills[point] -= 1
			return errEvsQueueKilled
		}
		return nil
	}
	take := func() (bool, error) {
		return queue.takeLeft(context.Background(), [32]byte{3}, func(_ context.Context, repo *evsQueueLeftRepo) error {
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
	for range 2 {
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

// A device that uses the store again, before its changes went onto an island, has them delivered there.
func TestEvsQueueStaysForAStoreThatTookTheDeviceBack(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	change := writer.queue(t, "notes.txt", []byte("a line"), 1, nil)
	queue := writer.test.client.writeQueue()
	if err := queue.noteLeft(writer.holder.genesis, func(Id) (string, evsQueueLeftFate) { return "", evsQueueLeftGoes }); err != nil {
		t.Fatal(err)
	}
	taken, err := queue.takeLeft(context.Background(), writer.holder.genesis, func(context.Context, *evsQueueLeftRepo) error {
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
		if records, _, err := queue.leftBehind([32]byte{3}); err != nil || len(records) != waits || writer.test.client.QueueCount() != waits {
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
	_, err := writer.test.client.writeQueue().takeLeft(t.Context(), writer.holder.genesis, func(_ context.Context, repo *evsQueueLeftRepo) error {
		noted = append(noted, *repo)
		return stop
	})
	if !errors.Is(err, stop) || len(noted) != 1 || noted[0].Name != "the trip" || noted[0].RepoId != writer.world.repoId {
		t.Fatalf("change %s is noted as %+v, %v", change, noted, err)
	}
}
