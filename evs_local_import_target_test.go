//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Somebody's commit on top of main as evs has it, pushed as a client of the import's own device would push it.
func (self *evsTestPublisher) pushOnTop(name string, sync *evsTestSync, files map[string]string) EvsGitOid {
	self.t.Helper()
	ctx := context.Background()
	refId, err := self.writer.repo.resolveRefId(ctx, []byte(name), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	state, err := sync.Ref(ctx, refId)
	if err != nil || state.Tip == nil {
		self.t.Fatalf("%s stands at %+v, %v", name, state, err)
	}
	store := self.mount.history.store
	if _, held := store.objects[*state.Tip]; !held {
		// it came by git, and a commit on it is made from its objects
		for _, line := range strings.Split(strings.TrimSpace(evsTestGit(self.t, self.mount.repo.BareDir, "rev-list", "--objects", state.Tip.String())), "\n") {
			oid, _, _ := strings.Cut(line, " ")
			kind := strings.TrimSpace(evsTestGit(self.t, self.mount.repo.BareDir, "cat-file", "-t", oid))
			if _, err := store.WriteGitObject(kind, []byte(evsTestGit(self.t, self.mount.repo.BareDir, "cat-file", kind, oid))); err != nil {
				self.t.Fatal(err)
			}
		}
	}
	next := self.commit(files, *state.Tip)
	self.mount.sync()
	if _, err := EvsLocalPublish(ctx, &EvsLocalPublishArgs{
		Mount: self.mount.repo, Repo: self.writer.repo, RefName: []byte(name), Old: state.Tip, New: &next, BaseVersion: state.Version,
		BaseChain: state.Chain, State: sync,
	}); err != nil {
		self.t.Fatal(err)
	}
	if err := sync.Replay(ctx, refId); err != nil {
		self.t.Fatal(err)
	}
	return next
}

// Has the import stop after its count-th push, as a kill would, until the returned call.
func evsTestStopImportAfter(t *testing.T, count int) func() {
	t.Helper()
	sent := 0
	evsImportKillHook = func(point string) error {
		if point != "step_sent" {
			return nil
		}
		if sent += 1; sent == count {
			return errors.New("killed")
		}
		return nil
	}
	resume := func() { evsImportKillHook = nil }
	t.Cleanup(resume)
	return resume
}

// What somebody pushed to a shared target while its import was cut off stays there. Past the source's tip the import is
// done, and short of it the rest is refused.
func TestEvsLocalImportTakesNobodysPushOffItsTarget(t *testing.T) {
	for _, c := range []struct {
		pushes int
		whole  bool
	}{{pushes: 1}, {pushes: 3, whole: true}} {
		publisher, sync := newEvsTestImporter(t)
		dir := publisher.sourceRepository(publisher.foreignLine(40, "lib.c", nil))
		resume := evsTestStopImportAfter(t, c.pushes)
		if _, err := publisher.writer.repo.Import(t.Context(), &EvsImportArgs{Dir: dir}); err == nil {
			t.Fatalf("the import went on past push %d", c.pushes)
		}
		resume()
		pushed := publisher.pushOnTop("main", sync, map[string]string{"lib.c": "lib.c 0\n", "own.txt": "a line"})

		_, err := publisher.writer.repo.Import(t.Context(), &EvsImportArgs{Dir: dir})
		if c.whole && err != nil || !c.whole && !errors.Is(err, ErrEvsImportRefused) {
			t.Errorf("after %d pushes the rerun is %v", c.pushes, err)
		}
		if _, exported := publisher.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != pushed {
			t.Errorf("after %d pushes main stands at %+v, not at the push %v", c.pushes, exported.Refs, pushed)
		}
	}
}

// A branch that came over counts as there though the island went on from it while another branch of its repo waited, and
// an import that a stop cut off at its end leaves nothing.
func TestEvsQueueOfALeftDeviceCountsABranchTheIslandWentOnFrom(t *testing.T) {
	own, sync := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.writer.world.otherRef([]byte("topic"))
	dir := left.receiver.clone()
	topic := left.receiver.commit(dir, map[string]string{"edit.txt": "on topic"})
	if output, ok := left.receiver.push(dir, "origin", "HEAD:refs/heads/topic"); !ok {
		t.Fatal(output)
	}
	left.leave(t)
	resume := evsTestStopImportAfter(t, 2)
	if taken, stays, err := left.take(t); err == nil || taken || stays != 0 {
		t.Fatalf("the cut off pass has the queue taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	resume()
	pushed := own.pushOnTop("main", sync, map[string]string{"edit.txt": "waiting", "own.txt": "a line"})

	if taken, stays, err := left.take(t); err != nil || !taken || stays != 0 {
		t.Errorf("the queue is taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	for name, tip := range map[string]EvsGitOid{"main": pushed, "topic": topic} {
		if _, exported := own.export(name); len(exported.Refs) != 1 || exported.Refs[0].Tip != tip {
			t.Errorf("%s stands on the island at %+v, want %v", name, exported.Refs, tip)
		}
	}
	status, err := own.writer.test.client.localTier.(*EvsMounts).ImportStatus(t.Context(), own.writer.world.repoId)
	if err != nil || len(status.Unfinished) != 0 || len(status.Leftover) != 0 {
		t.Errorf("the island's imports are %+v, %v", status, err)
	}
}
