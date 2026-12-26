//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// An import whose target somebody pushed to while it was cut off.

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

// What somebody pushed to a target while its import was cut off stays there, on a shared ref and on one that this sidecar
// owns, with force too, which was given for what the target had then. Past the source's tip the import is done, and short
// of it the rest is refused.
func TestEvsLocalImportTakesNobodysPushOffItsTarget(t *testing.T) {
	for _, c := range []struct {
		pushes int
		whole  bool
		owned  bool
		force  bool
	}{
		{pushes: 1}, {pushes: 3, whole: true}, {pushes: 1, owned: true}, {pushes: 3, whole: true, owned: true},
		{pushes: 1, owned: true, force: true}, {pushes: 3, whole: true, owned: true, force: true},
	} {
		publisher, sync := newEvsTestImporter(t)
		// three commits, a push for each
		publisher.writer.test.client.settings.ImportCommitEstimate = int64(DefaultEvsFormatSettings().PartMaxByteCount)
		name := "main"
		if c.owned {
			name = string(EvsOwnedRefName(publisher.writer.test.client.args.Identity().SidecarId, "work"))
		}
		args := &EvsImportArgs{Dir: publisher.sourceRepository(publisher.foreignLine(3, "lib.c", nil)), Target: []byte(name), Force: c.force}
		resume := evsTestStopImportAfter(t, c.pushes)
		if _, err := publisher.writer.repo.Import(t.Context(), args); err == nil {
			t.Fatalf("the import went on past push %d", c.pushes)
		}
		resume()
		pushed := publisher.pushOnTop(name, sync, map[string]string{"lib.c": "lib.c 0\n", "own.txt": "a line"})

		_, err := publisher.writer.repo.Import(t.Context(), args)
		if c.whole && err != nil || !c.whole && !errors.Is(err, ErrEvsImportRefused) {
			t.Errorf("%+v: the rerun is %v", c, err)
		}
		if _, exported := publisher.export(name); len(exported.Refs) != 1 || exported.Refs[0].Tip != pushed {
			t.Errorf("%+v: the target stands at %+v, not at the push %v", c, exported.Refs, pushed)
		}
	}
}

// A branch that another device made while this one was off, so its mount holds nothing of it, is no target of a new import,
// which is refused before it begins: no push of it would ever be the next one. A left device's branch of that name stays,
// and no pass tries it again.
func TestEvsLocalImportAsksForATargetItsMountHoldsNothingOf(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	own.writer.server.know("edit.txt")
	theirs := own.commit(map[string]string{"edit.txt": "theirs"})
	if _, err := own.publish("topic", &theirs); err != nil {
		t.Fatal(err)
	}
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.writer.world.otherRef([]byte("topic"))
	dir := left.receiver.clone()
	left.receiver.commit(dir, map[string]string{"edit.txt": "on topic"})
	if output, ok := left.receiver.push(dir, "origin", "HEAD:refs/heads/topic"); !ok {
		t.Fatal(output)
	}
	left.leave(t)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 2 {
		t.Errorf("the queue is taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	if _, exported := own.export("topic"); len(exported.Refs) != 1 || exported.Refs[0].Tip != theirs {
		t.Errorf("topic stands on the island at %+v, want %v", exported.Refs, theirs)
	}
	status, err := own.writer.test.client.localTier.(*EvsMounts).ImportStatus(t.Context(), own.writer.world.repoId)
	if err != nil || len(status.Unfinished) != 0 {
		t.Errorf("the island's imports are %+v, %v", status, err)
	}
}

// So is a branch whose deletion is the last its mount heard of, and which another device made again while this one was off.
func TestEvsLocalImportAsksForATargetItsMountHoldsDeleted(t *testing.T) {
	publisher, sync := newEvsTestImporter(t)
	publish := func(tip *EvsGitOid) {
		t.Helper()
		if _, err := publisher.publish("topic", tip); err != nil {
			t.Fatal(err)
		}
	}
	first := publisher.commit(map[string]string{"topic.txt": "first"})
	publish(&first)
	publish(nil)
	refId := publisher.ref("topic").refId
	if err := sync.Replay(t.Context(), refId); err != nil {
		t.Fatal(err)
	}
	if state, err := sync.Ref(t.Context(), refId); err != nil || !state.Deleted || state.Tip != nil {
		t.Fatalf("the mount holds topic at %+v, %v", state, err)
	}
	again := publisher.commit(map[string]string{"topic.txt": "again"})
	publish(&again)

	args := &EvsImportArgs{Dir: publisher.sourceRepository(publisher.foreignLine(3, "lib.c", nil)), Target: []byte("topic")}
	if _, err := publisher.writer.repo.Import(t.Context(), args); !errors.Is(err, ErrEvsImportRefused) {
		t.Errorf("the import is %v", err)
	}
	status, err := publisher.writer.test.client.localTier.(*EvsMounts).ImportStatus(t.Context(), publisher.writer.world.repoId)
	if err != nil || len(status.Unfinished) != 0 {
		t.Errorf("the imports are %+v, %v", status, err)
	}
	if _, exported := publisher.export("topic"); len(exported.Refs) != 1 || exported.Refs[0].Tip != again {
		t.Errorf("topic stands at %+v, want %v", exported.Refs, again)
	}
}

// What a device left behind is not brought again where its store holds it already, though another device put it there
// while this one was off and its mount holds nothing of the branch yet.
func TestEvsQueueOfALeftDeviceAsksForABranchItsMountHoldsNothingOf(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	tip := publisher.commit(map[string]string{"topic.txt": "made while this device was off"})
	if _, err := publisher.publish("topic", &tip); err != nil {
		t.Fatal(err)
	}
	other := publisher.commit(map[string]string{"topic.txt": "never published"})
	for _, want := range []struct {
		tip    EvsGitOid
		stands bool
	}{{tip: tip, stands: true}, {tip: other}} {
		if stands, err := publisher.writer.repo.gitTipStands(t.Context(), []byte("topic"), want.tip); err != nil || stands != want.stands {
			t.Errorf("topic stands at %v: %t, %v, want %t", want.tip, stands, err, want.stands)
		}
	}
}

// An import that was cut off, and whose target came to keep files, says how it ends, and ends so.
func TestEvsLocalImportIntoWhatCameToKeepFilesSaysHowItEnds(t *testing.T) {
	publisher, sync := newEvsTestImporter(t)
	args := &EvsImportArgs{Dir: publisher.sourceRepository(publisher.foreignLine(40, "lib.c", nil)), Target: EvsMainRefName}
	resume := evsTestStopImportAfter(t, 1)
	if _, err := publisher.writer.repo.Import(t.Context(), args); err == nil {
		t.Fatal("the import went on past its first push")
	}
	resume()
	publisher.mainKeepsFiles(sync)
	if _, err := publisher.writer.repo.Import(t.Context(), args); !errors.Is(err, ErrEvsImportRefused) || !strings.Contains(err.Error(), "--abandon") {
		t.Errorf("the rerun is %v", err)
	}
	args.Abandon = true
	if _, err := publisher.writer.repo.Import(t.Context(), args); err != nil {
		t.Errorf("abandoned: %v", err)
	}
	status, err := publisher.writer.test.client.localTier.(*EvsMounts).ImportStatus(t.Context(), publisher.writer.world.repoId)
	if err != nil || len(status.Unfinished) != 0 {
		t.Errorf("the imports are %+v, %v", status, err)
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
