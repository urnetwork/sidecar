//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Reopen the sealed state and the original bare repository through a fresh client and mount registry.
func evsRestartGitQueue(t *testing.T, writer *evsQueueTestWriter, receiver *evsTestReceiver) *EvsLocalRepo {
	t.Helper()
	writer.restart(t)
	state := filepath.Dir(filepath.Dir(filepath.Dir(receiver.mounts.GitTree())))
	mounts, err := NewEvsMounts(writer.test.client, state, evsTestGitRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := mounts.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(writer.world.repoId)
	if !ok || mount.BareDir != receiver.mount.BareDir {
		t.Fatal("mount missing after restart")
	}
	if err := mount.sync.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := mount.receiver.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return mount
}

func evsGitQueuePinAt(t *testing.T, mount *EvsLocalRepo, id Id, tip *EvsGitOid) {
	t.Helper()
	got, err := mount.localRef(t.Context(), evsGitQueuePin(id))
	if err != nil || !evsOidEqual(got, tip) {
		t.Fatalf("pin of %s: %v, %v, want %v", id, got, err, tip)
	}
}

// Stop during an owned admission. Its durable RECEIVED intent permits the original update-ref on recovery.
// An isolated reservation without a journal is the only interrupted case that never became an edit.
func TestEvsQueueGitRecoversAdmissionCuts(t *testing.T) {
	for _, point := range []string{"git.reserved", "git.linked", "git.moved", "git.local"} {
		func(t *testing.T) {
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := evsGitQueueWriter(t, publisher)
			owned := string(EvsOwnedRefName(writer.world.signer.sidecarId, "ordered"))
			publisher.ref(owned)
			dir := receiver.clone()
			tip := receiver.commit(dir, map[string]string{"edit.txt": "A"})
			hit := false
			writer.test.client.writeQueue().killAt = func(got string) error {
				if got == point {
					hit = true
					return errors.New("interrupted admission")
				}
				return nil
			}
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); ok || !hit {
				t.Fatalf("cut %s: %t %s", point, hit, out)
			}
			pending, err := writer.test.client.QueueWaiting(false)
			if err != nil || len(pending) != 1 {
				t.Fatalf("at cut: %v, %v", pending, err)
			}
			id := pending[0].QueueId
			mount := evsRestartGitQueue(t, writer, receiver)
			client := writer.test.client
			if point != "git.reserved" {
				evsGitQueuePinAt(t, mount, id, &tip)
			}
			if err := client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := uint64(1)
			if point == "git.reserved" {
				want = 0
			} else {
				writer.requireCommitted(t, id)
			}
			if receiver.headVersion(owned) != want || client.QueueCount() != 0 {
				t.Fatalf("after %s: version %d, count %d", point, receiver.headVersion(owned), client.QueueCount())
			}
			evsGitQueuePinAt(t, mount, id, nil)
		}(t)
	}
}

// A live failure after moving the ref or writing LOCAL must allow another edit on that ref before restart.
func TestEvsQueueGitLiveAdmissionRecovery(t *testing.T) {
	for _, point := range []string{"git.moved", "git.local"} {
		func(t *testing.T) {
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := evsGitQueueWriter(t, publisher)
			writer.holder.goAway()
			dir := receiver.clone()
			a := receiver.commit(dir, map[string]string{"edit.txt": "A"})
			queue := writer.test.client.writeQueue()
			hit := false
			queue.killAt = func(got string) error {
				if got == point {
					hit = true
					return errors.New("local persistence failed")
				}
				return nil
			}
			_, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main")
			queue.killAt = nil
			if ok || !hit || !evsOidEqual(receiver.local("refs/heads/main"), &a) {
				t.Fatal("the simulated failure did not follow the local move")
			}
			file, err := evsGitQueueFile(t, writer)
			if err != nil || file.Queued == nil {
				t.Fatalf("FILE: %+v, %v", file, err)
			}
			c := receiver.commit(dir, map[string]string{"edit.txt": "C"})
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Fatal(out)
			}
			writer.holder.comeBack()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommitted(t, file.Queued.QueueId)
			if receiver.headVersion("main") != 2 || !evsOidEqual(receiver.local("refs/heads/main"), &c) || writer.test.client.QueueCount() != 0 {
				t.Fatal("the live second receive lost a queued edit")
			}
		}(t)
	}
}

// The holder already accepted a foreground Git push, but its local ref has yet to follow the verified head.
func TestEvsQueueGitForegroundCoveredRestart(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := evsGitQueueWriter(t, publisher)
	dir := receiver.clone()
	a := receiver.commit(dir, map[string]string{"edit.txt": "online"})
	hit := false
	writer.test.client.writeQueue().killAt = func(point string) error {
		if point == "git.covered" {
			hit = true
			writer.test.clock.advance(time.Hour)
			return errors.New("cut before the covered journal was retired")
		}
		return nil
	}
	out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main")
	if ok || !hit || receiver.headVersion("main") != 1 || receiver.local("refs/heads/main") != nil {
		t.Fatalf("interruption before local follow: %t, %s", hit, out)
	}
	evsRestartGitQueue(t, writer, receiver)
	if !evsOidEqual(receiver.local("refs/heads/main"), &a) {
		t.Fatal("the local ref did not follow on the first restart")
	}
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil || writer.holder.pushCount() != 1 || writer.test.client.QueueCount() != 0 {
		t.Fatalf("a covered push was sent twice or remained waiting: %v", err)
	}
}

// Hold a rewind or deletion behind an intervening FILE. The earlier commit is no longer reachable from the
// branch and must have its own hidden root. The visible branch must retain the later edit while A is published.
func TestEvsQueueGitProtectsLaterReset(t *testing.T) {
	for _, kind := range []string{"rewind", "delete"} {
		func(t *testing.T) {
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := evsGitQueueWriter(t, publisher)
			dir := receiver.clone()
			base := receiver.commit(dir, map[string]string{"edit.txt": "base"})
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Fatal(out)
			}
			writer.holder.goAway()
			a := receiver.commit(dir, map[string]string{"edit.txt": "A"})
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Fatal(out)
			}
			file, err := evsGitQueueFile(t, writer)
			if err != nil || file.Queued == nil {
				t.Fatalf("FILE: %+v, %v", file, err)
			}
			refspec, want, pin := "+"+base.String()+":refs/heads/main", &base, &base
			if kind == "delete" {
				refspec, want, pin = ":refs/heads/main", nil, &a
			}
			if out, ok := receiver.push(dir, "origin", refspec); !ok {
				t.Fatal(out)
			}
			waiting, err := writer.test.client.QueueWaiting(false)
			if err != nil || len(waiting) != 3 || waiting[1].QueueId != file.Queued.QueueId {
				t.Fatalf("admission: %+v, %v", waiting, err)
			}
			mount := evsRestartGitQueue(t, writer, receiver)
			evsGitQueuePinAt(t, mount, waiting[0].QueueId, &a)
			evsGitQueuePinAt(t, mount, waiting[2].QueueId, pin)
			writer.holder.comeBack()
			client := writer.test.client
			client.args.QueueFirst = func(context.Context) error {
				if writer.holder.pushCount() >= 2 {
					return ErrSidecarActPending
				}
				return nil
			}
			if err := client.DeliverQueue(t.Context()); !errors.Is(err, ErrSidecarActPending) {
				t.Fatal(err)
			}
			if !evsOidEqual(receiver.local("refs/heads/main"), want) || receiver.headVersion("main") != 2 {
				t.Fatal("settle overwrote a later reset")
			}
			evsGitQueuePinAt(t, mount, waiting[0].QueueId, nil)
			evsGitQueuePinAt(t, mount, waiting[2].QueueId, pin)
			client.args.QueueFirst = nil
			if err := client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			if client.QueueCount() != 0 || receiver.headVersion("main") != 3 || !evsOidEqual(receiver.local("refs/heads/main"), want) {
				t.Fatal("the reset was lost")
			}
			evsGitQueuePinAt(t, mount, waiting[2].QueueId, nil)
			for _, change := range waiting {
				writer.requireCommitted(t, change.QueueId)
			}
		}(t)
	}
}

// A pending rewind's candidate is an ancestor of its old base. A settle against that unchanged base proves
// nothing about its still-live signed attempt and must leave the following FILE blocked.
func TestEvsQueueGitPendingRewindIsNotCovered(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := evsGitQueueWriter(t, publisher)
	dir := receiver.clone()
	var base EvsGitOid
	for _, text := range []string{"base", "later"} {
		tip := receiver.commit(dir, map[string]string{"edit.txt": text})
		if text == "base" {
			base = tip
		}
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(out)
		}
	}
	writer.holder.goAway()
	if out, ok := receiver.push(dir, "origin", "+"+base.String()+":refs/heads/main"); !ok {
		t.Fatal(out)
	}
	file, err := evsGitQueueFile(t, writer)
	if err != nil || file.Queued == nil {
		t.Fatalf("FILE: %+v, %v", file, err)
	}
	writer.holder.comeBack()
	client := writer.test.client
	receiverGit := receiver.mount.receiver
	refId := publisher.ref("main").refId
	// Revocation becomes pending at the last pre-POST boundary after the attempt was persisted.
	client.args.QueueFirst = func(context.Context) error {
		journal, err := receiverGit.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if len(journal.Attempts) != 0 {
			return ErrSidecarActPending
		}
		return nil
	}
	if err := client.DeliverQueue(t.Context()); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("last mutation check: %v", err)
	}
	client.args.QueueFirst = nil
	journal, err := receiverGit.engine.state.journal(refId)
	if err != nil || len(journal.Attempts) != 1 {
		t.Fatalf("unresolved attempt: %+v, %v", journal, err)
	}
	id := journal.Attempts[0].PushId
	if err := receiverGit.engine.settle(t.Context(), refId); err != nil {
		t.Fatal(err)
	}
	if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueuePending) {
		t.Fatalf("a later change passed the unresolved rewind: %v", err)
	}
	journal, err = receiverGit.engine.state.journal(refId)
	if err != nil || len(journal.Attempts) != 1 || journal.Attempts[0].PushId != id || writer.holder.pushCount() != 2 {
		t.Fatalf("the unchanged base erased a pending attempt: %+v, %v", journal, err)
	}
	writer.test.clock.advance(time.Hour)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, file.Queued.QueueId)
	if writer.holder.pushCount() != 4 {
		t.Fatal("the queued edits did not each publish once")
	}
}

// Build the pre-slot durable shape directly. This journal has no reciprocal record, queue sequence or hidden root.
func evsGitQueueLegacy(t *testing.T) (*evsTestPublisher, *evsTestReceiver, *evsQueueTestWriter, EvsGitOid, EvsGitOid, Id) {
	t.Helper()
	ctx := t.Context()
	publisher := newEvsTestPublisher(t)
	start := publisher.commit(map[string]string{"edit.txt": "start"})
	if _, err := publisher.publish("main", &start); err != nil {
		t.Fatal(err)
	}
	receiver := newEvsTestReceiver(t, publisher)
	writer := evsGitQueueWriter(t, publisher)
	refId := publisher.ref("main").refId
	git := receiver.mount.receiver
	if err := git.engine.Replay(ctx, refId); err != nil {
		t.Fatal(err)
	}
	a := publisher.commit(map[string]string{"edit.txt": "A"}, start)
	device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
	device.hold(a)
	device.moveLocal("refs/heads/main", &a)
	origin := evsCacheStoreRef{HolderId: writer.holder.holderId, GenesisSha256: writer.holder.genesis}
	journal := &EvsJournalRef{RefName: EvsMainRefName, Source: &origin}
	journal.add(&start, &a, EvsJournalLocal, EvsJournalKindReceive, writer.test.clock.Now())
	if err := git.engine.state.writeJournal(refId, journal); err != nil {
		t.Fatal(err)
	}
	if writer.test.client.QueueCount() != 0 {
		t.Fatal("a pre-slot edit already has a position in the common queue")
	}
	if err := git.Start(ctx); err != nil {
		t.Fatal(err)
	}
	updated, err := git.engine.state.journal(refId)
	if err != nil || len(updated.Updates) != 1 || updated.Updates[0].Queue == nil || updated.Updates[0].Kind != EvsJournalKindQueue || updated.Source == nil || *updated.Source != origin {
		t.Fatalf("unlinked LOCAL not adopted on its original store: %+v, %v", updated, err)
	}
	id := updated.Updates[0].Queue.Id
	evsGitQueuePinAt(t, receiver.mount, id, &a)
	return publisher, receiver, writer, start, a, id
}

// A fresh remote advance E between A and C may cover A, but replay must never publish A as a rewind of E.
func TestEvsQueueGitLegacyAndAdvance(t *testing.T) {
	for _, name := range []string{"legacy", "remote-advance"} {
		func(t *testing.T) {
			ctx := t.Context()
			advance := name == "remote-advance"
			publisher, receiver, writer, _, a, id := evsGitQueueLegacy(t)
			refId := publisher.ref("main").refId
			writer.holder.goAway()
			file, err := evsGitQueueFile(t, writer)
			if err != nil || file == nil || file.Queued == nil {
				t.Fatalf("FILE: %+v, %v", file, err)
			}
			parent := a
			if advance {
				parent = publisher.commit(map[string]string{"edit.txt": "E"}, a)
			}
			c := publisher.commit(map[string]string{"edit.txt": "C"}, parent)
			device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
			device.hold(c)
			cmd := &evsGitReceiveCommand{gitRef: "refs/heads/main", old: &a, new: &c}
			if got := receiver.mount.receiver.receiveOwned(ctx, refId, EvsMainRefName, cmd); got != "ok refs/heads/main" || !cmd.queued {
				t.Fatal(got)
			}
			waiting, err := writer.test.client.QueueWaiting(false)
			if err != nil || len(waiting) != 3 || waiting[0].QueueId != id || waiting[1].QueueId != file.Queued.QueueId || waiting[2].Kind != EvsQueueKindGit {
				t.Fatalf("mixed positions: %+v, %v", waiting, err)
			}
			writer.holder.comeBack()
			if advance {
				if _, err := publisher.publish("main", &parent); err != nil {
					t.Fatal(err)
				}
			}
			mount := evsRestartGitQueue(t, writer, receiver)
			writer.holder.comeBack()
			if advance {
				if err := mount.receiver.engine.Replay(ctx, refId); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.test.client.DeliverQueue(ctx); err != nil {
				t.Fatal(err)
			}
			if writer.test.client.QueueCount() != 0 || receiver.headVersion("main") != 3 || !evsOidEqual(receiver.local("refs/heads/main"), &c) {
				t.Fatal("A or C overtook the intervening change, was lost or rewound the remote")
			}
			if advance {
				covered := writer.entry(t, id)
				if covered.State != EvsQueueCommitted || covered.CommitVersion != 2 || covered.PushId != nil {
					t.Fatalf("attributed an external advance to a local attempt: %+v", covered)
				}
			} else {
				writer.requireCommitted(t, id)
			}
			writer.requireCommitted(t, file.Queued.QueueId)
			writer.requireCommitted(t, waiting[2].QueueId)
			evsGitQueuePinAt(t, mount, id, nil)
		}(t)
	}
}

// A conflict transfers the original position. Recovery can start with either the source or its new branch.
func TestEvsQueueGitRecoversConflictTransfer(t *testing.T) {
	for _, point := range []string{"git.conflict.target", "git.conflict.remap"} {
		func(t *testing.T) {
			ctx := t.Context()
			publisher, receiver, writer, start, a, id := evsGitQueueLegacy(t)
			remote := publisher.commit(map[string]string{"edit.txt": "other"}, start)
			if _, err := publisher.publish("main", &remote); err != nil {
				t.Fatal(err)
			}
			q := writer.test.client.writeQueue()
			cut := errors.New("interrupted queue handoff")
			q.killAt = func(got string) error {
				if got == point {
					return cut
				}
				return nil
			}
			refId := publisher.ref("main").refId
			git := receiver.mount.receiver
			err := git.engine.Replay(ctx, refId)
			q.killAt = nil
			if !errors.Is(err, cut) {
				t.Fatalf("missing cut at %s: %v", point, err)
			}
			pending, err := git.engine.state.journal(refId)
			if err != nil || pending.Conflict == nil {
				t.Fatalf("source: %+v, %v", pending, err)
			}
			to, err := git.engine.repo.resolveRefId(ctx, pending.Conflict.RefName, nil)
			if err != nil {
				t.Fatal(err)
			}
			mount := evsRestartGitQueue(t, writer, receiver)
			if err := mount.receiver.Start(ctx); err != nil {
				t.Fatal(err)
			}
			state := mount.receiver.engine.state
			original, err := state.journal(refId)
			if err != nil || original.Conflict != nil || len(original.Updates) != 0 {
				t.Fatalf("unretired source: %+v, %v", original, err)
			}
			target, err := state.journal(to)
			if err != nil || target.TransferFrom != nil || target.Source == nil || *target.Source != *pending.Source ||
				len(target.Updates) != 1 || target.Updates[0].Kind != EvsJournalKindConflict ||
				target.Updates[0].Queue == nil || target.Updates[0].Queue.Id != id ||
				target.Updates[0].New != a.String() || writer.test.client.QueueCount() != 1 {
				t.Fatalf("invalid handoff: %+v, %v", target, err)
			}
			if _, err := writer.test.client.writeQueue().gitRecord(writer.world.repoId, to, target, target.Updates[0]); err != nil {
				t.Fatal(err)
			}
			evsGitQueuePinAt(t, mount, id, &a)
		}(t)
	}
}

// A second writer has extended the old base. The stale delete or force has no unique commit to rescue.
// A cut after recording TIP must not turn it into a successful push or permanently block the later FILE.
func TestEvsQueueGitStaleResetConflicts(t *testing.T) {
	for _, kind := range []string{"delete", "rewind", "delete-then-diverge", "rewind-then-diverge"} {
		func(t *testing.T) {
			ctx := t.Context()
			publisher := newEvsTestPublisher(t)
			start := publisher.commit(map[string]string{"edit.txt": "base"})
			old := publisher.commit(map[string]string{"edit.txt": "old"}, start)
			for _, tip := range []*EvsGitOid{&start, &old} {
				if _, err := publisher.publish("main", tip); err != nil {
					t.Fatal(err)
				}
			}
			receiver := newEvsTestReceiver(t, publisher)
			writer := evsGitQueueWriter(t, publisher)
			refId := publisher.ref("main").refId
			git := receiver.mount.receiver
			if err := git.engine.Replay(ctx, refId); err != nil {
				t.Fatal(err)
			}
			writer.holder.goAway()
			cmd := &evsGitReceiveCommand{gitRef: "refs/heads/main", old: &old}
			if kind == "rewind" || kind == "rewind-then-diverge" {
				cmd.new = &start
			}
			if got := git.receiveOwned(ctx, refId, EvsMainRefName, cmd); got != "ok refs/heads/main" || !cmd.queued {
				t.Fatal(got)
			}
			file, err := evsGitQueueFile(t, writer)
			if err != nil || file == nil || file.Queued == nil {
				t.Fatalf("FILE: %+v, %v", file, err)
			}
			changes := 2
			var c EvsGitOid
			if kind == "delete-then-diverge" || kind == "rewind-then-diverge" {
				// The newer edit has unique commits. Only those can transfer to the owned branch.
				writer.world.autoRefs = true
				changes = 3
				c = publisher.commit(map[string]string{"edit.txt": "C"}, start)
				device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
				device.hold(c)
				later := &evsGitReceiveCommand{gitRef: cmd.gitRef, old: cmd.new, new: &c}
				if got := git.receiveOwned(ctx, refId, EvsMainRefName, later); got != "ok refs/heads/main" || !later.queued {
					t.Fatal(got)
				}
			}
			waiting, err := writer.test.client.QueueWaiting(false)
			if err != nil || len(waiting) != changes || waiting[1].QueueId != file.Queued.QueueId {
				t.Fatalf("waiting: %+v, %v", waiting, err)
			}
			writer.holder.comeBack()
			remote := publisher.commit(map[string]string{"edit.txt": "new"}, old)
			if _, err := publisher.publish("main", &remote); err != nil {
				t.Fatal(err)
			}
			if err := git.engine.Replay(ctx, refId); err != nil {
				t.Fatal(err)
			}
			cut := errors.New("cut before retiring the conflicting update")
			q := writer.test.client.writeQueue()
			q.killAt = func(got string) error {
				if got == "git.tip-conflict" {
					return cut
				}
				return nil
			}
			before := writer.holder.pushCount()
			if err := writer.test.client.DeliverQueue(ctx); !errors.Is(err, cut) {
				t.Fatalf("conflict: %v", err)
			}
			q.killAt = nil
			mount := evsRestartGitQueue(t, writer, receiver)
			client := writer.test.client
			if changes == 3 {
				client.args.QueueFirst = func(context.Context) error {
					if writer.holder.pushCount() > before {
						return ErrSidecarActPending
					}
					return nil
				}
				if err := client.DeliverQueue(ctx); !errors.Is(err, ErrSidecarActPending) {
					t.Fatalf("FILE boundary: %v", err)
				}
				writer.requireCommitted(t, file.Queued.QueueId)
				if client.QueueCount() != 1 {
					t.Fatal("C crossed the FILE boundary")
				}
				client.args.QueueFirst = nil
			}
			if err := client.DeliverQueue(ctx); err != nil {
				t.Fatal(err)
			}
			if changes == 3 {
				landed := writer.requireCommitted(t, waiting[2].QueueId)
				name := string(landed.RefName)
				if name == "" || name == "main" {
					t.Fatal("C has no owned conflict branch")
				}
				verify := newEvsTestDevice(t, publisher, "checking device")
				verify.replay("main")
				verify.replay(name)
				if !evsOidEqual(verify.local(evsGitBranchPrefix+name), &c) || !evsOidEqual(verify.local("refs/heads/main"), &remote) {
					t.Fatal("C or the remote tip was lost")
				}
				evsGitQueuePinAt(t, mount, waiting[2].QueueId, nil)
			}
			result := writer.entry(t, waiting[0].QueueId)
			if result.State != EvsQueueConflict || result.Code != "TIP" || result.CommitVersion != 0 || result.PushId != nil {
				t.Fatalf("Git result: %+v", result)
			}
			writer.requireCommitted(t, file.Queued.QueueId)
			if writer.holder.pushCount() != before+changes-1 || receiver.headVersion("main") != 3 || !evsOidEqual(receiver.local("refs/heads/main"), &remote) || writer.test.client.QueueCount() != 0 {
				t.Fatal("the stale update rewound the remote, remained pending or blocked the FILE")
			}
			evsGitQueuePinAt(t, mount, waiting[0].QueueId, nil)
		}(t)
	}
}

// Interrupt a multi-entry conflict handoff. One cold Start must leave A and C ready on the owned branch,
// with the FILE still between them. The signed commits are read back by another device after each step.
func TestEvsQueueGitConflictOrderAfterRestart(t *testing.T) {
	ctx := t.Context()
	publisher, receiver, writer, start, a, id := evsGitQueueLegacy(t)
	refId := publisher.ref("main").refId
	git := receiver.mount.receiver
	writer.holder.goAway()
	file, err := evsGitQueueFile(t, writer)
	if err != nil || file == nil || file.Queued == nil {
		t.Fatalf("FILE: %+v, %v", file, err)
	}
	c := publisher.commit(map[string]string{"edit.txt": "C"}, a)
	device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
	device.hold(c)
	cmd := &evsGitReceiveCommand{gitRef: "refs/heads/main", old: &a, new: &c}
	if got := git.receiveOwned(ctx, refId, EvsMainRefName, cmd); got != "ok refs/heads/main" || !cmd.queued {
		t.Fatal(got)
	}
	waiting, err := writer.test.client.QueueWaiting(false)
	if err != nil || len(waiting) != 3 || waiting[0].QueueId != id || waiting[1].QueueId != file.Queued.QueueId {
		t.Fatalf("waiting: %+v, %v", waiting, err)
	}
	writer.holder.comeBack()
	remote := publisher.commit(map[string]string{"edit.txt": "other"}, start)
	if _, err := publisher.publish("main", &remote); err != nil {
		t.Fatal(err)
	}
	cut := errors.New("interrupted remap")
	q := writer.test.client.writeQueue()
	q.killAt = func(got string) error {
		if got == "git.conflict.remap" {
			return cut
		}
		return nil
	}
	if err := git.engine.Replay(ctx, refId); !errors.Is(err, cut) {
		t.Fatalf("missing cut: %v", err)
	}
	q.killAt = nil
	pending, err := git.engine.state.journal(refId)
	if err != nil || pending.Conflict == nil {
		t.Fatalf("handoff: %+v, %v", pending, err)
	}
	name := string(pending.Conflict.RefName)
	publisher.ref(name)
	mount := evsRestartGitQueue(t, writer, receiver)
	client := writer.test.client
	before := writer.holder.pushCount()
	for i, change := range waiting {
		client.args.QueueFirst = func(context.Context) error {
			if writer.holder.pushCount() >= before+i+1 {
				return ErrSidecarActPending
			}
			return nil
		}
		err := client.DeliverQueue(ctx)
		if i < 2 && !errors.Is(err, ErrSidecarActPending) || i == 2 && err != nil {
			t.Fatalf("delivery %d: %v", i, err)
		}
		writer.requireCommitted(t, change.QueueId)
		if client.QueueCount() != 2-i || !evsOidEqual(receiver.local("refs/heads/main"), &remote) ||
			!evsOidEqual(receiver.local(evsGitBranchPrefix+name), &c) {
			t.Fatalf("wrong local conflict state after %d", i)
		}
		verify := newEvsTestDevice(t, publisher, "checking device")
		verify.replay("main")
		verify.replay(name)
		want := &a
		if i == 2 {
			want = &c
		}
		if !evsOidEqual(verify.local(evsGitBranchPrefix+name), want) || !evsOidEqual(verify.local("refs/heads/main"), &remote) {
			t.Fatalf("wrong conflict tip after %d", i)
		}
	}
	evsGitQueuePinAt(t, mount, id, nil)
	evsGitQueuePinAt(t, mount, waiting[2].QueueId, nil)
}

// The store moves whole to another holder between two changes of one branch that both wait, and the branch then meets
// another device's: both go to the conflict branch, across a restart in the middle of it.
func TestEvsQueueGitConflictTakesChangesAcrossAWholeMove(t *testing.T) {
	ctx := t.Context()
	publisher, receiver, writer, start, a, id := evsGitQueueLegacy(t)
	refId := publisher.ref("main").refId
	git := receiver.mount.receiver
	writer.holder.goAway()
	writer.holder.holderId = evsTestId("the next ordered holder")
	writer.hold(t)
	c := publisher.commit(map[string]string{"edit.txt": "C"}, a)
	device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
	device.hold(c)
	cmd := &evsGitReceiveCommand{gitRef: "refs/heads/main", old: &a, new: &c}
	if got := git.receiveOwned(ctx, refId, EvsMainRefName, cmd); got != "ok refs/heads/main" || !cmd.queued {
		t.Fatal(got)
	}
	waiting, err := writer.test.client.QueueWaiting(false)
	if err != nil || len(waiting) != 2 || waiting[0].QueueId != id {
		t.Fatalf("waiting: %+v, %v", waiting, err)
	}
	writer.holder.comeBack()
	remote := publisher.commit(map[string]string{"edit.txt": "other"}, start)
	if _, err := publisher.publish("main", &remote); err != nil {
		t.Fatal(err)
	}
	cut := errors.New("interrupted queue handoff")
	q := writer.test.client.writeQueue()
	q.killAt = func(got string) error {
		if got == "git.conflict.target" {
			return cut
		}
		return nil
	}
	if err := git.engine.Replay(ctx, refId); !errors.Is(err, cut) {
		t.Fatalf("missing cut: %v", err)
	}
	q.killAt = nil
	pending, err := git.engine.state.journal(refId)
	if err != nil || pending.Conflict == nil {
		t.Fatalf("handoff: %+v, %v", pending, err)
	}
	name := string(pending.Conflict.RefName)
	publisher.ref(name)
	evsRestartGitQueue(t, writer, receiver)
	client := writer.test.client
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	for _, change := range waiting {
		writer.requireCommitted(t, change.QueueId)
	}
	verify := newEvsTestDevice(t, publisher, "checking device")
	verify.replay("main")
	verify.replay(name)
	if client.QueueCount() != 0 || !evsOidEqual(verify.local(evsGitBranchPrefix+name), &c) || !evsOidEqual(verify.local("refs/heads/main"), &remote) {
		t.Fatalf("%d changes wait, the conflict branch at %v, main at %v", client.QueueCount(),
			verify.local(evsGitBranchPrefix+name), verify.local("refs/heads/main"))
	}
}

// A failed shared receive can leave a linked RECEIVED. A matching branch alone is ambiguous because another
// replay or local operation can install the same object. Only the hidden witness proves our transaction ran.
func TestEvsQueueGitSharedAdmissionWitness(t *testing.T) {
	for _, point := range []string{"git.linked", "git.moved"} {
		func(t *testing.T) {
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			writer := evsGitQueueWriter(t, publisher)
			writer.holder.goAway()
			dir := receiver.clone()
			tip := receiver.commit(dir, map[string]string{"edit.txt": "A"})
			q := writer.test.client.writeQueue()
			hit := false
			q.killAt = func(got string) error {
				if got == point {
					hit = true
					return errors.New("lost shared receive")
				}
				return nil
			}
			out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main")
			q.killAt = nil
			if ok || !hit {
				t.Fatalf("%s: %t %s", point, ok, out)
			}
			waiting, err := writer.test.client.QueueWaiting(false)
			if err != nil || len(waiting) != 1 {
				t.Fatalf("reservation: %+v, %v", waiting, err)
			}
			id := waiting[0].QueueId
			if point == "git.linked" {
				evsGitQueuePinAt(t, receiver.mount, id, nil)
				device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
				device.moveLocal("refs/heads/main", &tip)
			} else {
				evsGitQueuePinAt(t, receiver.mount, id, &tip)
			}
			mount := evsRestartGitQueue(t, writer, receiver)
			writer.holder.comeBack()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := 0
			if point == "git.moved" {
				want = 1
				writer.requireCommitted(t, id)
			}
			if writer.holder.pushCount() != want || receiver.headVersion("main") != uint64(want) || writer.test.client.QueueCount() != 0 {
				t.Fatalf("wrong recovery of %s", point)
			}
			evsGitQueuePinAt(t, mount, id, nil)
		}(t)
	}
}

// A later deletion hides a divergent A from the visible branch. Its hidden ref must keep A reachable and
// its earlier slot must still transfer before FILE. The stale deletion then conflicts on the original branch.
func TestEvsQueueGitDivergenceBeforeDeletion(t *testing.T) {
	ctx := t.Context()
	publisher, receiver, writer, start, a, id := evsGitQueueLegacy(t)
	refId := publisher.ref("main").refId
	git := receiver.mount.receiver
	writer.holder.goAway()
	file, err := evsGitQueueFile(t, writer)
	if err != nil || file == nil || file.Queued == nil {
		t.Fatalf("FILE: %+v, %v", file, err)
	}
	cmd := &evsGitReceiveCommand{gitRef: "refs/heads/main", old: &a}
	if got := git.receiveOwned(ctx, refId, EvsMainRefName, cmd); got != "ok refs/heads/main" || !cmd.queued {
		t.Fatal(got)
	}
	waiting, err := writer.test.client.QueueWaiting(false)
	if err != nil || len(waiting) != 3 || waiting[0].QueueId != id || waiting[1].QueueId != file.Queued.QueueId {
		t.Fatalf("waiting: %+v, %v", waiting, err)
	}
	writer.holder.comeBack()
	remote := publisher.commit(map[string]string{"edit.txt": "other"}, start)
	if _, err := publisher.publish("main", &remote); err != nil {
		t.Fatal(err)
	}
	if err := git.engine.Replay(ctx, refId); err != nil {
		t.Fatal(err)
	}
	cut := errors.New("interrupted prefix handoff")
	q := writer.test.client.writeQueue()
	q.killAt = func(point string) error {
		if point == "git.conflict.target" {
			return cut
		}
		return nil
	}
	if err := writer.test.client.DeliverQueue(ctx); !errors.Is(err, cut) {
		t.Fatalf("missing cut: %v", err)
	}
	q.killAt = nil
	pending, err := git.engine.state.journal(refId)
	if err != nil || pending.Conflict == nil || !pending.Conflict.PrefixOnly || pending.Conflict.Commit != a || receiver.local("refs/heads/main") != nil {
		t.Fatalf("prefix: %+v, %v", pending, err)
	}
	name := string(pending.Conflict.RefName)
	publisher.ref(name)
	mount := evsRestartGitQueue(t, writer, receiver)
	client := writer.test.client
	before := writer.holder.pushCount()
	client.args.QueueFirst = func(context.Context) error {
		if writer.holder.pushCount() != before {
			return ErrSidecarActPending
		}
		return nil
	}
	if err := client.DeliverQueue(ctx); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("after A: %v", err)
	}
	writer.requireCommitted(t, id)
	if client.QueueCount() != 2 || receiver.local("refs/heads/main") != nil {
		t.Fatal("premature FILE or deletion settlement")
	}
	client.args.QueueFirst = nil
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, file.Queued.QueueId)
	deletion := writer.entry(t, waiting[2].QueueId)
	if deletion.State != EvsQueueConflict || deletion.Code != "TIP" || deletion.PushId != nil || client.QueueCount() != 0 {
		t.Fatalf("deletion: %+v", deletion)
	}
	verify := newEvsTestDevice(t, publisher, "checking device")
	verify.replay("main")
	verify.replay(name)
	if !evsOidEqual(verify.local(evsGitBranchPrefix+name), &a) || !evsOidEqual(verify.local("refs/heads/main"), &remote) || !evsOidEqual(receiver.local("refs/heads/main"), &remote) {
		t.Fatal("the divergent prefix or authoritative tip was lost")
	}
	evsGitQueuePinAt(t, mount, id, nil)
	evsGitQueuePinAt(t, mount, waiting[2].QueueId, nil)
}

// Replay can have recorded a new authoritative tip while a provisional shared receive deferred local follow.
// Retiring its unaccepted reservation must settle that tip immediately, live and on the first cold startup.
func TestEvsQueueGitFollowAfterProvisionalReceive(t *testing.T) {
	for _, schedule := range []string{"live", "restart"} {
		func(t *testing.T) {
			ctx := t.Context()
			publisher := newEvsTestPublisher(t)
			old := publisher.commit(map[string]string{"edit.txt": "old"})
			if _, err := publisher.publish("main", &old); err != nil {
				t.Fatal(err)
			}
			receiver := newEvsTestReceiver(t, publisher)
			writer := evsGitQueueWriter(t, publisher)
			refId := publisher.ref("main").refId
			git := receiver.mount.receiver
			if err := git.engine.Replay(ctx, refId); err != nil {
				t.Fatal(err)
			}
			provisional := publisher.commit(map[string]string{"edit.txt": "local"}, old)
			device := &evsTestDevice{t: t, publisher: publisher, mount: receiver.mount}
			device.hold(provisional)
			cmd := &evsGitReceiveCommand{gitRef: "refs/heads/main", old: &old, new: &provisional}
			bound, _ := writer.test.client.http.withQueueEndpoint(ctx)
			source, err := writer.test.client.gitJournalSource(bound)
			if err != nil || source == nil {
				t.Fatalf("source: %+v, %v", source, err)
			}
			err = git.withApply(bound, refId, func() error {
				journal := &EvsJournalRef{RefName: EvsMainRefName, Source: source}
				update := journal.add(&old, &provisional, EvsJournalReceived, EvsJournalKindReceive, writer.test.clock.Now())
				return git.reserveGit(bound, refId, journal, update, cmd, nil)
			})
			if err != nil {
				t.Fatal(err)
			}
			remote := publisher.commit(map[string]string{"edit.txt": "other"}, old)
			if _, err := publisher.publish("main", &remote); err != nil {
				t.Fatal(err)
			}
			if err := git.engine.Replay(ctx, refId); err != nil {
				t.Fatal(err)
			}
			if !evsOidEqual(receiver.local(cmd.gitRef), &old) {
				t.Fatal("unreconciled receive did not defer follow")
			}
			before := writer.holder.pushCount()
			if schedule == "restart" {
				evsRestartGitQueue(t, writer, receiver)
				if !evsOidEqual(receiver.local(cmd.gitRef), &remote) {
					t.Fatal("missed local follow on startup")
				}
			}
			if err := writer.test.client.DeliverQueue(ctx); err != nil {
				t.Fatal(err)
			}
			if !evsOidEqual(receiver.local(cmd.gitRef), &remote) || writer.holder.pushCount() != before || writer.test.client.QueueCount() != 0 {
				t.Fatal("unaccepted receive altered the verified outcome")
			}
		}(t)
	}
}
