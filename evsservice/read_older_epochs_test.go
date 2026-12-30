// A read by number that names a path in the head's current epoch alone, as a reader does that holds no evidence of an older
// one (§11.6's read row), still answers each version of the path (§11.9's reply row; owner decision 380): below the four
// that the entry holds, below a removal, and across every cut-over that the path stood at, also once the copy has dropped
// the sources. A path created again after a cut-over reads on its new life alone (owner decision 568).

package evsservice

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A read of a path by number naming it in epoch alone.
func (self *pushFixture) epochRead(epoch uint64, version uint64, labels ...string) *protocol.EvsReadRequest {
	return &protocol.EvsReadRequest{
		RefId: self.check.refId.Bytes(),
		Paths: []*protocol.EvsReadPath{{
			TokenPaths: []*protocol.EvsSourcePath{{Epoch: epoch, TokenPath: epochPath(epoch, labels...).Components()}}, Version: version,
		}},
	}
}

// Requires a read of a path by number naming it in epoch alone to answer that version, committed at commitVersion in
// statementEpoch.
func (self *pushFixture) requireNumberInEpoch(label string, epoch uint64, number uint64, commitVersion uint64, statementEpoch uint64, labels ...string) {
	self.t.Helper()
	reply := self.read(self.token(self.check.signerId), self.epochRead(epoch, number, labels...))
	requireNumberedVersion(self.t, fmt.Sprintf("%s: %q at %d", label, labels, number), reply, reply.paths[0], epochPath(statementEpoch, labels...), number, commitVersion)
}

// Commits one write of a path in epoch over base, at the head. Its commit version.
func (self *pushFixture) commitInEpoch(commitment []byte, epoch uint64, base uint64, labels ...string) uint64 {
	self.t.Helper()
	plan := self.planOnHead(2, commitment)
	change := self.check.change(plan, epochPath(epoch, labels...), base, base+1)
	if base == 0 {
		change = self.check.change(plan, epochPath(epoch, labels...), 0, plan.BaseVersion+1)
	}
	if plan.SourcesStand && base != 0 {
		change.SourcePaths = [][]byte{epochSourcePath(self.t, epoch-1, labels...)}
	}
	plan.Changes = append(plan.Changes, change)
	committed := self.requireCommitted(self.push(plan), plan.BaseVersion+1).GetVersion()
	self.awaitStepEights()
	return committed
}

// Folds the ref and runs the copy into epoch, which drops the sources.
func (self *pushFixture) foldAndCopy(epoch uint64) {
	self.t.Helper()
	self.foldRef()
	// the fixture's clock stands still, so the copy may not pace itself
	settings := DefaultEvsSettings()
	settings.CopyRepoOpsPerSecond, settings.CopyRepoSourcesOpsPerSecond = 1<<20, 1<<20
	self.host.Budget.SetCopyOpsPerSecond(self.cluster.ClusterId(), 1<<20)
	if result, err := RunPathEpochCopy(self.ctx, self.host.ServiceHost(), &EvsEpochCopyDeps{Settings: settings}, self.copyArgs(epoch)); err != nil || !result.SourcesDropped {
		self.t.Fatalf("the copy: %+v, %v", result, err)
	}
}

// Crosses to generation 2 with a creation of path a, begins epoch 2 with a map of it and of the path of labels, and has
// the copy drop epoch 1.
func (self *pushFixture) epochTwoOf(labels ...string) {
	self.t.Helper()
	self.check.appendState(0, nil)
	commitment := self.putGenerationTwo(sidecar.GkmCauseRemove)
	crossing := self.planAtTwo(commitment)
	self.create(crossing, "a")
	self.requireCommitted(self.push(crossing), crossing.BaseVersion+1)
	self.awaitStepEights()
	moves := []*protocol.EvsPathMove{pathEpochTestMoveAt(2, []uint64{1}, "a"), pathEpochTestMoveAt(2, []uint64{1}, labels...)}
	slices.SortFunc(moves, func(a *protocol.EvsPathMove, b *protocol.EvsPathMove) int {
		return epochTestTokenPath(a.GetNewTokenPath()).Compare(epochTestTokenPath(b.GetNewTokenPath()))
	})
	source := self.head()
	parts, mapSha256 := self.mapPartsAt(2, source.Version(), source.Head.GetChain(), moves)
	self.uploadParts(parts, mapSha256)
	self.requireCommitted(self.push(self.pathEpochPlan(commitment, mapSha256, source.Version(), source.Head.GetChain())), source.Version()+1)
	self.awaitStepEights()
	self.foldAndCopy(2)
}

// Two paths of epoch 1, one that the map moves and one that the tail moves, each written five times more in epoch 2, so
// the entry holds four of that epoch: every version of epoch 1 answers, proven under its own epoch's token path, while the
// source stands and once the copy dropped it.
func TestReadByNumberGoesOnBelowACutOver(t *testing.T) {
	fixture := newPushFixture(t, nil)
	commitment := fixture.committedEpochTwo()
	fixture.awaitStepEights()
	for base := uint64(2); base < 7; base += 1 {
		fixture.commitInEpoch(commitment, 2, base, "a")
	}
	for base := uint64(3); base < 8; base += 1 {
		fixture.commitInEpoch(commitment, 2, base, "late")
	}
	check := func(label string) {
		t.Helper()
		fixture.requireNumberInEpoch(label, 2, 1, 1, 1, "a")
		fixture.requireNumberInEpoch(label, 2, 2, 2, 1, "a")
		fixture.requireNumberInEpoch(label, 2, 3, 5, 2, "a")
		fixture.requireNumberInEpoch(label, 2, 3, 3, 1, "late")
		fixture.requireNumberInEpoch(label, 2, 4, 10, 2, "late")
		reply := fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, 2, "late"))
		if !readReplyPlainAbsent(reply.paths[0]) {
			t.Fatalf("%s: below late's creation: %v", label, reply.paths[0])
		}
	}
	check("the source stands")
	fixture.foldAndCopy(2)
	if held := fixture.entryAt(2, "epoch 2", "a").Entry.GetVersions(); len(held) != 4 || held[3].GetCommitVersion() != 6 {
		t.Fatalf("the entry holds %v", held)
	}
	check("the source dropped")

	// a map that evs lacks, and one past the bytes that a read may take: unfinished, never "nothing"
	fixture.engine.settings.ReadPathMapMaxByteCount = 1
	if recorder := fixture.call(fixture.token(fixture.check.signerId), http.MethodPost, "/read", fixture.epochRead(2, 1, "a")); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("a map past the bound: status %d", recorder.Code)
	}
	fixture.engine.settings.ReadPathMapMaxByteCount = DefaultEvsSettings().ReadPathMapMaxByteCount
	for _, info := range fixture.pathMapParts() {
		if err := fixture.cluster.Delete(fixture.ctx, info.Key); err != nil {
			t.Fatal(err)
		}
	}
	if recorder := fixture.call(fixture.token(fixture.check.signerId), http.MethodPost, "/read", fixture.epochRead(2, 1, "a")); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("no map: status %d", recorder.Code)
	}
}

// The ref's map parts in the store.
func (self *pushFixture) pathMapParts() []*sidecar.BlobInfo {
	self.t.Helper()
	parts, _, err := self.cluster.List(self.ctx, pathMapKeyPrefix, "", 1000)
	if err != nil || len(parts) == 0 {
		self.t.Fatalf("map parts %v, %v", parts, err)
	}
	return parts
}

// A path whose newest versions are of epoch 1, as of most files after a cut-over: the entry's oldest version tells the
// path's token path there, so the versions below it, the removal and the life before it answer with no map read.
func TestReadByNumberBelowAnEntryOfAnOlderEpochReadsNoMap(t *testing.T) {
	fixture := newPushFixture(t, nil)
	commitment := fixture.crossRemove(false)
	commit := func(base uint64, version uint64) (sidecar.Id, uint64) {
		plan := fixture.planOnHead(2, commitment)
		plan.Changes = append(plan.Changes, fixture.check.change(plan, epochPath(1, "a"), base, version))
		committed := fixture.requireCommitted(fixture.push(plan), plan.BaseVersion+1).GetVersion()
		fixture.awaitStepEights()
		return plan.PushId, committed
	}
	// 3 removes a, 4 creates it again, 5 to 8 write it on
	removalId, removalVersion := commit(2, 0)
	commit(0, 4)
	for base := uint64(4); base < 8; base += 1 {
		commit(base, base+1)
	}
	source := fixture.head()
	parts, mapSha256 := fixture.mapPartsAt(2, source.Version(), source.Head.GetChain(), []*protocol.EvsPathMove{pathEpochTestMoveAt(2, []uint64{1}, "a")})
	fixture.uploadParts(parts, mapSha256)
	fixture.requireCommitted(fixture.push(fixture.pathEpochPlan(commitment, mapSha256, source.Version(), source.Head.GetChain())), 9)
	fixture.awaitStepEights()
	fixture.foldAndCopy(2)
	if held := fixture.entryAt(2, "epoch 2", "a").Entry.GetVersions(); len(held) != 4 || held[3].GetCommitVersion() != 5 {
		t.Fatalf("the entry holds %v", held)
	}
	for _, info := range fixture.pathMapParts() {
		if err := fixture.cluster.Delete(fixture.ctx, info.Key); err != nil {
			t.Fatal(err)
		}
	}
	for _, number := range []uint64{1, 2, 4, 5, 8} {
		fixture.requireNumberInEpoch("no map", 2, number, number, 1, "a")
	}
	reply := fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, 3, "a"))
	requireNumberedRemoval(t, "the removal", reply, reply.paths[0], epochPath(1, "a"), removalId, removalVersion, 3)
}

// A path removed in epoch 2 whose versions are of epoch 1 answers them by number, from its marker and from no entry at
// all; one created again after the cut-over, its earlier life having ended before it, reads on its new life alone, though
// the map, made before that removal, still moves the path (owner decision 568).
func TestReadByNumberOfARemovedPathAcrossACutOver(t *testing.T) {
	fixture := newPushFixture(t, nil)
	commitment := fixture.crossRemove(false)
	creation := fixture.planAtTwo(commitment)
	fixture.create(creation, "b")
	fixture.requireCommitted(fixture.push(creation), 3)
	source := fixture.head()
	parts, mapSha256 := fixture.mapPartsAt(2, source.Version(), source.Head.GetChain(), []*protocol.EvsPathMove{
		pathEpochTestMoveAt(2, []uint64{1}, "a"), pathEpochTestMoveAt(2, []uint64{1}, "b"),
	})
	fixture.uploadParts(parts, mapSha256)
	// b goes before the cut-over, after its map was made
	late := fixture.planAtTwo(commitment)
	late.Changes = append(late.Changes, fixture.check.change(late, epochPath(1, "b"), 3, 0))
	fixture.requireCommitted(fixture.push(late), 4)
	fixture.requireCommitted(fixture.push(fixture.pathEpochPlan(commitment, mapSha256, source.Version(), source.Head.GetChain())), 5)
	fixture.awaitStepEights()
	fixture.foldAndCopy(2)

	removal := fixture.planOnHead(2, commitment)
	removal.Changes = append(removal.Changes, fixture.check.change(removal, epochPath(2, "a"), 2, 0))
	fixture.requireCommitted(fixture.push(removal), 6)
	fixture.awaitStepEights()
	recreated := fixture.commitInEpoch(commitment, 2, 0, "b")
	check := func(label string) {
		t.Helper()
		fixture.requireNumberInEpoch(label, 2, 1, 1, 1, "a")
		fixture.requireNumberInEpoch(label, 2, 2, 2, 1, "a")
		fixture.requireNumberInEpoch(label, 2, recreated, recreated, 2, "b")
	}
	check("unfolded")
	fixture.foldRef()
	reply := fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, recreated-1, "b"))
	if !readReplyPlainAbsent(reply.paths[0]) {
		t.Fatalf("below b's creation after the cut-over: %v", reply.paths[0])
	}
	if fixture.entryAt(2, "epoch 2", "a").Entry.GetMarker() == nil {
		t.Fatal("a has no marker")
	}
	check("folded")
	if err := fixture.cluster.Delete(fixture.ctx, IndexEntryKey(fixture.check.repoId, fixture.check.refId, 2, epochPath(2, "a"))); err != nil {
		t.Fatal(err)
	}
	check("the marker collected")
}

// A file of epoch 1 whose directory goes in epoch 2, before a fold or the copy has met either. The new epoch shows the removal of a
// directory that held nothing there, so the search below it begins at the head and finds what the removal ended.
func TestReadByNumberOfAFileWhoseDirectoryWentAfterACutOver(t *testing.T) {
	fixture := newPushFixture(t, nil)
	commitment := fixture.crossRemove(false)
	creation := fixture.planAtTwo(commitment)
	rows := []*protocol.EvsName{{Token: checkTestPath("dir", "f").Last().Bytes(), Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), SealedName: []byte("sealed f")}}
	creation.Changes = append(creation.Changes, fixture.check.change(creation, checkTestPath("dir", "f"), 0, 3), &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("dir"), EntryVersion: fixture.check.directoryEntry(creation, 3, rows, nil),
	})
	fixture.requireCommitted(fixture.push(creation), 3)
	fixture.awaitStepEights()
	moves := []*protocol.EvsPathMove{
		pathEpochTestMoveAt(2, []uint64{1}, "a"), pathEpochTestMoveAt(2, []uint64{1}, "dir"), pathEpochTestMoveAt(2, []uint64{1}, "dir", "f"),
	}
	slices.SortFunc(moves, func(a *protocol.EvsPathMove, b *protocol.EvsPathMove) int {
		return epochTestTokenPath(a.GetNewTokenPath()).Compare(epochTestTokenPath(b.GetNewTokenPath()))
	})
	fixture.cutOverToEpochTwo(commitment, moves...)
	removal := fixture.planOnHead(2, commitment)
	change := fixture.check.change(removal, epochPath(2, "dir"), 3, 0)
	change.SourcePaths = [][]byte{epochSourcePath(t, 1, "dir")}
	removal.Changes = append(removal.Changes, change)
	fixture.requireCommitted(fixture.push(removal), 5)
	fixture.awaitStepEights()

	reply := fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, 4, "dir", "f"))
	requireNumberedRemoval(t, "the directory's removal", reply, reply.paths[0], epochPath(2, "dir"), removal.PushId, 5, 4)
	fixture.requireNumberInEpoch("below the removal", 2, 3, 3, 1, "dir", "f")
}

// Two cut-overs, the second's map in several parts and naming epoch 2 alone: each path's versions of epoch 1 answer a read
// that names epoch 3, whichever part moves it.
func TestReadByNumberAcrossTwoCutOversSearchesTheParts(t *testing.T) {
	fixture := newPushFixture(t, nil)
	commitment := fixture.crossRemove(false)
	labels := []string{"a"}
	committedAt := map[string]uint64{"a": 1}
	for i := range 6 {
		label := fmt.Sprintf("n%d", i)
		plan := fixture.planAtTwo(commitment)
		fixture.create(plan, label)
		committedAt[label] = fixture.requireCommitted(fixture.push(plan), plan.BaseVersion+1).GetVersion()
		labels = append(labels, label)
	}
	cutOver := func(epoch uint64, partCount int) {
		t.Helper()
		moves := []*protocol.EvsPathMove{}
		for _, label := range labels {
			moves = append(moves, pathEpochTestMoveAt(epoch, []uint64{epoch - 1}, label))
		}
		slices.SortFunc(moves, func(a *protocol.EvsPathMove, b *protocol.EvsPathMove) int {
			return epochTestTokenPath(a.GetNewTokenPath()).Compare(epochTestTokenPath(b.GetNewTokenPath()))
		})
		partMoves := make([][]*protocol.EvsPathMove, partCount)
		for i, move := range moves {
			partMoves[i*partCount/len(moves)] = append(partMoves[i*partCount/len(moves)], move)
		}
		source := fixture.head()
		parts, mapSha256 := fixture.mapPartsAt(epoch, source.Version(), source.Head.GetChain(), partMoves...)
		fixture.uploadParts(parts, mapSha256)
		plan := fixture.pathEpochPlanAt(epoch, epoch, commitment, mapSha256, source.Version(), source.Head.GetChain())
		fixture.requireCommitted(fixture.push(plan), source.Version()+1)
		fixture.awaitStepEights()
		fixture.foldAndCopy(epoch)
	}
	cutOver(2, 1)
	fixture.check.appendState(0, nil)
	commitment = fixture.putGenerationAt(3, sidecar.GkmCauseRemove, commitment)
	crossing := fixture.planAt(3, commitment)
	crossing.PathEpoch = 2
	crossing.Changes = append(crossing.Changes, fixture.check.change(crossing, epochPath(2, "other"), 0, crossing.BaseVersion+1))
	fixture.requireCommitted(fixture.push(crossing), crossing.BaseVersion+1)
	labels = append(labels, "other")
	cutOver(3, len(labels))
	for _, label := range labels {
		if label == "other" {
			continue
		}
		version := committedAt[label]
		if label == "a" {
			version = 2
		}
		// four writes in epoch 3, so the entry holds none of epoch 1
		for base := version; base < version+4; base += 1 {
			plan := fixture.planAt(3, commitment)
			plan.PathEpoch = 3
			plan.Changes = append(plan.Changes, fixture.check.change(plan, epochPath(3, label), base, base+1))
			fixture.requireCommitted(fixture.push(plan), plan.BaseVersion+1)
			fixture.awaitStepEights()
		}
	}
	fixture.foldRef()
	for _, label := range labels {
		if label != "other" {
			fixture.requireNumberInEpoch("two cut-overs", 3, committedAt[label], committedAt[label], 1, label)
		}
	}
	// a name that stands nowhere answers nothing, once each cut-over's map and tail show no such path
	if reply := fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(3, 1, "never")); !readReplyPlainAbsent(reply.paths[0]) {
		t.Fatalf("a path never written: %v", reply.paths[0])
	}
}

// A path that the cut-over's tail moves, the tail in parts: its versions of epoch 1 answer from the part that holds its move.
func TestReadByNumberFindsAPathInATailInParts(t *testing.T) {
	fixture := newPushFixture(t, nil)
	token := fixture.token(fixture.check.signerId)
	commitment := fixture.crossRemove(false)
	source := fixture.head()
	parts, mapSha256 := fixture.mapPartsAt(2, source.Version(), source.Head.GetChain(), []*protocol.EvsPathMove{pathEpochTestMoveAt(2, []uint64{1}, "a")})
	fixture.uploadParts(parts, mapSha256)
	creation := fixture.planAtTwo(commitment)
	fixture.create(creation, "late")
	fixture.requireCommitted(fixture.push(creation), 3)
	moves := []*protocol.EvsPathMove{}
	for _, label := range []string{"gone 1", "gone 2", "gone 3"} {
		move := pathEpochTestMove(label)
		move.SealedName = bytes.Repeat([]byte{0x5a}, 400*1024)
		moves = append(moves, move)
	}
	moves = append(moves, pathEpochTestMove("late"))
	sealed := fixture.built(fixture.pathEpochPlan(commitment, mapSha256, source.Version(), source.Head.GetChain(), moves...))
	if len(sealed.Parts) < 2 {
		t.Fatalf("CONTROL FAILED: %d parts", len(sealed.Parts))
	}
	fixture.requireCommitted(fixture.seal(token, sealed, fixture.postParts(token, sealed)), 4)
	fixture.awaitStepEights()
	fixture.foldAndCopy(2)
	for base := uint64(3); base < 8; base += 1 {
		fixture.commitInEpoch(commitment, 2, base, "late")
	}
	fixture.foldRef()
	if held := fixture.entryAt(2, "epoch 2", "late").Entry.GetVersions(); len(held) != 4 || held[3].GetCommitVersion() != 6 {
		t.Fatalf("CONTROL FAILED: the entry holds %v", held)
	}
	fixture.requireNumberInEpoch("a tail in parts", 2, 3, 3, 1, "late")

	// the tail's parts count as the map's do, each before it is read
	fixture.engine.settings.ReadPathMapMaxByteCount = 1024 * 1024
	requests := fixture.host.Blobs.WatchRequests("meta-1")
	if recorder := fixture.call(token, http.MethodPost, "/read", fixture.epochRead(2, 3, "late")); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("a tail past the bound: status %d after %v", recorder.Code, requests())
	}
}

// Changes too many to stand in their statement: the entry's oldest version tells its token path from the change list that
// its leaf place names, and each version below it is proven to its own statement's changes_root.
func TestReadByNumberAcrossACutOverOfRootedLists(t *testing.T) {
	fixture := newPushFixture(t, nil)
	commitment := fixture.crossRemove(false)
	labels := []string{"a"}
	for i := range 60 {
		labels = append(labels, fmt.Sprintf("n%02d", i))
	}
	for write := range uint64(6) {
		plan := fixture.planAtTwo(commitment)
		for i, label := range labels {
			switch {
			case i == 0:
				fixture.write(plan, 2+write, label)
			case write == 0:
				fixture.create(plan, label)
			default:
				fixture.write(plan, 2+write, label)
			}
		}
		if built := fixture.built(plan); len(built.Statement.Push.GetChangesRoot()) == 0 {
			t.Fatal("CONTROL FAILED: the list is inline")
		}
		fixture.requireCommitted(fixture.push(plan), 3+write)
		fixture.awaitStepEights()
	}
	moves := []*protocol.EvsPathMove{}
	for _, label := range labels {
		moves = append(moves, pathEpochTestMoveAt(2, []uint64{1}, label))
	}
	slices.SortFunc(moves, func(a *protocol.EvsPathMove, b *protocol.EvsPathMove) int {
		return epochTestTokenPath(a.GetNewTokenPath()).Compare(epochTestTokenPath(b.GetNewTokenPath()))
	})
	source := fixture.head()
	parts, mapSha256 := fixture.mapPartsAt(2, source.Version(), source.Head.GetChain(), moves)
	fixture.uploadParts(parts, mapSha256)
	fixture.requireCommitted(fixture.push(fixture.pathEpochPlan(commitment, mapSha256, source.Version(), source.Head.GetChain())), 9)
	fixture.awaitStepEights()
	fixture.foldAndCopy(2)
	for _, number := range []uint64{1, 2, 3, 4, 8} {
		fixture.requireNumberInEpoch("rooted", 2, number, number, 1, "a")
	}
	for _, number := range []uint64{3, 4, 8} {
		fixture.requireNumberInEpoch("rooted", 2, number, number, 1, "n59")
	}
}

// A DROP of epoch 1 is judged for a read that names epoch 2 alone as for one that names epoch 1: pending until
// not_before_ms and dropped from then on, with no content, in the entry and below it (§11.13's drops).
func TestReadByNumberAcrossACutOverJudgesDrops(t *testing.T) {
	fixture := newDropTestFixture(t, 5)
	plan, history := fixture.dropPlan(false, fixture.listedBelow(6))
	fixture.commitDrop(plan, 6)
	fixture.epochTwoOf("x")
	check := func(label string, state protocol.EvsReadPathState, held bool) {
		t.Helper()
		// 1 and 2 are below the four that the entry holds
		for number := uint64(1); number <= 5; number += 1 {
			reply := readTestOnePath(t, fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, number, "x")))
			if reply.GetState() != state || (len(reply.GetVersion().GetEntryVersion()) != 0) != held || reply.GetVersion().GetCommitVersion() != number {
				t.Errorf("%s: version %d reads %s, %d bytes of entry, committed at %d", label, number, reply.GetState(), len(reply.GetVersion().GetEntryVersion()), reply.GetVersion().GetCommitVersion())
			}
		}
		kept := readTestOnePath(t, fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, 6, "x")))
		if kept.GetState() != protocol.EvsReadPathState_EVS_READ_PATH_STATE_UNSPECIFIED || len(kept.GetVersion().GetEntryVersion()) == 0 {
			t.Errorf("%s: the kept head reads %s", label, kept.GetState())
		}
	}
	check("pending", protocol.EvsReadPathState_EVS_READ_PATH_DROP_PENDING, true)
	fixture.clockTo(time.UnixMilli(history.GetNotBeforeMs()))
	check("past not_before_ms", protocol.EvsReadPathState_EVS_READ_PATH_DROPPED, false)
}

// A DROP written after the cut-over is judged too for the older versions that the entry holds, of an epoch that the read
// doesn't name, by the path's token path at each one's place in its statement (§11.9's serve row): while the DROP is not
// folded yet, and of a removed path, whose marker holds them for good.
func TestReadByNumberJudgesALaterDropOfAnEntrysOlderEpoch(t *testing.T) {
	for _, isRemoved := range []bool{false, true} {
		fixture := newDropTestFixture(t, 4)
		fixture.epochTwoOf("x")
		commitment, x := fixture.head().Head.GetGenerationCommitment(), epochPath(2, "x")
		path := &protocol.EvsDropPath{
			Lineage:        []*protocol.EvsSourcePath{{Epoch: 2, TokenPath: x.Components()}, {Epoch: 1, TokenPath: fixture.x.Components()}},
			MapParts:       []uint32{1},
			ThroughVersion: 5, Boundary: evsDropBoundaryWritten,
		}
		if isRemoved {
			path.Boundary = evsDropBoundaryRemoved
			removal := fixture.planOnHead(2, commitment)
			removal.Changes = append(removal.Changes, fixture.check.change(removal, x, 4, 0))
			fixture.requireCommitted(fixture.push(removal), removal.BaseVersion+1)
			fixture.awaitStepEights()
			fixture.foldRef()
		}
		drop := fixture.planOnHead(2, commitment)
		drop.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_DROP)
		history := &protocol.EvsDropHistory{
			DropId: testId("later drop").Bytes(), Action: 1, NotBeforeMs: drop.TimeMs + sidecar.DefaultEvsFormatSettings().DropWindowMs(),
			Paths: []*protocol.EvsDropPath{path},
		}
		fixture.setDropBody(drop, history, [][][]byte{fixture.listedBelow(5)})
		if !isRemoved {
			drop.Changes = append(drop.Changes, &sidecar.EvsPlannedChange{
				TokenPath: x, BaseEntryVersion: 4,
				EntryVersion: fixture.check.fileEntry(drop, 5, []*protocol.EvsLocator{{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: []byte("kept head")}}),
			})
		}
		fixture.requireCommitted(fixture.postDrop(drop), drop.BaseVersion+1)
		fixture.awaitStepEights()
		if held := fixture.entryAt(2, "epoch 2", "x").Entry.GetVersions(); len(held) != 4 {
			t.Fatalf("CONTROL FAILED: removed %t, the entry holds %v", isRemoved, held)
		}
		check := func(label string, state protocol.EvsReadPathState, isServed bool) {
			t.Helper()
			for number := uint64(1); number <= 4; number += 1 {
				reply := readTestOnePath(t, fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, number, "x")))
				if reply.GetState() != state || (len(reply.GetVersion().GetEntryVersion()) != 0) != isServed || reply.GetVersion().GetCommitVersion() != number {
					t.Errorf("removed %t, %s: version %d reads %s, %d bytes of entry, committed at %d", isRemoved, label, number, reply.GetState(), len(reply.GetVersion().GetEntryVersion()), reply.GetVersion().GetCommitVersion())
				}
			}
		}
		check("pending", protocol.EvsReadPathState_EVS_READ_PATH_DROP_PENDING, true)
		fixture.clockTo(time.UnixMilli(history.GetNotBeforeMs()))
		check("past not_before_ms", protocol.EvsReadPathState_EVS_READ_PATH_DROPPED, false)
	}
}

// A replaced versionless version of epoch 1 below what the entry holds reads `collected` once its content may go, never as
// one whose content stands (§11.9's collected row).
func TestReadByNumberAcrossACutOverAnswersCollected(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.checkFormat2Pushes()
	for version := uint64(1); version <= 6; version += 1 {
		fixture.commitStaged(checkTestPath("busy"), version-1, version, fmt.Sprintf("content %d", version), version)
	}
	fixture.epochTwoOf("busy")
	fixture.clockTo(fixture.collectedFrom(6))
	for number := uint64(1); number <= 6; number += 1 {
		want := protocol.EvsReadPathState_EVS_READ_PATH_COLLECTED
		if number == 6 {
			want = protocol.EvsReadPathState_EVS_READ_PATH_STATE_UNSPECIFIED
		}
		reply := fixture.read(fixture.token(fixture.check.signerId), fixture.epochRead(2, number, "busy")).paths[0]
		if reply.GetState() != want || reply.GetVersion().GetCommitVersion() != number {
			t.Errorf("version %d reads %s, committed at %d", number, reply.GetState(), reply.GetVersion().GetCommitVersion())
		}
	}
}
