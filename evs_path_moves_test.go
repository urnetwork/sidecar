//go:build !ios_extension

package sidecar

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A ref whose paths go through three path epochs: files written in epoch 1, a cut-over at version 3 whose map has two parts,
// and one at version 6. A path's names are written with their epoch in front, so d/a is 1d/1a, 2d/2a and 3d/3a.
type evsTestEpochHistory struct {
	t      *testing.T
	mirror *EvsMirrorStore
	refId  Id
	// the versions from 1 on
	changes    [][]*EvsCheckedChange
	statements map[uint64]*EvsVerifiedStatement
	tails      map[uint64][][]byte
}

// The token path of a slash path in epoch.
func evsTestEpochPath(path string, epoch string) EvsTokenPath {
	tokenPath := EvsTokenPath{}
	for _, name := range bytes.Split([]byte(path), []byte("/")) {
		tokenPath = append(tokenPath, evsTestToken(epoch+string(name)))
	}
	return tokenPath
}

// A move of a path into epoch, its source epochs newest first.
func evsTestEpochMove(path string, epoch string, sources ...string) *protocol.EvsPathMove {
	move := &protocol.EvsPathMove{NewTokenPath: evsTestEpochPath(path, epoch).Components(), SealedName: []byte("sealed")}
	for _, source := range sources {
		move.Sources = append(move.Sources, &protocol.EvsSourcePath{
			Epoch: uint64(source[0] - '0'), TokenPath: evsTestEpochPath(path, source).Components(),
		})
	}
	return move
}

// Has version begin epoch: its map's parts, which the mirror holds, and its tail.
func (self *evsTestEpochHistory) cutOver(version uint64, epoch uint64, parts [][]*protocol.EvsPathMove, tail []*protocol.EvsPathMove) {
	t := self.t
	t.Helper()
	mapSha256 := evsTestBytes("map", 32)
	for i, moves := range parts {
		body, err := proto.Marshal(&protocol.EvsPathMap{
			RepoId: self.mirror.repoId.Bytes(), RefId: self.refId.Bytes(), Parts: uint32(len(parts)), Part: uint32(i + 1), PathEpoch: epoch,
			SourceVersion: version - 1, SourceChain: evsTestBytes("chain", 32), Moves: moves,
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := proto.Marshal(&bridge.Signed{
			Type: uint32(bridge.SignedType_SIGNED_EVS_PATH_MAP), SignerId: NewId().Bytes(), Body: body, Signature: bytes.Repeat([]byte{7}, 64),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := self.mirror.Put(EvsMirrorMapPartKey(self.refId, epoch, mapSha256, uint32(i+1)), bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, move := range tail {
		item, err := proto.Marshal(move)
		if err != nil {
			t.Fatal(err)
		}
		self.tails[version] = append(self.tails[version], item)
	}
	self.statements[version] = &EvsVerifiedStatement{Version: version, Statement: &EvsStatement{Push: &protocol.EvsPush{
		Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH), PathEpoch: epoch, PathMapSha256: mapSha256,
	}}}
}

func newEvsTestEpochHistory(t *testing.T) *evsTestEpochHistory {
	t.Helper()
	const off, on = protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS, protocol.EvsVersioning_EVS_VERSIONING_KEPT
	mirror, err := newEvsMirrorStore(newEvsTestStore(t), evsTestId("epoch repo"))
	if err != nil {
		t.Fatal(err)
	}
	mirror.keepContents = true
	self := &evsTestEpochHistory{
		t: t, mirror: mirror, refId: evsTestId("epoch ref"), statements: map[uint64]*EvsVerifiedStatement{}, tails: map[uint64][][]byte{},
	}
	change := func(path string, epoch string, versioning protocol.EvsVersioning, chain ...string) *EvsCheckedChange {
		written := evsTestHistoryChange(t, "a", versioning, chain...)
		written.TokenPath = evsTestEpochPath(path, epoch)
		return written
	}
	self.changes = [][]*EvsCheckedChange{
		{
			change("over", "1", off, "k5:over"), change("removed", "1", off, "k5:removed"), change("d/e/below", "1", off, "k5:below"),
			change("stands", "1", off, "k5:stands"), change("chunks", "1", off, "k5:kept", "k5:dropped"), change("on", "1", off, "k5:on"),
			change("renamed", "1", off, "k5:renamed"), change("last", "1", off, "k5:last"), change("unmoved", "1", off, "k5:unmoved"),
		},
		{change("late", "1", off, "k5:late")},
		{},
		{
			change("over", "2", off, "k5:over2"), change("removed", "2", off), change("chunks", "2", off, "k5:kept", "k5:chunks2"),
			change("on", "2", on, "k1:on"), change("renamed", "2", off), change("target", "2", off, "k5:renamed"),
			change("late", "2", off, "k5:late2"),
		},
		{change("d", "2", off), change("target", "2", off)},
		{},
		{change("last", "3", off, "k5:last3"), change("on", "3", on, "k1:on3")},
	}
	root := &protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 1}}}
	self.cutOver(3, 2, [][]*protocol.EvsPathMove{
		{root, evsTestEpochMove("chunks", "2", "1"), evsTestEpochMove("d", "2", "1"), evsTestEpochMove("d/e", "2", "1"), evsTestEpochMove("d/e/below", "2", "1"), evsTestEpochMove("last", "2", "1"), evsTestEpochMove("on", "2", "1")},
		{evsTestEpochMove("over", "2", "1"), evsTestEpochMove("removed", "2", "1"), evsTestEpochMove("renamed", "2", "1"), evsTestEpochMove("stands", "2", "1")},
	}, []*protocol.EvsPathMove{evsTestEpochMove("late", "2", "1")})
	self.cutOver(6, 3, [][]*protocol.EvsPathMove{
		{evsTestEpochMove("chunks", "3", "2", "1"), evsTestEpochMove("last", "3", "2", "1"), evsTestEpochMove("on", "3", "2", "1"), evsTestEpochMove("stands", "3", "2", "1")},
	}, nil)
	return self
}

// What a version's checked records say.
func (self *evsTestEpochHistory) checked(version uint64) *EvsCheckedPayload {
	return &EvsCheckedPayload{Changes: self.changes[version-1], TailMoves: self.tails[version]}
}

// The versionless content that a later version replaced, in the epoch that it was written in or in a later one. The rest
// stands: its path is as it was, nothing says where it went, or a versioned version took it over.
var evsTestEpochReplaced = []struct {
	label    string
	path     string
	version  uint64
	replaced bool
}{
	{label: "over", path: "over", version: 1, replaced: true},
	{label: "removed", path: "removed", version: 1, replaced: true},
	{label: "below", path: "d/e/below", version: 1, replaced: true},
	{label: "stands", path: "stands", version: 1},
	{label: "dropped", path: "chunks", version: 1, replaced: true},
	{label: "last", path: "last", version: 1, replaced: true},
	{label: "late", path: "late", version: 2, replaced: true},
	{label: "unmoved", path: "unmoved", version: 1},
}

// The changes held in memory, by which a mirror's walk, its look for lost segments and its check go, follow each path from
// epoch to epoch.
func TestEvsPathChangesFollowAPathOverPathEpochs(t *testing.T) {
	history := newEvsTestEpochHistory(t)
	all, followed := newEvsPathChanges(), newEvsFollowedPathChanges()
	for i := range history.changes {
		version := uint64(i + 1)
		for _, changes := range []*evsPathChanges{all, followed} {
			changes.note(version, history.changes[i])
			if changes == followed {
				for _, c := range evsTestEpochReplaced {
					if c.version == version {
						followed.follow(evsTestEpochPath(c.path, "1").KeyString(), version)
					}
				}
			}
			if statement := history.statements[version]; statement != nil {
				if err := changes.noteMoves(history.mirror, history.refId, statement, history.checked(version)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, c := range evsTestEpochReplaced {
		for name, changes := range map[string]*evsPathChanges{"all": all, "followed": followed} {
			if replaced := changes.replacedSince(c.version, evsTestEpochPath(c.path, "1").KeyString()); replaced != c.replaced {
				t.Errorf("%s, %s: replaced %t", c.label, name, replaced)
			}
		}
	}
	// what epoch 2 wrote stands in epoch 3 where nothing replaced it there
	if all.replacedSince(4, evsTestEpochPath("over", "2").KeyString()) {
		t.Error("the version that replaced a path counts as replaced itself")
	}
}

// A re-seed's history: content counts as let go of with its file whichever epoch replaced it, and a versioned version of a
// later epoch that took a versionless one's content over keeps it.
func TestEvsReseedFollowsAPathOverPathEpochs(t *testing.T) {
	source := newEvsTestEpochHistory(t)
	history, contents := newEvsReseedHistory(), map[uint64]*evsReseedContent{}
	for i := range source.changes {
		version := uint64(i + 1)
		checked := source.checked(version)
		if version <= 2 {
			for _, c := range evsTestEpochReplaced {
				if c.version == version {
					checked.NewObjects = append(checked.NewObjects, &EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: evsTestBytes(c.label, 32)})
				}
			}
		}
		contents[version] = newEvsReseedContent(version, checked)
		history.note(version, checked)
		if statement := source.statements[version]; statement != nil {
			if err := history.changes.noteMoves(source.mirror, source.refId, statement, checked); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range evsTestEpochReplaced {
		if collected := contents[c.version].collected(evsTestBytes(c.label, 32), history); collected != c.replaced {
			t.Errorf("%s: taken for collected: %t", c.label, collected)
		}
	}
	if contents[1].collected(evsTestBytes("on", 32), history) {
		t.Error("what a versioned version of epoch 2 names is taken for collected")
	}
	// chunks that epoch 2's version names on, and a rename in epoch 2 to a path that is removed later
	if contents[1].collected(evsTestBytes("kept", 32), history) || !contents[1].collected(evsTestBytes("renamed", 32), history) {
		t.Error("what a version of epoch 2 went on with isn't judged by that version")
	}
}

// The rows of a store's move say the same, and a file under its token path of a later epoch is no rename.
func TestStorageMigrationFollowsAPathOverPathEpochs(t *testing.T) {
	history := newEvsTestEpochHistory(t)
	history.mirror.migrationReplay = true
	log := &evsMigrationLog{store: history.mirror.store, repoId: history.mirror.repoId, refId: history.refId}
	for i := range history.changes {
		version := uint64(i + 1)
		checked := history.checked(version)
		if err := log.index(version, &evsPushContent{Payload: checked}); err != nil {
			t.Fatal(err)
		}
		if statement := history.statements[version]; statement != nil {
			// a move that stopped indexes the version again
			for range 2 {
				if err := log.indexMoves(history.mirror, statement, checked); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	want := map[string]bool{"kept": false, "on": false, "renamed": true, "over2": false, "chunks2": false, "late2": false, "last3": false}
	for _, c := range evsTestEpochReplaced {
		want[c.label] = c.replaced
	}
	for label, isReplaced := range want {
		if replaced, err := history.mirror.migrationReplaced(EvsMirrorSegmentKey(evsTestBytes(label, 32))); err != nil || replaced != isReplaced {
			t.Errorf("%s: replaced %t, %v", label, replaced, err)
		}
	}
	// a chunk that a version of epoch 2 went on with goes with the file, removed in epoch 3
	removal := evsTestHistoryChange(t, "a", protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
	removal.TokenPath = evsTestEpochPath("chunks", "3")
	if err := log.index(8, &evsPushContent{Payload: &EvsCheckedPayload{Changes: []*EvsCheckedChange{removal}}}); err != nil {
		t.Fatal(err)
	}
	if replaced, err := history.mirror.migrationReplaced(EvsMirrorSegmentKey(evsTestBytes("kept", 32))); err != nil || !replaced {
		t.Errorf("a chunk that epoch 2's version went on with, once the file is removed: replaced %t, %v", replaced, err)
	}
}

// A map that the mirror lacks in part says nothing, so what a path named before it stays needed.
func TestEvsPathChangesTakeNothingFromAMapThatIsNotHeldWhole(t *testing.T) {
	history := newEvsTestEpochHistory(t)
	statement := history.statements[3]
	if err := history.mirror.Remove(EvsMirrorMapPartKey(history.refId, 2, statement.Statement.Push.GetPathMapSha256(), 2)); err != nil {
		t.Fatal(err)
	}
	changes := newEvsPathChanges()
	for i := range history.changes[:5] {
		version := uint64(i + 1)
		changes.note(version, history.changes[i])
		if version == 3 {
			if err := changes.noteMoves(history.mirror, history.refId, statement, history.checked(version)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for path, replaced := range map[string]bool{"d/e/below": true, "over": false, "late": false} {
		if got := changes.replacedSince(2, evsTestEpochPath(path, "1").KeyString()); got != replaced {
			t.Errorf("%s: replaced %t", path, got)
		}
	}
}
