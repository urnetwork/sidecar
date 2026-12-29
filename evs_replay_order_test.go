//go:build !ios_extension

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Git refs as a store takes them, and a replay of theirs into another store that judges each push as evs does: a base
// at the version named and in the push's path epoch, and cited entries that stand, or were written over so lately that
// they are still found.
type evsReplayOrderTest struct {
	t       *testing.T
	random  *rand.Rand
	commits []*evsReplayOrderTestPush
	source  map[Id]*evsReplayOrderTestRef
	arrived map[Id]*evsReplayOrderTestRef
	order   *evsReplayOrder
	// how many versions of its ref a cited entry is found for from the one that wrote over it on
	foundCount uint64
	// the most paths that the order keeps, 0 for a million, and how many it kept at the end
	maxAheadCount int
	aheadCount    int
	// a ref that stops at a version, and how many paths the order kept then
	stoppedId        Id
	stoppedVersion   uint64
	aheadCountAtStop int
	// kept from round to round, as a move's rows
	entryVersions map[evsReseedOrderPath]uint64
	// keeps them as a re-seed does, nil for the map
	paths *evsReplayOrderPaths
}

// One ref in one of the stores.
type evsReplayOrderTestRef struct {
	refId    Id
	epoch    uint64
	pushes   []*evsReplayOrderTestPush
	versions map[evsReplayOrderTestPath]uint64
	// the ref's version that wrote a path last, by the entry version there before, 0 for one that stands
	overwritten map[evsReplayOrderTestEntry]uint64
}

// A path in one epoch.
type evsReplayOrderTestPath struct {
	epoch uint64
	path  int
}

// An entry version at a path.
type evsReplayOrderTestEntry struct {
	at      evsReplayOrderTestPath
	version uint64
}

// One commit: the ref's next version.
type evsReplayOrderTestPush struct {
	refId       Id
	version     uint64
	epoch       uint64
	beginsEpoch bool
	base        *protocol.EvsOverlay
	writes      []evsReplayOrderTestEntry
	cites       []*evsReplayOrderTestCite
}

// A cited entry version of another ref.
type evsReplayOrderTestCite struct {
	refId Id
	entry evsReplayOrderTestEntry
}

// The token path of a path.
func (self evsReplayOrderTestPath) tokenPath(refId Id) EvsTokenPath {
	digest := sha256.Sum256(fmt.Appendf(refId.Bytes(), "%d %d", self.epoch, self.path))
	tokenPath, err := ParseEvsTokenPath([][]byte{digest[:16]})
	if err != nil {
		panic(err)
	}
	return tokenPath
}

// Takes a push, or says why evs wouldn't.
func (self *evsReplayOrderTest) take(refs map[Id]*evsReplayOrderTestRef, push *evsReplayOrderTestPush) error {
	ref := refs[push.refId]
	if ref == nil {
		ref = &evsReplayOrderTestRef{
			refId: push.refId, versions: map[evsReplayOrderTestPath]uint64{}, overwritten: map[evsReplayOrderTestEntry]uint64{},
		}
	}
	if push.version != uint64(len(ref.pushes))+1 {
		return fmt.Errorf("version %d on %d", push.version, len(ref.pushes))
	}
	if push.base != nil {
		base := refs[Id(push.base.GetRefId())]
		if base == nil || uint64(len(base.pushes)) < push.base.GetVersion() {
			return fmt.Errorf("a base that isn't at version %d", push.base.GetVersion())
		}
		if base.epoch != push.epoch {
			return fmt.Errorf("in epoch %d on a base in %d", push.epoch, base.epoch)
		}
	}
	for _, cite := range push.cites {
		cited := refs[cite.refId]
		if cited == nil || cited.epoch != cite.entry.at.epoch || cited.versions[cite.entry.at] < cite.entry.version {
			return fmt.Errorf("a cited entry that doesn't stand: %+v", cite.entry)
		}
		if over := cited.overwritten[cite.entry]; over != 0 && over+self.foundCount < uint64(len(cited.pushes))+1 {
			return fmt.Errorf("an entry written over %d versions ago", uint64(len(cited.pushes))-over)
		}
	}
	refs[push.refId] = ref
	ref.pushes = append(ref.pushes, push)
	if push.beginsEpoch {
		for at, version := range ref.versions {
			if at.epoch == push.epoch-1 {
				ref.versions[evsReplayOrderTestPath{epoch: push.epoch, path: at.path}] = version
			}
		}
	}
	ref.epoch = push.epoch
	for _, write := range push.writes {
		if before := ref.versions[write.at]; before != 0 {
			ref.overwritten[evsReplayOrderTestEntry{at: write.at, version: before}] = push.version
		}
		ref.versions[write.at] = write.version
	}
	return nil
}

// Commits count pushes at the source: branches, writes that cite what stands in other refs, and path epochs.
func (self *evsReplayOrderTest) commit(count int) {
	self.t.Helper()
	for range count {
		refIds := slices.SortedFunc(func(yield func(Id) bool) {
			for refId := range self.source {
				if !yield(refId) {
					return
				}
			}
		}, Id.Cmp)
		push := &evsReplayOrderTestPush{epoch: 1, version: 1}
		var ref *evsReplayOrderTestRef
		created := uint64(0)
		if len(refIds) == 0 || len(refIds) < 8 && self.random.IntN(12) == 0 {
			binary.BigEndian.PutUint64(push.refId[:8], self.random.Uint64())
			if 0 < len(refIds) {
				base := self.source[refIds[self.random.IntN(len(refIds))]]
				created = 1 + self.random.Uint64N(uint64(len(base.pushes)))
				push.base, push.epoch = &protocol.EvsOverlay{RefId: base.refId.Bytes(), Version: created}, base.epoch
			}
		} else {
			ref = self.source[refIds[self.random.IntN(len(refIds))]]
			push.refId, push.version, push.epoch = ref.refId, uint64(len(ref.pushes))+1, ref.epoch
			if push.beginsEpoch = self.random.IntN(30) == 0; push.beginsEpoch {
				push.epoch += 1
			}
		}
		if !push.beginsEpoch {
			for range 1 + self.random.IntN(3) {
				at := evsReplayOrderTestPath{epoch: push.epoch, path: self.random.IntN(6)}
				if slices.ContainsFunc(push.writes, func(write evsReplayOrderTestEntry) bool { return write.at == at }) {
					continue
				}
				version := created + push.version
				if ref != nil {
					version = max(version, ref.versions[at]+1)
				}
				push.writes = append(push.writes, evsReplayOrderTestEntry{at: at, version: version})
			}
			for range self.random.IntN(3) {
				if len(refIds) == 0 {
					break
				}
				cited := self.source[refIds[self.random.IntN(len(refIds))]]
				at := evsReplayOrderTestPath{epoch: cited.epoch, path: self.random.IntN(6)}
				if version := cited.versions[at]; version != 0 && cited.refId != push.refId {
					push.cites = append(push.cites, &evsReplayOrderTestCite{refId: cited.refId, entry: evsReplayOrderTestEntry{at: at, version: version}})
				}
			}
		}
		if err := self.take(self.source, push); err != nil {
			self.t.Fatalf("the source refused %+v: %v", push, err)
		}
		self.commits = append(self.commits, push)
	}
}

// The refs' heads as a list has them, where commitCount pushes commit while it's read.
func (self *evsReplayOrderTest) list(commitCount int) []*evsReplayOrderTestRef {
	self.t.Helper()
	listed := []*evsReplayOrderTestRef{}
	for refId := (Id{}); ; {
		var next *evsReplayOrderTestRef
		for _, ref := range self.source {
			if 0 < ref.refId.Cmp(refId) && (next == nil || ref.refId.Cmp(next.refId) < 0) {
				next = ref
			}
		}
		if next == nil {
			return listed
		}
		refId = next.refId
		listed = append(listed, &evsReplayOrderTestRef{refId: refId, pushes: slices.Clone(next.pushes)})
		if 0 < commitCount {
			self.commit(1)
			commitCount -= 1
		}
	}
}

// One round of a move, commitCount pushes committing during each of its lists.
func (self *evsReplayOrderTest) replay(commitCount int, isFinal bool) error {
	self.t.Helper()
	self.order = newEvsReplayOrder(self, isFinal, cmp.Or(self.maxAheadCount, 1<<20))
	defer func() {
		self.aheadCount = self.order.aheadCount
		for _, ref := range self.order.refs {
			for _, pair := range ref.names {
				if pair.ahead != nil {
					// room for at least one that it no longer needs
					self.aheadCount += 1
				}
			}
		}
	}()
	settled := map[Id]uint64{}
	if !isFinal {
		for _, ref := range self.list(commitCount) {
			settled[ref.refId] = uint64(len(ref.pushes))
		}
	}
	listed := self.list(commitCount)
	for _, ref := range listed {
		sent := uint64(0)
		if arrived := self.arrived[ref.refId]; arrived != nil {
			sent = uint64(len(arrived.pushes))
		}
		if added := self.order.add(ref.refId, uint64(len(ref.pushes)), sent); !isFinal {
			added.sendThrough = settled[ref.refId]
		}
	}
	for i, ref := range self.order.refs {
		links := []evsReplayOrderLink{}
		for _, push := range listed[i].pushes {
			statement, content, _ := self.orderPush(ref, push.version)
			named, err := evsReplayOrderLinks(push.version, statement, content.Payload)
			if err != nil {
				return err
			}
			links = append(links, named...)
		}
		if err := self.order.link(ref, links, func(Id) (bool, error) { return false, nil }); err != nil {
			return err
		}
	}
	for _, ref := range self.order.refs {
		for _, push := range listed[slices.Index(self.order.refs, ref)].pushes[:ref.sent] {
			self.keep(ref, push)
		}
	}
	if err := self.order.run(self.t.Context()); err != nil {
		return err
	}
	for _, ref := range self.order.refs {
		if isFinal && ref.sent != ref.through && !ref.isStopped {
			return fmt.Errorf("ref %s stands at %d of %d", ref.refId, ref.sent, ref.through)
		}
	}
	return nil
}

// Keeps what a sent push left at its paths.
func (self *evsReplayOrderTest) keep(ref *evsReplayOrderRef, push *evsReplayOrderTestPush) {
	keep := func(at evsReplayOrderTestPath, version uint64) {
		if err := self.order.keep(ref, sha256.Sum256([]byte(at.tokenPath(ref.refId).KeyString())), version); err != nil {
			self.t.Fatal(err)
		}
	}
	if push.beginsEpoch {
		for path := range 6 {
			from := evsReplayOrderTestPath{epoch: push.epoch - 1, path: path}
			version, _ := self.orderEntryVersion(ref.refId, sha256.Sum256([]byte(from.tokenPath(ref.refId).KeyString())))
			keep(evsReplayOrderTestPath{epoch: push.epoch, path: path}, version)
		}
	}
	for _, write := range push.writes {
		keep(write.at, write.version)
	}
}

// See evsReplayOrderWalk.
func (self *evsReplayOrderTest) orderPush(ref *evsReplayOrderRef, version uint64) (*EvsStatement, *evsPushContent, error) {
	push := self.source[ref.refId].pushes[version-1]
	flags := uint32(0)
	if push.beginsEpoch {
		flags = uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH)
	}
	checked := &EvsCheckedPayload{Base: push.base}
	for _, write := range push.writes {
		checked.Changes = append(checked.Changes, &EvsCheckedChange{TokenPath: write.at.tokenPath(push.refId)})
	}
	for _, cite := range push.cites {
		checked.ReuseList = append(checked.ReuseList, &EvsReuse{
			RefId: cite.refId, EntryVersion: cite.entry.version, TokenPath: cite.entry.at.tokenPath(cite.refId),
		})
	}
	statement := &EvsStatement{Push: &protocol.EvsPush{RefId: push.refId.Bytes(), Flags: flags, PathEpoch: push.epoch}}
	return statement, &evsPushContent{Payload: checked}, nil
}

// See evsReplayOrderWalk.
func (self *evsReplayOrderTest) orderSend(ctx context.Context, ref *evsReplayOrderRef, version uint64) (bool, error) {
	if ref.refId == self.stoppedId && version == self.stoppedVersion {
		self.aheadCountAtStop = self.order.aheadCount
		return true, nil
	}
	push := self.source[ref.refId].pushes[version-1]
	if err := self.take(self.arrived, push); err != nil {
		return false, fmt.Errorf("ref %s, version %d: %w", ref.refId, version, err)
	}
	self.keep(ref, push)
	return false, nil
}

// See evsReplayOrderWalk.
func (self *evsReplayOrderTest) orderEntryVersion(refId Id, pathSha256 [sha256.Size]byte) (uint64, error) {
	path := evsReseedOrderPath{refId: refId, pathSha256: pathSha256}
	if self.paths != nil {
		return self.paths.entryVersion(path)
	}
	return self.entryVersions[path], nil
}

// See evsReplayOrderWalk.
func (self *evsReplayOrderTest) keepOrderEntryVersion(refId Id, pathSha256 [sha256.Size]byte, entryVersion uint64) error {
	path := evsReseedOrderPath{refId: refId, pathSha256: pathSha256}
	if self.paths != nil {
		return self.paths.keep(path, entryVersion)
	}
	self.entryVersions[path] = entryVersion
	return nil
}

// Histories of refs that branch, cite each other and begin path epochs arrive whole, in one walk and in rounds. In the
// rounds the source writes on while the lists are read, so a version can be missing in one that has what was written
// after it. No cited entry has to be found once it was written over.
func TestEvsReplayOrderSendsWhatEachVersionNamesFirst(t *testing.T) {
	for seed := range uint64(300) {
		for _, roundCount := range []int{0, 3} {
			test := &evsReplayOrderTest{
				t: t, random: rand.New(rand.NewPCG(seed, 1)), source: map[Id]*evsReplayOrderTestRef{}, arrived: map[Id]*evsReplayOrderTestRef{},
				entryVersions: map[evsReseedOrderPath]uint64{},
			}
			test.commit(200)
			for round := range roundCount {
				if err := test.replay(20, false); err != nil {
					t.Fatalf("seed %d, round %d: %v", seed, round, err)
				}
			}
			if err := test.replay(0, true); err != nil {
				t.Fatalf("seed %d, the last of %d rounds: %v", seed, roundCount+1, err)
			}
		}
	}
}

// The paths that the order keeps in memory are those of the versions still to come, however long the histories are: each is
// forgotten once the version that cites it was sent, or its ref stopped, and the room of a pair's paths goes with them.
func TestEvsReplayOrderForgetsWhatWasSent(t *testing.T) {
	for seed := range uint64(100) {
		for _, commitCount := range []int{400, 1200} {
			test := &evsReplayOrderTest{
				t: t, random: rand.New(rand.NewPCG(seed, 3)), source: map[Id]*evsReplayOrderTestRef{}, arrived: map[Id]*evsReplayOrderTestRef{},
				entryVersions: map[evsReseedOrderPath]uint64{}, maxAheadCount: 64,
			}
			test.commit(commitCount)
			if err := test.replay(0, true); err != nil || test.aheadCount != 0 {
				t.Fatalf("seed %d, %d commits: %d paths are kept at the end: %v", seed, commitCount, test.aheadCount, err)
			}
		}
	}
}

// A ref that stops, as one does in a re-seed whose version evs refuses, holds back no ref any more, and what its versions
// cite is forgotten with it, so that it takes none of the room of the others. Here main is held back for a citing ref, that
// one waits for a third, and the third for main.
func TestEvsReplayOrderForgetsWhatAStoppedRefCites(t *testing.T) {
	test := &evsReplayOrderTest{
		t: t, source: map[Id]*evsReplayOrderTestRef{}, arrived: map[Id]*evsReplayOrderTestRef{},
		entryVersions: map[evsReseedOrderPath]uint64{},
	}
	mainId, thirdId, citingId := Id{1}, Id{2}, Id{3}
	entry := func(path int, version uint64) evsReplayOrderTestEntry {
		return evsReplayOrderTestEntry{at: evsReplayOrderTestPath{epoch: 1, path: path}, version: version}
	}
	for _, push := range []*evsReplayOrderTestPush{
		{refId: mainId, version: 1, writes: []evsReplayOrderTestEntry{entry(0, 1)}},
		{refId: mainId, version: 2, writes: []evsReplayOrderTestEntry{entry(1, 2)}},
		{refId: thirdId, version: 1, writes: []evsReplayOrderTestEntry{entry(0, 1)}, cites: []*evsReplayOrderTestCite{{refId: mainId, entry: entry(1, 2)}}},
		{
			refId: citingId, version: 1, writes: []evsReplayOrderTestEntry{entry(0, 1)},
			cites: []*evsReplayOrderTestCite{{refId: mainId, entry: entry(0, 1)}, {refId: thirdId, entry: entry(0, 1)}},
		},
	} {
		push.epoch = 1
		if err := test.take(test.source, push); err != nil {
			t.Fatal(err)
		}
	}
	test.stoppedId, test.stoppedVersion = citingId, 1
	err := test.replay(0, true)
	if test.aheadCountAtStop == 0 {
		t.Fatal("CONTROL FAILED: nothing that the ref cites was read ahead")
	}
	if err != nil || test.aheadCount != 0 {
		t.Fatalf("%d paths are kept at the end: %v", test.aheadCount, err)
	}
}

// While nothing is written during a list, no round goes past an entry that a version still to come cites: such a version
// can wait for the next round behind a path epoch of its own ref. Here a cited entry isn't found any more once it was
// written over.
func TestEvsReplayOrderRoundsHoldWhatAWaitingVersionCites(t *testing.T) {
	for seed := range uint64(300) {
		for _, betweenCount := range []int{0, 40} {
			test := &evsReplayOrderTest{
				t: t, random: rand.New(rand.NewPCG(seed, 2)), source: map[Id]*evsReplayOrderTestRef{}, arrived: map[Id]*evsReplayOrderTestRef{},
				entryVersions: map[evsReseedOrderPath]uint64{},
			}
			test.commit(400)
			for round := range 3 {
				if err := test.replay(0, false); err != nil {
					t.Fatalf("seed %d, round %d, %d commits between rounds: %v", seed, round, betweenCount, err)
				}
				test.commit(betweenCount)
			}
			if err := test.replay(0, true); err != nil {
				t.Fatalf("seed %d, the last round, %d commits between rounds: %v", seed, betweenCount, err)
			}
		}
	}
}
