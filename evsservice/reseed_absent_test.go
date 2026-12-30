// What a re-seeded version comes back without, and what of it is lost (reseed_absent.go, read_absent.go, repo_lost.go;
// DESIGN §11.13's re-seed row; D-EVS-17; owner decision 1612): a version whose versionless content no device holds
// commits, reads provisional and then lost, and is named to the device that sent the history and in repo/, which the
// recovery's close reads into the audit record; another device's copy of it mends that; a later version, or a DROP in
// the ref's own history, explains it; a DROP's versions say in their records which DROP took them; and no push of a
// writer's own carries lost content on.

package evsservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What the version's record says it came back without, nil where neither the record nor its window entry says so.
func (self *reseedFixture) absentAt(version uint64) *protocol.EvsReseedAbsent {
	self.t.Helper()
	entry := windowEntryAt(self.head().Head, version)
	if entry == nil {
		self.t.Fatalf("no window entry at %d", version)
	}
	return reseedTestAbsent(self.t, version, entry, self.recordAt(self.check.refId, version))
}

func reseedTestAbsent(t *testing.T, version uint64, entry *sidecar.EvsWindowEntry, record *sidecar.EvsBatchRecord) *protocol.EvsReseedAbsent {
	t.Helper()
	if entry.ContentAbsent() != (len(record.Absent) != 0) {
		t.Fatalf("version %d: its window entry says absent %t, its record holds %d bytes of it", version, entry.ContentAbsent(), len(record.Absent))
	}
	if len(record.Absent) == 0 {
		return nil
	}
	absent, err := sidecar.DecodeEvsReseedAbsent(record.Absent)
	if err != nil {
		t.Fatal(err)
	}
	return absent
}

// Whether repo/ names the ref as one that came back without some of its content.
func (self *reseedFixture) namedLost() bool {
	self.t.Helper()
	repo := self.repoObject()
	if repo.GetLostRefsMore() || 1 < len(repo.GetLostRefIds()) {
		self.t.Fatalf("repo/ names %d refs, and more %t", len(repo.GetLostRefIds()), repo.GetLostRefsMore())
	}
	return len(repo.GetLostRefIds()) == 1 && bytes.Equal(repo.GetLostRefIds()[0], self.check.refId.Bytes())
}

// How a read of x answers at version, 0 the newest.
func (self *reseedFixture) stateOf(version uint64) protocol.EvsReadPathState {
	self.t.Helper()
	reply := self.readVersion(checkTestPath("x"), version).paths[0]
	if len(reply.GetVersion().GetEntryVersion()) == 0 {
		self.t.Fatalf("version %d of x is served without its entry version", version)
	}
	return reply.GetState()
}

// The test the decision asks for: the newest version of a versionless path comes back, no later version of the path and
// no DROP in its history, and its content is absent. The person's device hears that it is lost, and which it is, evs
// keeps it for the audit record, and no read takes it for content that is there, dropped or replaced.
func TestReseededVersionWithoutItsVersionlessContentIsLost(t *testing.T) {
	history, firstId, secondId := reseedFormat2Overwrite(t)
	fixture := newReseedFixture(t)
	fixture.takeArrivals()
	result, ref := fixture.format2Device(history, 2).reseedFormat2()
	if ref.Stopped != nil || ref.EndError != nil || ref.Version != 2 || ref.Chain != history.chains[1] {
		t.Fatalf("the walk ended at %d, stopped by %v, its end %v", ref.Version, ref.Stopped, ref.EndError)
	}
	if result.CollectedCount != 1 || result.LackingCount != 1 || result.SegmentCount != 0 {
		t.Fatalf("%d segments sent, %d collected, %d lacking", result.SegmentCount, result.CollectedCount, result.LackingCount)
	}
	if ref.LostCount != 1 || len(ref.Lost) != 1 {
		t.Fatalf("%d versions lost, %d named", ref.LostCount, len(ref.Lost))
	}
	lost := ref.Lost[0]
	if lost.Version != 2 || lost.PathVersion != 2 || lost.PathEpoch != 1 || !lost.TokenPath.Equal(checkTestPath("x")) ||
		lost.Reason != protocol.EvsLossReason_EVS_LOSS_NOT_REPLACED {
		t.Fatalf("lost: %+v", lost)
	}
	if result.Whole() || !result.Returned() {
		t.Fatalf("a re-seed that lost a version is whole %t, returned %t", result.Whole(), result.Returned())
	}

	// both versions say what they came without; the first is explained by the second
	if from := fixture.head().Head.GetAbsentFrom(); from != 1 {
		t.Fatalf("the head names absent content from %d", from)
	}
	for version, segmentId := range map[uint64][32]byte{1: firstId, 2: secondId} {
		absent := fixture.absentAt(version)
		if len(absent.GetSegments()) != 1 || !bytes.Equal(absent.GetSegments()[0].GetSegmentId(), segmentId[:]) ||
			len(absent.GetSegments()[0].GetDropPushId()) != 0 || len(absent.GetElidedDrops()) != 0 || absent.GetUnlisted() {
			t.Errorf("version %d's record says it lacks %v", version, absent)
		}
	}
	if !fixture.namedLost() {
		t.Error("repo/ does not name the ref for the recovery's close")
	}

	if state := fixture.stateOf(0); state != protocol.EvsReadPathState_EVS_READ_PATH_PROVISIONAL {
		t.Errorf("while the re-seed runs, the newest version reads %s", state)
	}
	fixture.clock.Advance(3 * time.Minute)
	if state := fixture.stateOf(1); state != protocol.EvsReadPathState_EVS_READ_PATH_COLLECTED {
		t.Errorf("the replaced version reads %s", state)
	}
	fixture.gate(false)
	if state := fixture.stateOf(0); state != protocol.EvsReadPathState_EVS_READ_PATH_LOST {
		t.Errorf("once re-seeding is off, the newest version reads %s", state)
	}
	if state := fixture.stateOf(1); state != protocol.EvsReadPathState_EVS_READ_PATH_COLLECTED {
		t.Errorf("once re-seeding is off, the replaced version reads %s", state)
	}
}

// Another device that holds the content still sends it, with nothing changed at the head: what evs said was lost is so
// no more, for the asking device, in repo/ and for a reader.
func TestReseedOfAnotherDeviceMendsWhatWasLost(t *testing.T) {
	history, _, secondId := reseedFormat2Overwrite(t)
	fixture := newReseedFixture(t)
	fixture.takeArrivals()
	if _, ref := fixture.format2Device(history, 2).reseedFormat2(); ref.LostCount != 1 {
		t.Fatalf("%d versions lost: %v", ref.LostCount, ref.EndError)
	}
	chain := fixture.head().Head.GetChain()
	result, ref := fixture.format2Device(history, 2, secondId).reseedFormat2()
	if !result.Whole() || ref.LostCount != 0 || len(ref.Lost) != 0 || result.LackingCount != 0 {
		t.Fatalf("the other device's walk: %d lost, %d lacking, stopped by %v, its end %v", ref.LostCount, result.LackingCount, ref.Stopped, ref.EndError)
	}
	if !bytes.Equal(chain, fixture.head().Head.GetChain()) || !fixture.segmentStored(secondId) {
		t.Fatal("the content came with another head, or not at all")
	}
	if fixture.namedLost() {
		t.Error("repo/ still names the ref")
	}
	if state := fixture.stateOf(0); state != protocol.EvsReadPathState_EVS_READ_PATH_STATE_UNSPECIFIED {
		t.Errorf("the version whose content came reads %s", state)
	}
	fixture.gate(false)
	if state := fixture.stateOf(0); state != protocol.EvsReadPathState_EVS_READ_PATH_STATE_UNSPECIFIED {
		t.Errorf("after the re-seed the version reads %s", state)
	}
}

// A replaced version's absent content is no loss, and leaves repo/ as it was.
func TestReseedOfReplacedContentLosesNothing(t *testing.T) {
	history, firstId, secondId := reseedFormat2Overwrite(t)
	fixture := newReseedFixture(t)
	fixture.takeArrivals()
	result, ref := fixture.format2Device(history, 2, secondId).reseedFormat2()
	if !result.Whole() || ref.LostCount != 0 {
		t.Fatalf("%d lost, stopped by %v, its end %v", ref.LostCount, ref.Stopped, ref.EndError)
	}
	if absent := fixture.absentAt(1); len(absent.GetSegments()) != 1 || !bytes.Equal(absent.GetSegments()[0].GetSegmentId(), firstId[:]) {
		t.Errorf("the replaced version's record says it lacks %v", absent)
	}
	if absent := fixture.absentAt(2); absent != nil {
		t.Errorf("the newest version's record says it lacks %v", absent)
	}
	if fixture.namedLost() {
		t.Error("repo/ names a ref that lost nothing")
	}
}

// The end of a ref's re-seed answers for the head it names alone, and signs nothing: another head is 409 BASE_STALE,
// which changes nothing.
func TestReseedEndAnswersForItsHeadAlone(t *testing.T) {
	history, _, _ := reseedFormat2Overwrite(t)
	fixture := newReseedFixture(t)
	fixture.takeArrivals()
	if _, ref := fixture.format2Device(history, 2).reseedFormat2(); ref.Version != 2 {
		t.Fatalf("the walk ended at %d, stopped by %v", ref.Version, ref.Stopped)
	}
	end := func(version uint64, chain [32]byte) *protocol.EvsReseedRequest {
		return &protocol.EvsReseedRequest{End: &protocol.EvsReseedEnd{RefId: fixture.check.refId.Bytes(), Version: version, Chain: chain[:]}}
	}
	requireRefusal(t, fixture.reseed(end(1, history.chains[0])), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	requireRefusal(t, fixture.reseed(end(2, history.chains[0])), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	recorder := fixture.reseed(end(2, history.chains[1]))
	reply := &protocol.EvsPushReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), reply); recorder.Code != http.StatusOK || err != nil {
		t.Fatalf("the end at the head: status %d, %v", recorder.Code, err)
	}
	if reply.GetVersion() != 2 || reply.GetLosses().GetCount() != 1 || len(reply.GetLosses().GetLosses()) != 1 {
		t.Fatalf("the end at the head answers %v", reply)
	}
	if object, err := fixture.engine.reseedStatementAt(fixture.ctx, fixture.cluster, fixture.check.repoId, fixture.check.refId); err != nil || object != nil {
		t.Fatalf("an end left a statement of %d bytes: %v", len(object), err)
	}
}

// A push of a writer's own that names a lost segment is refused with its path, so its device writes the file whole;
// one that brings the segment, one over another version and one whose segment stands go on.
func TestNoPushCarriesLostContentOn(t *testing.T) {
	history, _, secondId := reseedFormat2Overwrite(t)
	fixture := newReseedFixture(t)
	fixture.takeArrivals()
	if _, ref := fixture.format2Device(history, 2).reseedFormat2(); ref.LostCount != 1 {
		t.Fatalf("%d versions lost: %v", ref.LostCount, ref.EndError)
	}
	x := checkTestPath("x")
	entryBytes := fixture.check.versionedEntry(fixture.plan(), 3, protocol.EvsVersioning_EVS_VERSIONING_KEPT,
		&protocol.EvsLocator{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: secondId[:]})
	entrySha256 := sha256.Sum256(entryBytes)
	view := func(newest uint64, introduced ...*sidecar.EvsNewObject) *PushView {
		return &PushView{
			Head: fixture.head().Head,
			Payload: &sidecar.EvsCheckedPayload{NewObjects: introduced, Changes: []*sidecar.EvsCheckedChange{{
				Change: &protocol.EvsChange{BaseEntryVersion: newest, EntrySha256: entrySha256[:]}, TokenPath: x, EntryVersion: entryBytes,
			}}},
			Paths: map[string]*PathRead{x.KeyString(): {Newest: &EvsNewest{Exists: true, Version: newest, CommitVersion: newest}}},
		}
	}
	attempt := &pushAttempt{engine: fixture.engine, ctx: fixture.ctx, cluster: fixture.cluster, repoId: fixture.check.repoId, refId: fixture.check.refId}
	refusal := attempt.checkCitesHeld(view(2))
	requireCheckRefusal(t, "a push over the lost version", refusal, EvsCheckReasonSegmentGone)
	if refusal != nil && (len(refusal.Paths) != 1 || !refusal.Paths[0].Equal(x)) {
		t.Errorf("the refusal names %d paths", len(refusal.Paths))
	}
	requireCheckPass(t, "a push that brings the segment", attempt.checkCitesHeld(view(2, &sidecar.EvsNewObject{
		Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, Id: secondId[:],
	})))

	unmarked := view(2)
	unmarked.Head = proto.Clone(unmarked.Head).(*protocol.EvsHead)
	unmarked.Head.AbsentFrom = 0
	requireCheckPass(t, "a push on a ref that lacks nothing", attempt.checkCitesHeld(unmarked))

	if result, ref := fixture.format2Device(history, 2, secondId).reseedFormat2(); !result.Whole() {
		t.Fatalf("the other device's walk: %d lost, stopped by %v", ref.LostCount, ref.Stopped)
	}
	requireCheckPass(t, "a push over a version whose content came", attempt.checkCitesHeld(view(2)))
}

// A re-seeded version that cites a segment seg/ lacks needs the DROP that lists the version where a kind-1 locator
// names it, else the call is refused with the path; one that kind-5 locators alone name is marked.
func TestReseedCitesOfWhatIsGone(t *testing.T) {
	check := newCheckFixture(t)
	x := checkTestPath("x")
	proof := &reseedDrop{statement: &sidecar.EvsStatement{Push: &protocol.EvsPush{PushId: testId("cite drop").Bytes()}}}
	heldId, goneId := sha256.Sum256([]byte("held")), sha256.Sum256([]byte("gone"))
	segment, versionless := uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT)
	for _, c := range []struct {
		name    string
		kind    uint32
		proof   *reseedDrop
		refused bool
	}{
		{name: "kept content with its DROP", kind: segment, proof: proof},
		{name: "kept content with none", kind: segment, refused: true},
		{name: "versionless content with none", kind: versionless},
	} {
		attempt := &pushAttempt{reseed: &reseedAttempt{citedHeld: map[[sha256.Size]byte]bool{heldId: true, goneId: false}}}
		// the push reuses another ref's version, whose own mark this head does not show
		view := &PushView{RepoId: check.repoId, Paths: map[string]*PathRead{}, Reuses: []*ReuseRead{{Reuse: &sidecar.EvsReuse{RefId: check.refId}}}}
		entry := &protocol.EvsEntryVersion{Version: 2, Chain: []*protocol.EvsLocator{{Kind: c.kind, Id: heldId[:]}, {Kind: c.kind, Id: goneId[:]}, {Kind: c.kind, Id: goneId[:]}}}
		absent := &reseedAbsentContent{}
		refusal := attempt.checkReseedCited(view, x, entry, c.proof, map[[sha256.Size]byte]bool{}, map[[sha256.Size]byte]bool{}, absent)
		if c.refused {
			requireCheckRefusal(t, c.name, refusal, EvsCheckReasonSegmentGone)
			if refusal != nil && (len(refusal.Paths) != 1 || !refusal.Paths[0].Equal(x)) {
				t.Errorf("%s: the refusal names %d paths", c.name, len(refusal.Paths))
			}
			continue
		}
		requireCheckPass(t, c.name, refusal)
		if len(absent.segments) != 1 || !bytes.Equal(absent.segments[0].GetSegmentId(), goneId[:]) {
			t.Fatalf("%s: %d segments marked", c.name, len(absent.segments))
		}
		if marked := absent.segments[0].GetDropPushId(); (c.proof != nil) != (len(marked) != 0) || (c.proof != nil && !bytes.Equal(marked, proof.statement.Push.GetPushId())) {
			t.Errorf("%s: the mark names the DROP %x", c.name, marked)
		}
	}
}

// What a DROP after the version explains, and why the rest is lost.
func TestReseedLossesByTheirDrops(t *testing.T) {
	fixture := newCheckFixture(t)
	x := checkTestPath("x")
	// a DROP of x's versions 1 and 2
	view := dropTestView(t, fixture, nil)
	drop := &DropBody{Version: 5, Lists: dropTestLists(t, fixture, view)}
	void := map[sidecar.Id]bool{drop.DropId(): true}
	notReplaced, missing := protocol.EvsLossReason_EVS_LOSS_NOT_REPLACED, protocol.EvsLossReason_EVS_LOSS_DROP_MISSING
	cancelled := protocol.EvsLossReason_EVS_LOSS_DROP_CANCELLED
	for _, c := range []struct {
		name        string
		version     uint64
		pathVersion uint64
		path        sidecar.EvsTokenPath
		proven      bool
		drops       []*DropBody
		void        map[sidecar.Id]bool
		reason      protocol.EvsLossReason
	}{
		{name: "listed", version: 2, pathVersion: 2, path: x, proven: true, drops: []*DropBody{drop}},
		{name: "listed, though no DROP came with it", version: 2, pathVersion: 2, path: x, drops: []*DropBody{drop}},
		{name: "whose DROP never came", version: 2, pathVersion: 2, path: x, proven: true, reason: missing},
		{name: "whose DROP was called off", version: 2, pathVersion: 2, path: x, proven: true, drops: []*DropBody{drop}, void: void, reason: cancelled},
		{name: "written after the DROP", version: 6, pathVersion: 2, path: x, proven: true, drops: []*DropBody{drop}, reason: missing},
		{name: "past the DROP's versions", version: 4, pathVersion: 3, path: x, drops: []*DropBody{drop}, reason: notReplaced},
		{name: "of another path", version: 2, pathVersion: 2, path: checkTestPath("y"), drops: []*DropBody{drop}, reason: notReplaced},
	} {
		loss := &openLoss{proven: c.proven, loss: &ReseedLoss{Version: c.version, PathEpoch: 1, TokenPath: c.path, PathVersion: c.pathVersion}}
		explained := loss.judge(c.drops, c.void)
		if explained != (c.reason == protocol.EvsLossReason_EVS_LOSS_REASON_UNSPECIFIED) || (!explained && loss.loss.Reason != c.reason) {
			t.Errorf("a version %s: explained %t, by %s", c.name, explained, loss.loss.Reason)
		}
	}
}

// What of a later version replaces lost content: the path written again or removed, a directory above it removed, or
// the content named in its record's purge list from another epoch. Kept content is never replaced.
func TestReseedLossesByWhatReplacedThem(t *testing.T) {
	path, segmentId := checkTestPath("dir", "x"), sha256.Sum256([]byte("replaced content"))
	written, removed := &protocol.EvsChange{EntrySha256: segmentId[:]}, &protocol.EvsChange{}
	changes := func(tokenPath sidecar.EvsTokenPath, change *protocol.EvsChange) []*sidecar.EvsCheckedChange {
		return []*sidecar.EvsCheckedChange{{Change: change, TokenPath: tokenPath}}
	}
	purge := func(candidate *protocol.EvsPurgeCandidate) *protocol.EvsPurgeList {
		return &protocol.EvsPurgeList{Candidates: []*protocol.EvsPurgeCandidate{candidate}}
	}
	for _, c := range []struct {
		name     string
		later    *lossVersion
		replaced bool
	}{
		{name: "the path written", later: &lossVersion{epoch: 1, changes: changes(path, written)}, replaced: true},
		{name: "the path removed", later: &lossVersion{epoch: 1, changes: changes(path, removed)}, replaced: true},
		{name: "its directory removed", later: &lossVersion{epoch: 1, changes: changes(checkTestPath("dir"), removed)}, replaced: true},
		{name: "its directory written", later: &lossVersion{epoch: 1, changes: changes(checkTestPath("dir"), written)}},
		{name: "another path written", later: &lossVersion{epoch: 1, changes: changes(checkTestPath("dir", "y"), written)}},
		{name: "the path's token in another epoch", later: &lossVersion{epoch: 2, changes: changes(path, written)}},
		{name: "the content purged in another epoch", later: &lossVersion{epoch: 2, purge: purge(&protocol.EvsPurgeCandidate{SegmentIds: [][]byte{segmentId[:]}})}, replaced: true},
		{name: "the staged content purged", later: &lossVersion{epoch: 2, purge: purge(&protocol.EvsPurgeCandidate{StagedSegmentIds: [][]byte{segmentId[:]}})}, replaced: true},
		{name: "a marked purge list", later: &lossVersion{epoch: 2, purge: &protocol.EvsPurgeList{Marked: true}}},
	} {
		loss := &openLoss{versionless: true, loss: &ReseedLoss{Version: 1, PathEpoch: 1, TokenPath: path, PathVersion: 1, segmentIds: [][sha256.Size]byte{segmentId}}}
		if replaced := c.later.replaces(loss); replaced != c.replaced {
			t.Errorf("%s replaces it: %t", c.name, replaced)
		}
		if loss.versionless = false; c.later.replaces(loss) {
			t.Errorf("%s replaces kept content", c.name)
		}
	}
}

// What a record's absent content says of each version its push wrote: the ones naming an absent segment, every one that
// names a segment where the record lists none, and one that came as zeros.
func TestReseedLossesOfARecord(t *testing.T) {
	absentId, heldId, dropId := sha256.Sum256([]byte("absent")), sha256.Sum256([]byte("held")), testId("lost drop")
	pushId := testId("the record's push")
	marshal := func(entry *protocol.EvsEntryVersion) []byte {
		t.Helper()
		// every entry names its push, one that stands in for a dropped one too (evsStandInElided)
		entry.PushId = testId("loss push").Bytes()
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		return entryBytes
	}
	entryOf := func(version uint64, versioning protocol.EvsVersioning, ids ...[32]byte) []byte {
		entry := &protocol.EvsEntryVersion{Version: version, PushId: pushId.Bytes(), Versioning: uint32(versioning)}
		kind := protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT
		if versioning != protocol.EvsVersioning_EVS_VERSIONING_KEPT {
			kind = protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT
		}
		for _, id := range ids {
			entry.Chain = append(entry.Chain, &protocol.EvsLocator{Kind: uint32(kind), Id: id[:]})
		}
		return marshal(entry)
	}
	kept, off := protocol.EvsVersioning_EVS_VERSIONING_KEPT, protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS
	change := func(label string, entryBytes []byte) *sidecar.EvsCheckedChange {
		entrySha256 := sha256.Sum256(entryBytes)
		return &sidecar.EvsCheckedChange{Change: &protocol.EvsChange{EntrySha256: entrySha256[:]}, TokenPath: checkTestPath(label), EntryVersion: entryBytes}
	}
	elidedSha256 := sha256.Sum256([]byte("the entry a DROP took"))
	version := &lossVersion{version: 7, epoch: 2, changes: []*sidecar.EvsCheckedChange{
		change("kept", entryOf(3, kept, heldId, absentId)),
		change("whole", entryOf(4, kept, heldId)),
		change("off", entryOf(5, off, absentId)),
		change("elided", marshal(&protocol.EvsEntryVersion{Version: 6, PushId: pushId.Bytes(), Chain: []*protocol.EvsLocator{{
			Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Id: elidedSha256[:],
		}}})),
		{Change: &protocol.EvsChange{}, TokenPath: checkTestPath("removed")},
	}}
	names := func(absent *protocol.EvsReseedAbsent) []string {
		t.Helper()
		version.absent = absent
		losses, err := version.lacks()
		if err != nil {
			t.Fatal(err)
		}
		found := []string{}
		for _, loss := range losses {
			if loss.loss.Version != 7 || loss.loss.PathEpoch != 2 {
				t.Errorf("a loss at %d in epoch %d", loss.loss.Version, loss.loss.PathEpoch)
			}
			found = append(found, fmt.Sprintf("%d versionless=%t proven=%t segments=%d", loss.loss.PathVersion, loss.versionless, loss.proven, len(loss.loss.segmentIds)))
		}
		return found
	}
	proven := names(&protocol.EvsReseedAbsent{Segments: []*protocol.EvsAbsentSegment{{SegmentId: absentId[:], DropPushId: dropId.Bytes()}}, ElidedDrops: [][]byte{dropId.Bytes()}})
	if want := []string{
		"3 versionless=false proven=true segments=1", "5 versionless=true proven=true segments=1", "6 versionless=false proven=true segments=0",
	}; !slices.Equal(proven, want) {
		t.Errorf("a listed record's versions: %q", proven)
	}
	unlisted := names(&protocol.EvsReseedAbsent{Unlisted: true})
	if want := []string{
		"3 versionless=false proven=false segments=2", "4 versionless=false proven=false segments=1",
		"5 versionless=true proven=false segments=1", "6 versionless=false proven=true segments=0",
	}; !slices.Equal(unlisted, want) {
		t.Errorf("an unlisted record's versions: %q", unlisted)
	}
	if none := names(nil); len(none) != 0 {
		t.Errorf("a version with no absent content: %q", none)
	}
}

// repo/ names a lost ref once, forgets it once nothing of it is lost, and past its bound says for good that there were
// more, changing nothing else.
func TestRepoNamesItsLostRefs(t *testing.T) {
	object := &protocol.EvsRepoObject{RepoId: testId("lost repo").Bytes(), Format: 2, State: protocol.EvsRepoState_EVS_REPO_ACTIVE}
	step := func(refId sidecar.Id, lost bool) bool {
		t.Helper()
		next, err := decideLostRef(refId, lost)(&EvsRepoRead{Object: object})
		if err != nil {
			t.Fatal(err)
		}
		if next == nil {
			return false
		}
		if next == object {
			t.Fatal("the read object was changed in place")
		}
		object = next
		return true
	}
	refId := func(i int) sidecar.Id { return testId(fmt.Sprintf("lost ref %d", i)) }
	if step(refId(0), false) {
		t.Error("a ref that was not named was cleared")
	}
	for i := range sidecar.EvsRepoLostRefMaxCount {
		if !step(refId(i), true) || step(refId(i), true) {
			t.Fatalf("ref %d was not named once", i)
		}
	}
	if object.GetLostRefsMore() || len(object.GetLostRefIds()) != sidecar.EvsRepoLostRefMaxCount {
		t.Fatalf("at the bound: %d refs, and more %t", len(object.GetLostRefIds()), object.GetLostRefsMore())
	}
	past := refId(sidecar.EvsRepoLostRefMaxCount)
	if !step(past, true) || step(past, true) || !object.GetLostRefsMore() || len(object.GetLostRefIds()) != sidecar.EvsRepoLostRefMaxCount {
		t.Fatalf("past the bound: %d refs, and more %t", len(object.GetLostRefIds()), object.GetLostRefsMore())
	}
	if !step(refId(1), false) || step(refId(1), false) || !object.GetLostRefsMore() || len(object.GetLostRefIds()) != sidecar.EvsRepoLostRefMaxCount-1 {
		t.Fatalf("one cleared: %d refs, and more %t", len(object.GetLostRefIds()), object.GetLostRefsMore())
	}
	if object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || object.GetFormat() != 2 || !bytes.Equal(object.GetRepoId(), testId("lost repo").Bytes()) {
		t.Errorf("the rest of repo/ changed: %v", object)
	}
}

// What the site's record of the ref's version says it came back without, and the head's first such version.
func (self *dropIndexClientWorld) absentAt(refId sidecar.Id, version uint64) (*protocol.EvsReseedAbsent, *protocol.EvsHead) {
	t := self.t
	t.Helper()
	cluster, err := self.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	head, err := self.engine.heads.ReadCluster(self.ctx, cluster, self.repoId, refId)
	if err != nil {
		t.Fatal(err)
	}
	entry := windowEntryAt(head.Head, version)
	if entry == nil {
		t.Fatalf("no window entry at %d", version)
	}
	record, err := self.engine.readRecordAt(self.ctx, cluster, self.repoId, refId, entry.Place)
	if err != nil {
		t.Fatal(err)
	}
	return reseedTestAbsent(t, version, entry, record), head.Head
}

// The refs repo/ of the site names as come back without some of their content.
func (self *dropIndexClientWorld) lostRefIds() [][]byte {
	self.t.Helper()
	cluster, err := self.host.Blobs.Cluster("meta-1")
	if err != nil {
		self.t.Fatal(err)
	}
	read, err := self.engine.repos.ReadFresh(self.ctx, cluster, self.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	return read.Object.GetLostRefIds()
}

// The push id of the DROP the site committed at version.
func (self *dropIndexClientWorld) dropPushId(refId sidecar.Id, version uint64) []byte {
	t := self.t
	t.Helper()
	cluster, err := self.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	head, err := self.engine.heads.ReadCluster(self.ctx, cluster, self.repoId, refId)
	if err != nil {
		t.Fatal(err)
	}
	entry := windowEntryAt(head.Head, version)
	if entry == nil || !entry.Drop() {
		t.Fatalf("version %d is no DROP", version)
	}
	return entry.PushId.Bytes()
}

// A mirror made after the drop's job holds none of the dropped content, and each dropped version comes back saying so,
// under the DROP that took it. Its history explains all of it, so nothing is lost.
func TestReseedMarksWhatADropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	world.dropAndWriteOn(preview)
	if deleted := world.deleteDroppedSegments(written); deleted != len(written) {
		t.Fatalf("the job deletes %d of the dropped versions' %d segments", deleted, len(written))
	}
	next, result := world.checkReseeded(world.mirrored(), nil, 3, contents[2])
	refId := result.Refs[0].RefId
	dropPushId := next.dropPushId(refId, 4)
	for version := uint64(1); version <= 3; version += 1 {
		absent, head := next.absentAt(refId, version)
		if len(absent.GetSegments()) != 1 || absent.GetUnlisted() || len(absent.GetElidedDrops()) != 0 ||
			!bytes.Equal(absent.GetSegments()[0].GetDropPushId(), dropPushId) || !written[SegmentKey(next.repoId, [32]byte(absent.GetSegments()[0].GetSegmentId()))] {
			t.Errorf("version %d says it lacks %v", version, absent)
		}
		if head.GetAbsentFrom() != 1 {
			t.Errorf("the head names absent content from %d", head.GetAbsentFrom())
		}
	}
	if absent, _ := next.absentAt(refId, 4); absent != nil {
		t.Errorf("the DROP's own version says it lacks %v", absent)
	}
	if result.LostCount() != 0 || len(next.lostRefIds()) != 0 {
		t.Errorf("%d versions lost, %d refs named, of what a DROP took", result.LostCount(), len(next.lostRefIds()))
	}
}

// The same of small files, whose entries come as zeros, in a one-part push's record as in the seal's of one in parts.
func TestReseedMarksTheEntriesADropTook(t *testing.T) {
	t.Log("in one part")
	{
		world := newDropIndexClientWorld(t)
		preview := world.historyAndPreview()
		entries := world.entriesOf(3)
		world.dropAndWriteOn(preview)
		next, result := world.checkReseeded(world.mirrored(), entries, 3, "gamma")
		refId := result.Refs[0].RefId
		dropPushId := next.dropPushId(refId, 5)
		for version := uint64(1); version <= 3; version += 1 {
			absent, _ := next.absentAt(refId, version)
			if len(absent.GetSegments()) != 0 || len(absent.GetElidedDrops()) != 1 || !bytes.Equal(absent.GetElidedDrops()[0], dropPushId) {
				t.Errorf("version %d says it lacks %v", version, absent)
			}
		}
		if result.LostCount() != 0 || len(next.lostRefIds()) != 0 {
			t.Errorf("%d versions lost, %d refs named", result.LostCount(), len(next.lostRefIds()))
		}
	}
	t.Log("in parts")
	{
		world := newDropIndexClientWorld(t)
		_, preview := world.partsAndPreview()
		world.dropAndWriteOn(preview)
		next, result := world.checkReseeded(world.mirrored(), nil, 2, "beta")
		refId := result.Refs[0].RefId
		absent, _ := next.absentAt(refId, 1)
		if len(absent.GetElidedDrops()) != 1 || !bytes.Equal(absent.GetElidedDrops()[0], next.dropPushId(refId, 3)) {
			t.Errorf("the push in parts says it lacks %v", absent)
		}
		if result.LostCount() != 0 {
			t.Errorf("%d versions lost", result.LostCount())
		}
	}
}

// The person's side of a loss: the walk names the file, the alarm is raised for it, a read waits while the content may
// still come and says that it is lost once it can't, history shows it beside the version, the other files read, and the
// next write is whole and reads back.
func TestALostVersionIsNamedToThePerson(t *testing.T) {
	world := newDropIndexClientWorld(t)
	random := rand.New(rand.NewPCG(3, 4))
	contentOf := func() []byte {
		content := make([]byte, 200000)
		for i := range content {
			content[i] = byte(random.IntN(256))
		}
		return content
	}
	write := func(repo *sidecar.EvsRepo, path string, content []byte, options *sidecar.EvsWriteOptions) {
		t.Helper()
		if _, err := repo.WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: path, Content: bytes.NewReader(content), Options: options}}}); err != nil {
			t.Fatal(err)
		}
	}
	on := &sidecar.EvsWriteOptions{Versioning: sidecar.EvsVersioningOn}
	off := &sidecar.EvsWriteOptions{Versioning: sidecar.EvsVersioningOff}
	write(world.repo, "kept.txt", []byte("kept"), on)
	write(world.repo, "video.bin", contentOf(), off)
	mirror := world.mirrored()
	entry, err := parseEvsEntryVersion(world.fileEntry(world.payloadEntries(1)))
	if err != nil {
		t.Fatal(err)
	}
	removed := 0
	for _, locator := range entry.GetChain() {
		if evsLocatorNamesSegment(locator) {
			if err := mirror.Store().Remove(sidecar.EvsMirrorSegmentKey(locator.GetId())); err != nil {
				t.Fatal(err)
			}
			removed += 1
		}
	}
	if removed == 0 {
		t.Fatal("the versionless file names no segment")
	}

	next := world.nextSite(t)
	alarmed := []string{}
	next.clientArgs.Emit = func(event sidecar.SidecarEvent) {
		if event.Kind == sidecar.SidecarEventEvsAlarm && event.EvsAlarm == sidecar.SidecarEvsAlarmMissingSegment {
			alarmed = append(alarmed, event.Path)
		}
	}
	repo := next.secondDevice(t).Repo(next.repoId)
	result, err := repo.Reseed(next.ctx, &sidecar.EvsReseedArgs{Mirror: mirror.Store()})
	if err != nil {
		t.Fatal(err)
	}
	ref := result.Refs[0]
	if ref.Stopped != nil || ref.EndError != nil || ref.Version != 2 || len(ref.Lost) != 1 || result.Whole() {
		t.Fatalf("the walk ended at %d with %d lost, stopped by %v, its end %v", ref.Version, len(ref.Lost), ref.Stopped, ref.EndError)
	}
	// the push was made on version 1 of the ref, and the first version of a new path is one past that
	if lost := ref.Lost[0]; lost.Path != "video.bin" || lost.Version != 2 || lost.PathVersion != 2 || lost.Words() != "no device that sent this history holds it" {
		t.Errorf("lost: %+v, %s", lost, lost.Words())
	}
	if !slices.Equal(alarmed, []string{"video.bin"}) {
		t.Errorf("alarmed of %q", alarmed)
	}
	if named := next.lostRefIds(); len(named) != 1 || !bytes.Equal(named[0], ref.RefId.Bytes()) {
		t.Errorf("repo/ names %d refs", len(named))
	}

	stateOf := func() string {
		t.Helper()
		history, err := repo.History(next.ctx, &sidecar.EvsReadArgs{Path: "video.bin"})
		if err != nil || len(history.Versions) != 1 {
			t.Fatalf("the lost file's history: %+v, %v", history, err)
		}
		if version := history.Versions[0]; version.Version != ref.Lost[0].PathVersion || version.CommitVersion != ref.Lost[0].Version {
			t.Errorf("history shows version %d of push %d, and version %d of push %d is named as lost", version.Version, version.CommitVersion, ref.Lost[0].PathVersion, ref.Lost[0].Version)
		}
		return history.Versions[0].State
	}
	read := func(path string) ([]byte, error) {
		out := &bytes.Buffer{}
		_, err := repo.ReadHead(next.ctx, &sidecar.EvsReadArgs{Path: path}, out)
		return out.Bytes(), err
	}
	if _, err := read("video.bin"); !errors.Is(err, sidecar.ErrEvsContentProvisional) || errors.Is(err, sidecar.ErrEvsObjectMissing) {
		t.Errorf("a read while the content may still come: %v", err)
	}
	if state := stateOf(); state != sidecar.EvsVersionStateProvisional {
		t.Errorf("history says %q while the content may still come", state)
	}
	if content, err := read("kept.txt"); err != nil || string(content) != "kept" {
		t.Errorf("the file beside it: %q, %v", content, err)
	}

	if err := next.host.Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%q]}\n", next.networkId.String())); err != nil {
		t.Fatal(err)
	}
	repo = next.secondDevice(t).Repo(next.repoId)
	if _, err := read("video.bin"); !errors.Is(err, sidecar.ErrEvsContentLost) || !errors.Is(err, sidecar.ErrEvsObjectMissing) {
		t.Errorf("a read once it can't come: %v", err)
	}
	if state := stateOf(); state != sidecar.EvsVersionStateLost {
		t.Errorf("history says %q once it can't come", state)
	}

	again := contentOf()
	write(repo, "video.bin", again, off)
	if content, err := read("video.bin"); err != nil || !bytes.Equal(content, again) {
		t.Errorf("the file written again reads %d bytes: %v", len(content), err)
	}
}

// The entries of the one-part push the site committed as its index-th, from 0.
func (self *dropIndexClientWorld) payloadEntries(index int) [][]byte {
	self.t.Helper()
	entries, err := sidecar.EvsEntryVersionItems(self.posted[index], false)
	if err != nil {
		self.t.Fatal(err)
	}
	return entries
}
