package evsservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A mirror of the world's repo on a device of its own, synced.
func (self *dropIndexClientWorld) mirrored() *sidecar.EvsMirror {
	t := self.t
	t.Helper()
	mirror, err := sidecar.NewEvsMirror(self.secondDevice(t), self.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.resync(mirror)
	return mirror
}

func (self *dropIndexClientWorld) resync(mirror *sidecar.EvsMirror) {
	self.t.Helper()
	synced, err := mirror.Sync(self.ctx)
	if err != nil || synced.MissingCount != 0 {
		self.t.Fatalf("a mirror's sync: %+v, %v", synced, err)
	}
}

// Every object the site's store holds, by key.
func (self *dropIndexClientWorld) objects() map[string][]byte {
	t := self.t
	t.Helper()
	metadata, err := self.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	contents, err := self.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	objects := map[string][]byte{}
	self.objectsOf(metadata, objects)
	self.objectsOf(contents, objects)
	return objects
}

func (self *dropIndexClientWorld) objectsOf(cluster sidecar.BlobCluster, objects map[string][]byte) {
	t := self.t
	t.Helper()
	for after := ""; ; {
		infos, following, err := cluster.List(self.ctx, "", after, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, info := range infos {
			object, err := cluster.Get(self.ctx, info.Key)
			if err != nil {
				t.Fatal(err)
			}
			objects[info.Key], err = io.ReadAll(object.Body)
			object.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
		if !following {
			return
		}
		after = infos[len(infos)-1].Key
	}
}

// The keys of the segments the site's store holds.
func (self *dropIndexClientWorld) segments() map[string]bool {
	self.t.Helper()
	keys := map[string]bool{}
	for key := range self.objects() {
		if strings.HasPrefix(key, segmentKeyPrefix) {
			keys[key] = true
		}
	}
	return keys
}

// Writes a.txt three times with content segments hold, answered, and files the drop's dry run of the versions.
func (self *dropIndexClientWorld) segmentsAndPreview() ([]string, *sidecar.EvsDropPreview) {
	t := self.t
	t.Helper()
	contents := []string{}
	// seeded, so the content is cut into the same segments on every run
	random := rand.New(rand.NewPCG(1, 2))
	for range 3 {
		content := make([]byte, 200000)
		for i := range content {
			content[i] = 'a' + byte(random.IntN(26))
		}
		contents = append(contents, string(content))
		if _, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: "a.txt", Content: bytes.NewReader(content)}}}); err != nil {
			t.Fatal(err)
		}
	}
	self.resolver.preview = &DropPreviewResolveResult{
		Paths:           []*protocol.EvsDropPreviewPath{{ListMatch: true, Count: 3, Linked: true}},
		SnapshotVersion: 3,
	}
	preview, err := self.repo.DropHistoryPreview(self.ctx, &sidecar.EvsDropPreviewArgs{Paths: []string{"a.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	return contents, preview
}

// The site holds one segment, that of the version the DROP wrote again, and none of written, which the dropped ones name.
func (self *dropIndexClientWorld) checkKeptSegment(written map[string]bool) {
	self.t.Helper()
	held := self.segments()
	for key := range held {
		if written[key] {
			self.t.Errorf("the site holds a dropped version's segment %s", key)
		}
	}
	if len(held) != 1 {
		self.t.Errorf("the site holds %d segments", len(held))
	}
}

// Deletes the written segments the entry version the DROP kept does not name, as the drop's job does: how many.
func (self *dropIndexClientWorld) deleteDroppedSegments(written map[string]bool) int {
	t := self.t
	t.Helper()
	cluster, err := self.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	kept := map[string]bool{}
	for _, posted := range self.posted {
		entries, err := sidecar.EvsEntryVersionItems(posted, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, entryBytes := range entries {
			entry, err := parseEvsEntryVersion(entryBytes)
			if err != nil {
				t.Fatal(err)
			}
			if entry.GetVersion() != 4 {
				continue
			}
			for _, locator := range entry.GetChain() {
				if len(locator.GetId()) == 32 {
					kept[SegmentKey(self.repoId, [32]byte(locator.GetId()))] = true
				}
			}
		}
	}
	if len(kept) == 0 {
		t.Fatal("the kept head names no segment")
	}
	count := 0
	for key := range written {
		if kept[key] {
			continue
		}
		if err := cluster.Delete(self.ctx, key); err != nil {
			t.Fatal(err)
		}
		count += 1
	}
	return count
}

// The entry version of the one file a push wrote, of its entries.
func (self *dropIndexClientWorld) fileEntry(entries [][]byte) []byte {
	self.t.Helper()
	files := slices.DeleteFunc(slices.Clone(entries), func(entryBytes []byte) bool {
		entry, err := parseEvsEntryVersion(entryBytes)
		return err != nil || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE)
	})
	if len(files) != 1 {
		self.t.Fatalf("%d files' entry versions in a push of one", len(files))
	}
	return files[0]
}

// The entry versions of a.txt the site committed at the first count versions of the ref, as they were sent.
func (self *dropIndexClientWorld) entriesOf(count int) [][]byte {
	t := self.t
	t.Helper()
	entries := [][]byte{}
	for _, posted := range self.posted[:count] {
		payload, err := sidecar.EvsEntryVersionItems(posted, false)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, self.fileEntry(payload))
	}
	return entries
}

// The lost site's history, from mirror, at a new one: whole, each of entries' bytes nowhere in it, and each reader of
// whole records answering as at the lost site.
func (self *dropIndexClientWorld) checkReseeded(mirror *sidecar.EvsMirror, entries [][]byte, count int, newest string) (*dropIndexClientWorld, *sidecar.EvsReseedResult) {
	t := self.t
	t.Helper()
	next := self.nextSite(t)
	result, err := next.repo.Reseed(next.ctx, &sidecar.EvsReseedArgs{Mirror: mirror.Store()})
	if err != nil {
		t.Fatalf("reseed: %v", err)
	}
	for _, ref := range result.Refs {
		if ref.Stopped != nil || ref.Version != ref.MirrorVersion {
			t.Fatalf("a ref went to %d of %d: %v", ref.Version, ref.MirrorVersion, ref.Stopped)
		}
	}
	if !result.Whole() {
		t.Fatalf("slots evs did not take: %+v", result.Slots)
	}
	for key, object := range next.objects() {
		for i, entry := range entries {
			if bytes.Contains(object, entry) {
				t.Errorf("%s holds the entry of dropped version %d", key, i+1)
			}
		}
	}
	next.clock.Advance(1)
	next.checkDroppedVersionReaders(next.mirrored(), count, newest)
	return next, result
}

// A site's history re-seeds past what a DROP took (DESIGN §11.13's re-seed row; EVS2-M10-22), from a mirror of the store
// the erasure ran in, which holds the versions as zeros.
func TestReseedGoesPastDroppedVersions(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	entries := world.entriesOf(3)
	world.dropAndWriteOn(preview)
	world.checkReseeded(world.mirrored(), entries, 3, "gamma")
}

// A mirror that copied the versions before the DROP, and never learned that the DROP was done, gives their content back:
// a cancel that this device never saw may have called the DROP off. The versions read dropped at the new site all the
// same, whose DROP takes them there.
func TestReseedGivesBackWhatADropMayNotHaveTaken(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	entries := world.entriesOf(3)
	early := world.mirrored()
	world.dropAndWriteOn(preview)
	world.resync(early)
	next, _ := world.checkReseeded(early, nil, 3, "gamma")
	objects := next.objects()
	for i, entry := range entries {
		held := false
		for _, object := range objects {
			held = held || bytes.Contains(object, entry)
		}
		if !held {
			t.Errorf("the entry of dropped version %d, which the mirror holds, did not come back", i+1)
		}
	}
}

// Answers for the repo's drops that each is done.
type dropsDoneTransport struct {
	next    http.RoundTripper
	dropIds []sidecar.Id
}

func (self *dropsDoneTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/drops") {
		return self.next.RoundTrip(request)
	}
	reply := &protocol.EvsDropsReply{}
	for _, dropId := range self.dropIds {
		reply.Drops = append(reply.Drops, &protocol.EvsDropStatus{DropId: dropId.Bytes(), State: protocol.EvsDropState_EVS_DROP_DONE})
	}
	replyBytes, err := proto.Marshal(reply)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(replyBytes)), Request: request}, nil
}

// A store that says the DROP is done there is given nothing again that its job deleted, whatever the mirror still holds.
func TestReseedWithholdsWhatADropDoneThereTook(t *testing.T) {
	for _, segments := range []bool{false, true} {
		world := newDropIndexClientWorld(t)
		var preview *sidecar.EvsDropPreview
		entries := [][]byte{}
		if segments {
			_, preview = world.segmentsAndPreview()
		} else {
			preview = world.historyAndPreview()
			entries = world.entriesOf(3)
		}
		written := world.segments()
		early := world.mirrored()
		world.dropAndWriteOn(preview)
		world.resync(early)
		drops, err := world.repo.Drops(world.ctx, &sidecar.EvsDropsArgs{})
		if err != nil || len(drops) != 1 {
			t.Fatalf("%d drops: %v", len(drops), err)
		}
		next := world.nextSite(t)
		next.clientArgs.Transport = &dropsDoneTransport{next: next, dropIds: []sidecar.Id{sidecar.Id(drops[0].Status.GetDropId())}}
		result, err := next.secondDevice(t).Repo(next.repoId).Reseed(next.ctx, &sidecar.EvsReseedArgs{Mirror: early.Store()})
		if err != nil || !result.Whole() {
			t.Fatalf("the re-seed: %+v, %v", result, err)
		}
		for key, object := range next.objects() {
			for i, entry := range entries {
				if bytes.Contains(object, entry) {
					t.Errorf("%s holds the entry of dropped version %d again", key, i+1)
				}
			}
		}
		if segments {
			next.checkKeptSegment(written)
			if len(written) != 3 || result.DroppedCount != len(written) {
				t.Errorf("%d of the dropped versions' %d segments withheld", result.DroppedCount, len(written))
			}
		}
	}
}

// A DROP's job deleted a slot that only a version it took names. A device that kept the slot sends it again under that
// version: evs refuses it by name, also once its table forgot the DROP, and takes one that another version names, or that the
// DROP took nothing of since its job refused it.
func TestReseedRefusesASlotADropTook(t *testing.T) {
	fixture := newReseedFixture(t)
	repoId := fixture.check.repoId
	slotId, slotObject, slot := eraseTestSlot(t, "dropped", 1)
	named := fixture.keptWithSlot(slotId, slotObject, slot, "a")
	fixture.requireCommitted(fixture.reseed(named), 1)
	keptId, keptObject, kept := eraseTestSlot(t, "kept", 1)
	namedKept := fixture.keptWithSlot(keptId, keptObject, kept, "b")
	fixture.requireCommitted(fixture.reseed(namedKept), 2)

	statement, err := sidecar.ParseEvsStatement(named.GetStatement())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := sidecar.EvsCheckRecordPayload(statement, named.GetPayload())
	if err != nil || len(payload.Changes) != 1 {
		t.Fatalf("the version's payload: %+v, %v", payload, err)
	}
	dropId, jobId := testId("the drop of a"), testId("the job of a")
	void := func(dropId sidecar.Id) {
		t.Helper()
		if _, err := fixture.engine.drops.Update(fixture.paidContext(), fixture.cluster, repoId, func(state *DropTableState, now time.Time) (bool, error) {
			state.Voids = append(state.Voids, &DropVoidRecord{DropId: dropId, State: DropStateRefusedMismatch})
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	void(testId("another drop"))
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	drops := []*DropListDrop{{DropId: dropId, RefId: fixture.check.refId, Version: 3, PushId: testId("the push of the drop of a")}}
	rows := []DropListRow{{EntrySha256: [32]byte(payload.Changes[0].Change.GetEntrySha256())}}
	if _, err := segmentCluster.PutIfNoneMatch(fixture.ctx, DropFileKey(repoId, jobId, DropFileList, 0), EncodeDropListFile(repoId, jobId, 0, drops, rows), nil); err != nil {
		t.Fatal(err)
	}

	requireRefusal(t, fixture.reseedSlot(named, slotId, slot), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_DROPPED)
	if indexes := fixture.slotIndexes(slotId); indexes != nil {
		t.Fatalf("the slot the DROP took stands again: keys %v", indexes)
	}
	if recorder := fixture.reseedSlot(namedKept, keptId, kept); recorder.Code != http.StatusOK {
		t.Fatalf("status %d (%s) for a slot of another version", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	void(dropId)
	if recorder := fixture.reseedSlot(named, slotId, slot); recorder.Code != http.StatusOK {
		t.Fatalf("status %d (%s) for a slot of a DROP that took nothing", recorder.Code, refusalOf(t, recorder).GetCode())
	}
}

// The same of a push in parts, from a mirror whose parts hold the zeros and from one that holds the versions whole.
func TestReseedGoesPastDroppedVersionsOfAPushInParts(t *testing.T) {
	world := newDropIndexClientWorld(t)
	early, preview := world.partsAndPreview()
	world.dropAndWriteOn(preview)
	world.resync(early)
	for _, mirror := range []*sidecar.EvsMirror{early, world.mirrored()} {
		world.checkReseeded(mirror, nil, 2, "beta")
	}
}

// Versions whose content segments hold: a new site takes the history with every segment the mirror still holds, and with
// that of the version the DROP wrote again alone from the mirror of a store whose job deleted the others.
func TestReseedGoesPastDroppedSegments(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	early := world.mirrored()
	world.dropAndWriteOn(preview)
	world.resync(early)

	fromEarly, result := world.checkReseeded(early, nil, 3, contents[2])
	held := fromEarly.segments()
	for key := range written {
		if !held[key] {
			t.Errorf("the segment %s, which the mirror holds, did not come back", key)
		}
	}
	if len(written) != 3 || len(held) != len(written)+1 || result.DroppedCount != 0 {
		t.Fatalf("the site holds %d segments of %d written before the DROP, %d left out", len(held), len(written), result.DroppedCount)
	}
	if deleted := world.deleteDroppedSegments(written); deleted != len(written) {
		t.Fatalf("the job deletes %d of the dropped versions' %d segments", deleted, len(written))
	}
	fromLate, result := world.checkReseeded(world.mirrored(), nil, 3, contents[2])
	fromLate.checkKeptSegment(written)
	if result.DroppedCount != len(written) {
		t.Fatalf("%d of the dropped versions' %d segments left out, of a mirror made after the job", result.DroppedCount, len(written))
	}
}

// A version written on one that a DROP took names content of it, and all that the new site holds of the base is its
// stand-in, which names no content but still the base's hash. So nothing is asked of what such a version names, be its
// base the path's newest version or a source it reuses; one written on a version the site does hold is held to it.
func TestReseedTakesAVersionWrittenOverADroppedOne(t *testing.T) {
	check := newCheckFixture(t)
	marshal := func(entry *protocol.EvsEntryVersion) []byte {
		t.Helper()
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		return entryBytes
	}
	pushId := testId("the push of a dropped version")
	baseSha256, segmentId := sha256.Sum256([]byte("the dropped version")), sha256.Sum256([]byte("its segment"))
	entryOf := func(version uint64, locator *protocol.EvsLocator) *protocol.EvsEntryVersion {
		return &protocol.EvsEntryVersion{Version: version, PushId: pushId.Bytes(), Chain: []*protocol.EvsLocator{locator}}
	}
	inline := uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE)
	standIn := entryOf(1, &protocol.EvsLocator{Kind: inline, Id: baseSha256[:]})
	held := entryOf(1, &protocol.EvsLocator{Kind: inline, Inline: []byte("content")})
	written := marshal(entryOf(2, &protocol.EvsLocator{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: segmentId[:]}))
	writtenSha256 := sha256.Sum256(written)
	tokenPath := sidecar.EvsTokenPath{{1}}
	// seg/ still holds the segment
	attempt := &pushAttempt{needsFormat2: true, reseed: &reseedAttempt{citedHeld: map[[sha256.Size]byte]bool{segmentId: true}}}
	for _, c := range []struct {
		name   string
		newest *protocol.EvsEntryVersion
		reuses []*ReuseRead
		taken  bool
	}{
		{name: "on a dropped version", newest: standIn, taken: true},
		{name: "reusing a dropped version", newest: held, taken: true, reuses: []*ReuseRead{{
			Reuse: &sidecar.EvsReuse{RefId: check.refId, EntryVersion: 1}, EntryVersion: standIn,
		}}},
		{name: "on a version held", newest: held},
	} {
		view := &PushView{
			RepoId:    check.repoId,
			Statement: &sidecar.EvsStatement{Push: &protocol.EvsPush{RefId: check.refId.Bytes(), SignerSidecarId: check.signerId.Bytes()}},
			Payload: &sidecar.EvsCheckedPayload{Changes: []*sidecar.EvsCheckedChange{{
				Change: &protocol.EvsChange{BaseEntryVersion: 1, EntrySha256: writtenSha256[:]}, TokenPath: tokenPath, EntryVersion: written,
			}}},
			Paths: map[string]*PathRead{tokenPath.KeyString(): {Newest: &EvsNewest{
				Exists: true, Version: 1, IndexVersion: &protocol.EvsIndexVersion{EntryVersion: marshal(c.newest)},
			}}},
			Reuses: c.reuses,
		}
		citations, _, refusal := evsCitationsWith(view, nil, nil)
		requireCheckPass(t, c.name+", its citations", refusal)
		if c.taken {
			requireCheckPass(t, c.name, attempt.checkReseedObjects(view))
			if len(citations) != 0 {
				t.Errorf("%s: %d citations asked of the dropped version", c.name, len(citations))
			}
			continue
		}
		requireCheckRefusal(t, c.name, attempt.checkReseedObjects(view), EvsCheckReasonSegmentUnknown)
		if len(citations) != 1 {
			t.Errorf("%s: %d citations", c.name, len(citations))
		}
	}

	view := &PushView{Paths: map[string]*PathRead{tokenPath.KeyString(): {Newest: &EvsNewest{
		Exists: true, Version: 1, IndexVersion: &protocol.EvsIndexVersion{EntryVersion: marshal(standIn)},
	}}}}
	if entrySha256, refusal := evsPathNewestEntryHash(view, tokenPath); refusal != nil || !bytes.Equal(entrySha256, baseSha256[:]) {
		t.Errorf("the hash of a dropped newest version: %x, %v", entrySha256, refusal)
	}
}

// A new site refuses zeros whose DROP the call does not carry, and one carried that lists other versions.
func TestReseedRefusesZerosNoDropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	world.dropAndWriteOn(preview)
	mirror := world.mirrored()
	for name, change := range map[string]func(body *protocol.EvsReseedRequest){
		"with no DROP": func(body *protocol.EvsReseedRequest) { body.Drops = nil },
		"with a DROP whose body is another": func(body *protocol.EvsReseedRequest) {
			for _, drop := range body.Drops {
				drop.Body = append(bytes.Clone(drop.Body), 0)
			}
		},
		"with a push that is no DROP": func(body *protocol.EvsReseedRequest) {
			for _, drop := range body.Drops {
				drop.Statement = body.Statement
			}
		},
	} {
		next := world.nextSite(t)
		changing := &reseedChangingTransport{next: next, change: change}
		next.clientArgs.Transport = changing
		result, err := next.secondDevice(t).Repo(next.repoId).Reseed(next.ctx, &sidecar.EvsReseedArgs{Mirror: mirror.Store()})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Refs) != 1 || result.Refs[0].Version != 0 || !sidecar.IsEvsRefusal(result.Refs[0].Stopped, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID) {
			t.Errorf("zeros %s went in: %+v", name, result.Refs[0])
		}
		if changing.dropCount == 0 {
			t.Errorf("no call carried a DROP to send %s", name)
		}
	}
}

// Zeros a mirror holds where no DROP of its history took anything end the walk before evs is asked.
func TestReseedSendsNoZerosOfAMirrorNoDropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	pushId := world.dropAndWriteOn(preview)
	mirror := world.mirrored()
	key := sidecar.EvsMirrorRecordKey(pushId, 0)
	reader, err := mirror.Store().Open(key)
	if err != nil {
		t.Fatal(err)
	}
	recordBytes, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	record, tail, err := sidecar.ParseEvsBatchRecordFormat2(recordBytes)
	if err != nil {
		t.Fatal(err)
	}
	record.Body = bytes.Clone(record.Body)
	entries, err := readRecordEntries(record.Body, false)
	if err != nil {
		t.Fatal(err)
	}
	clear(world.fileEntry(entries))
	if err := errors.Join(mirror.Store().Remove(key), mirror.Store().Put(key, bytes.NewReader(record.Bytes(tail)))); err != nil {
		t.Fatal(err)
	}
	next := world.nextSite(t)
	result, err := next.repo.Reseed(next.ctx, &sidecar.EvsReseedArgs{Mirror: mirror.Store()})
	if err != nil {
		t.Fatal(err)
	}
	ref := result.Refs[0]
	if !errors.Is(ref.Stopped, sidecar.ErrEvsEntryRefused) || ref.Version != ref.MirrorVersion-1 {
		t.Errorf("the walk went to %d of %d: %v", ref.Version, ref.MirrorVersion, ref.Stopped)
	}
}

// Changes each reseed call that carries a DROP on its way to evs.
type reseedChangingTransport struct {
	next      http.RoundTripper
	change    func(body *protocol.EvsReseedRequest)
	dropCount int
}

func (self *reseedChangingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(request.URL.Path, "/reseed") {
		return self.next.RoundTrip(request)
	}
	bodyBytes, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	body := &protocol.EvsReseedRequest{}
	if err := proto.Unmarshal(bodyBytes, body); err != nil {
		return nil, fmt.Errorf("a reseed body: %w", err)
	}
	if len(body.GetDrops()) != 0 {
		self.dropCount += len(body.GetDrops())
		self.change(body)
		if bodyBytes, err = proto.Marshal(body); err != nil {
			return nil, err
		}
	}
	request.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	request.ContentLength = int64(len(bodyBytes))
	return self.next.RoundTrip(request)
}
