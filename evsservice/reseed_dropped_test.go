package evsservice

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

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

// A mirror that copied the versions before the DROP holds their content, which it does not give back.
func TestReseedWithholdsWhatADropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	entries := world.entriesOf(3)
	early := world.mirrored()
	world.dropAndWriteOn(preview)
	world.resync(early)
	world.checkReseeded(early, entries, 3, "gamma")
}

// The same of a push in parts, whose parts hold the zeros, from either mirror.
func TestReseedGoesPastDroppedVersionsOfAPushInParts(t *testing.T) {
	world := newDropIndexClientWorld(t)
	early, preview := world.partsAndPreview()
	world.dropAndWriteOn(preview)
	world.resync(early)
	for _, mirror := range []*sidecar.EvsMirror{early, world.mirrored()} {
		world.checkReseeded(mirror, nil, 2, "beta")
	}
}

// Versions whose content segments hold: a new site takes the history with the segment of the version the DROP wrote
// again alone, from the mirror of a store whose job deleted the others as from one that still holds them.
func TestReseedGoesPastDroppedSegments(t *testing.T) {
	world := newDropIndexClientWorld(t)
	contents, preview := world.segmentsAndPreview()
	written := world.segments()
	early := world.mirrored()
	world.dropAndWriteOn(preview)
	world.resync(early)

	fromEarly, result := world.checkReseeded(early, nil, 3, contents[2])
	fromEarly.checkKeptSegment(written)
	if len(written) != 3 || result.DroppedCount != len(written) {
		t.Fatalf("%d of the dropped versions' %d segments withheld", result.DroppedCount, len(written))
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
