//go:build sidecar_testhooks

package evsservice

import (
	"bytes"
	"errors"
	"io"
	"maps"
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

// A device's way to a site, which refuses the reads whose path ends in one of refused and counts the segments sent, and the
// calls that bring a history.
type bringingTransport struct {
	next        http.RoundTripper
	refused     []string
	uploadCount int
	reseedCount int
}

func (self *bringingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	path := request.URL.Path
	if request.Method == http.MethodGet && slices.ContainsFunc(self.refused, func(end string) bool { return strings.HasSuffix(path, end) }) {
		body, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED})
		if err != nil {
			return nil, err
		}
		header := http.Header{"Content-Type": {"application/x-protobuf"}}
		return &http.Response{StatusCode: http.StatusConflict, Header: header, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	}
	switch {
	case request.Method == http.MethodPut && strings.Contains(path, "/segments/"):
		self.uploadCount += 1
	case request.Method == http.MethodPost && strings.HasSuffix(path, "/reseed"):
		self.reseedCount += 1
	}
	return self.next.RoundTrip(request)
}

// Brings what mirror holds into the site, a store in use, as a device does whose storage another device's copy took over, or
// whose storage came back from an export.
func (self *dropIndexClientWorld) bringFrom(mirror *sidecar.EvsMirror) (*sidecar.EvsReseedResult, error) {
	return sidecar.NewStorageRecoverDeviceRepos(self.secondDevice(self.t), nil).Reseed(self.ctx, self.repoId, &sidecar.EvsReseedArgs{Mirror: mirror.Store()})
}

// The site after its DROP of a.txt's three versions, whose segments written names, ran to its end.
func (self *dropIndexClientWorld) dropRan(preview *sidecar.EvsDropPreview, written map[string]bool) {
	self.t.Helper()
	self.dropAndWriteOn(preview)
	self.clock.Advance(48 * time.Hour)
	self.runDropJob()
	self.checkKeptSegment(written)
}

// Writes a file whose content is in segments: the content.
func (self *dropIndexClientWorld) writeLarge(path string, seed uint64) []byte {
	t := self.t
	t.Helper()
	random := rand.New(rand.NewPCG(seed, 7))
	content := make([]byte, 200000)
	for i := range content {
		content[i] = 'a' + byte(random.IntN(26))
	}
	if _, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: path, Content: bytes.NewReader(content)}}}); err != nil {
		t.Fatal(err)
	}
	return content
}

// The site holds none of written, and serves content at path to a device that read nothing before.
func (self *dropIndexClientWorld) checkBrought(written map[string]bool, path string, content []byte) {
	t := self.t
	t.Helper()
	for key := range self.segments() {
		if written[key] {
			t.Errorf("the site holds a dropped version's segment %s again", key)
		}
	}
	out := &bytes.Buffer{}
	if _, err := self.secondDevice(t).Repo(self.repoId).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: path}, out); err != nil || !bytes.Equal(out.Bytes(), content) {
		t.Errorf("%s after the bringing: %d bytes of %d, %v", path, out.Len(), len(content), err)
	}
}

// A mirror that learns of a DROP and never of its end.
func (self *dropIndexClientWorld) mirroredUntold() *sidecar.EvsMirror {
	self.t.Helper()
	told := self.clientArgs.Transport
	self.clientArgs.Transport = &bringingTransport{next: told, refused: []string{"/drops"}}
	mirror := self.mirrored()
	self.clientArgs.Transport = told
	return mirror
}

// A device was off since before a DROP that ran. The store in use now has the DROP in its history: nothing of what the device
// holds goes there before its mirror has heard of the DROP, nor while the store doesn't answer what it deleted. Then what the
// store lacks goes, and nothing of what was deleted.
func TestABringingWaitsForADropItHasNotHeardOf(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.segmentsAndPreview()
	written := world.segments()
	stale := world.mirrored()
	world.dropRan(preview, written)
	next := world.copiedSite()
	lacked := world.writeLarge("c.txt", 1)

	way := &bringingTransport{next: next}
	next.clientArgs.Transport = way
	held := func(name string, want error) {
		t.Helper()
		result, err := next.bringFrom(stale)
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %+v, %v", name, result, err)
		}
		if way.uploadCount != 0 || way.reseedCount != 0 {
			t.Fatalf("%s: %d segments and %d calls were sent", name, way.uploadCount, way.reseedCount)
		}
		next.checkKeptSegment(written)
	}
	held("before the mirror's sync", sidecar.ErrEvsReseedDropUnheard)
	way.refused = []string{"/log"}
	held("with the store's history unread", nil)
	world.resync(stale)
	way.refused = []string{"/drops"}
	held("with the store's drops unread", nil)
	way.refused = nil
	if result, err := next.bringFrom(stale); err != nil || !result.Whole() {
		t.Fatalf("after the mirror's sync: %+v, %v", result, err)
	}
	next.checkBrought(written, "c.txt", lacked)
}

// A device that knows a DROP and not that it ran: a store lists that for a month alone. Long after, the store's own history
// says it, and nothing deleted goes back.
func TestABringingHoldsBackWhatALongPastDropTook(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.segmentsAndPreview()
	written := world.segments()
	untold := world.mirroredUntold()
	world.dropRan(preview, written)
	next := world.copiedSite()
	lacked := world.writeLarge("c.txt", 1)
	world.resync(untold)
	world.clock.Advance(40 * 24 * time.Hour)
	if drops, err := next.secondDevice(t).Repo(next.repoId).Drops(next.ctx, &sidecar.EvsDropsArgs{}); err != nil || len(drops) != 0 {
		t.Fatalf("the store still lists %d drops: %v", len(drops), err)
	}
	result, err := next.bringFrom(untold)
	if err != nil || !result.Whole() || result.DroppedCount != len(written) {
		t.Fatalf("the bringing: %+v, %v", result, err)
	}
	next.checkBrought(written, "c.txt", lacked)
}

// The site's drop job in the middle of its work: it deleted each segment of written but one, which is young, and waits with its
// DROP executing in the phase before the next look. The one that is left.
func (self *dropIndexClientWorld) dropRanButForOne(written map[string]bool) string {
	t := self.t
	t.Helper()
	contents, err := self.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	young := slices.Sorted(maps.Keys(written))[0]
	body, info := self.objects()[young], (*sidecar.BlobInfo)(nil)
	if info, err = contents.Head(self.ctx, young); err != nil {
		t.Fatal(err)
	}
	job, horizon := self.dropJob()
	waits := []string{}
	for range 20 {
		// uploaded again just now
		if err := contents.Delete(self.ctx, young); err != nil {
			t.Fatal(err)
		}
		if _, err := contents.PutIfNoneMatch(self.ctx, young, body, &sidecar.BlobPutOptions{Metadata: info.Metadata}); err != nil {
			t.Fatal(err)
		}
		result := self.runDropJobOnce(job, horizon)
		left := []string{}
		for key := range self.segments() {
			if written[key] {
				left = append(left, key)
			}
		}
		if len(left) < len(written) {
			if result.Ended || !slices.Equal(left, []string{young}) {
				t.Fatalf("the drop job left %v of %d: %+v", left, len(written), result)
			}
			return young
		}
		waits = append(waits, result.Waiting)
		self.clock.Advance(max(time.Minute, result.Next.Sub(self.clock.Now())))
	}
	t.Fatalf("the drop job deleted nothing: it waited %v", waits)
	return ""
}

// The store in use is in the middle of deleting what a DROP took: some of it is young and waits for a later round, and the
// rest is gone. A device that still holds all of it brings what the store lacks and none of that, and the job then ends with
// nothing left.
func TestABringingHoldsBackWhatADropIsStillDeleting(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.segmentsAndPreview()
	written := world.segments()
	mirror := world.mirrored()
	world.dropAndWriteOn(preview)
	world.clock.Advance(48 * time.Hour)
	young := world.dropRanButForOne(written)
	next := world.copiedSite()
	lacked := world.writeLarge("c.txt", 1)
	world.resync(mirror)

	cluster, err := next.host.Blobs.Cluster("meta-1")
	if err != nil {
		t.Fatal(err)
	}
	table, err := next.engine.Drops().Read(next.ctx, cluster, next.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if drops := table.State.Drops; len(drops) != 1 || drops[0].State != DropStateExecuting || drops[0].Phase != protocol.EvsDropPhase_EVS_DROP_HORIZON {
		t.Fatalf("the store's table before the bringing: %+v", drops)
	}
	if result, err := next.bringFrom(mirror); err != nil || !result.Whole() {
		t.Fatalf("the bringing: %+v, %v", result, err)
	}
	for key := range next.segments() {
		if written[key] && key != young {
			t.Errorf("the site holds the deleted segment %s again", key)
		}
	}
	next.endReseeding()
	next.runDropJob()
	next.checkBrought(written, "c.txt", lacked)
}

// A device's changes in the place of those the store went on with, a DROP among them: no sync brings that DROP here, so
// nothing of the ref goes, what is only on this device is told, and the repo isn't tried for ever.
func TestABringingSendsNothingOfAForkedRef(t *testing.T) {
	// the device's ref ends below the store's, level with it and past it
	for ownCount := range 3 {
		world := newDropIndexClientWorld(t)
		_, preview := world.segmentsAndPreview()
		written := world.segments()
		apart := world.copiedSite()
		for i := range ownCount + 1 {
			apart.writeLarge("mine.txt", uint64(i+2))
		}
		own := apart.mirrored()
		world.dropRan(preview, written)
		next := world.copiedSite()
		way := &bringingTransport{next: next}
		next.clientArgs.Transport = way
		result, err := next.bringFrom(own)
		if err != nil {
			t.Fatalf("%d changes of its own: %v", ownCount+1, err)
		}
		stopped := []*sidecar.EvsReseedRef{}
		for _, ref := range result.Refs {
			if ref.Stopped != nil {
				stopped = append(stopped, ref)
			}
		}
		if len(stopped) != 1 || !errors.Is(stopped[0].Stopped, sidecar.ErrEvsReseedForked) || !stopped[0].Ended() || stopped[0].Version != 5 || stopped[0].MirrorVersion != uint64(4+ownCount) {
			t.Errorf("%d changes of its own: %+v", ownCount+1, stopped)
		}
		if way.uploadCount != 0 {
			t.Errorf("%d changes of its own: %d segments were sent", ownCount+1, way.uploadCount)
		}
		next.checkKeptSegment(written)
	}
}

// A store lists nothing of a deleted repo and takes its history back all the same. A device that knows the store's head gets
// in what the store lacks and nothing that was deleted for good; one from before the DROP sends no content.
func TestABringingIntoADeletedRepoGivesBackNothingDropped(t *testing.T) {
	world := newDropIndexClientWorld(t)
	_, preview := world.segmentsAndPreview()
	written := world.segments()
	stale, untold := world.mirrored(), world.mirroredUntold()
	world.dropRan(preview, written)
	next := world.copiedSite()
	lacked := world.writeLarge("c.txt", 1)
	world.resync(untold)

	way := &bringingTransport{next: next, refused: []string{"/refs", "/drops", "/log"}}
	next.clientArgs.Transport = way
	result, err := next.bringFrom(stale)
	if err != nil || way.uploadCount != 0 || !slices.ContainsFunc(result.Refs, func(ref *sidecar.EvsReseedRef) bool { return ref.Stopped != nil && ref.Ended() }) {
		t.Fatalf("from before the DROP: %+v with %d segments sent, %v", result, way.uploadCount, err)
	}
	next.checkKeptSegment(written)
	if result, err = next.bringFrom(untold); err != nil || !result.Whole() {
		t.Fatalf("from after the DROP: %+v, %v", result, err)
	}
	way.refused = nil
	next.checkBrought(written, "c.txt", lacked)
}
