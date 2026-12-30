package evsservice

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The files a push in parts writes beside a.txt, past one part's changes.
const droppedVersionBesideCount = 1100

// Drops every version of a.txt that preview names, and writes b.txt once evs has read the repo's drops again: the
// push id of that write.
func (self *dropIndexClientWorld) dropAndWriteOn(preview *sidecar.EvsDropPreview) sidecar.Id {
	t := self.t
	t.Helper()
	if _, err := self.repo.DropHistory(self.ctx, &sidecar.EvsDropHistoryArgs{
		PreviewId: preview.PreviewId, ConfirmPath: "a.txt", Now: true, ConfirmNow: sidecar.EvsDropConfirmNow,
	}); err != nil {
		t.Fatal(err)
	}
	self.clock.Advance(time.Minute)
	written, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: "b.txt", Content: strings.NewReader("after")}}})
	if err != nil {
		t.Fatal(err)
	}
	return written.PushId
}

// Writes a.txt in a push in parts beside many files and again in a push of its own, mirrors the ref, and files the dry
// run of both versions.
func (self *dropIndexClientWorld) partsAndPreview() (*sidecar.EvsMirror, *sidecar.EvsDropPreview) {
	t := self.t
	t.Helper()
	writes := []*sidecar.EvsPathWrite{{Path: "a.txt", Content: strings.NewReader("alpha")}}
	for i := range droppedVersionBesideCount {
		writes = append(writes, &sidecar.EvsPathWrite{Path: fmt.Sprintf("beside/%04d.txt", i), Content: strings.NewReader("kept")})
	}
	if _, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	partPostCount := self.partPostCount
	self.stateLock.Unlock()
	if partPostCount < 2 {
		t.Fatalf("a push of %d files went in %d parts", len(writes), partPostCount)
	}
	second, err := self.repo.WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{{Path: "a.txt", Content: strings.NewReader("beta")}}})
	if err != nil {
		t.Fatal(err)
	}
	early, err := sidecar.NewEvsMirror(self.client, self.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := early.Sync(self.ctx); err != nil {
		t.Fatalf("a mirror before the drop: %v", err)
	}
	self.resolver.preview = &DropPreviewResolveResult{
		Paths:           []*protocol.EvsDropPreviewPath{{ListMatch: true, Count: 2, Linked: true}},
		SnapshotVersion: second.Version,
	}
	preview, err := self.repo.DropHistoryPreview(self.ctx, &sidecar.EvsDropPreviewArgs{Paths: []string{"a.txt"}})
	if err != nil {
		t.Fatal(err)
	}
	return early, preview
}

// The bytes the ref's storage counts of a.txt's versions.
func (self *dropIndexClientWorld) storedByteCount() uint64 {
	self.t.Helper()
	status, err := self.repo.StorageStatus(self.ctx, nil)
	if err != nil {
		self.t.Fatalf("storage status: %v", err)
	}
	for _, path := range status.Paths {
		if path.Path == "a.txt" {
			return path.ByteCount
		}
	}
	return 0
}

// What each reader of whole records answers once a drop took the first count versions of a.txt, each of whose content
// rode inline in its push's record, the DROP writing newest again as the version that stays. early is a mirror that
// held the ref before the drop.
func (self *dropIndexClientWorld) checkDroppedVersionReaders(early *sidecar.EvsMirror, count int, newest string) {
	t := self.t
	t.Helper()
	history, err := self.repo.History(self.ctx, &sidecar.EvsReadArgs{Path: "a.txt", Provenance: true})
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	dropped := 0
	for _, version := range history.Versions {
		if version.State == sidecar.EvsVersionStateDropped {
			dropped += 1
		}
	}
	if dropped != count {
		t.Errorf("history reads %d of a.txt's %d dropped versions as dropped", dropped, count)
	}

	size := uint64(len(newest))
	if 1000 < len(newest) {
		// its content is a segment's
		size = sidecar.EvsPadme(size)
	}
	if left := self.storedByteCount(); left != size {
		t.Errorf("storage status counts %d bytes of a.txt, whose one version left is of %d", left, size)
	}

	dir := t.TempDir() + "/export"
	exported, err := self.repo.Export(self.ctx, &sidecar.EvsExportArgs{Dir: dir})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	tip := hex.EncodeToString(exported.Refs[0].Tip[:])
	read := func(commit string, path string) string {
		content, err := exec.Command("git", "-C", dir, "cat-file", "-p", commit+":"+path).Output()
		if err != nil {
			t.Fatalf("the export's %s at %s: %v", path, commit, err)
		}
		return string(content)
	}
	if a, b := read(tip, "a.txt"), read(tip, "b.txt"); a != newest || b != "after" {
		t.Errorf("the export's tip reads %q and %q", a, b)
	}
	commits, err := exec.Command("git", "-C", dir, "rev-list", tip).Output()
	if err != nil {
		t.Fatalf("the export's commits: %v", err)
	}
	stubs := map[string]bool{}
	for _, commit := range strings.Fields(string(commits)) {
		content := read(commit, "a.txt")
		if strings.HasPrefix(content, "ur-dropped ") {
			stubs[content] = true
		} else if content != newest {
			t.Errorf("the export's commit %s holds %q of a.txt", commit, content)
		}
	}
	if len(stubs) != count {
		t.Errorf("the export holds %d stubs of %d dropped versions", len(stubs), count)
	}

	late, err := sidecar.NewEvsMirror(self.secondDevice(t), self.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, mirror := range map[string]*sidecar.EvsMirror{"that held the versions": early, "made after the drop": late} {
		synced, err := mirror.Sync(self.ctx)
		if err != nil {
			t.Errorf("a mirror %s: %v", name, err)
			continue
		}
		checked, err := mirror.Check(self.ctx)
		if err != nil || len(checked.Failures) != 0 || synced.MissingCount != 0 {
			t.Errorf("a mirror %s: %d missing, check %+v, %v", name, synced.MissingCount, checked, err)
		}
	}
}

// The readers of whole push records after a drop took versions (DESIGN §11.9's serve row; EVS2-M10-22): evs sends each
// version's entry as zeros, and each reader still answers for everything else.
func TestDroppedVersionReadersOfWholeRecords(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	early, err := sidecar.NewEvsMirror(world.client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := early.Sync(world.ctx); err != nil {
		t.Fatalf("a mirror before the drop: %v", err)
	}
	if stored := world.storedByteCount(); stored != uint64(len("alpha"+"beta"+"gamma")) {
		t.Fatalf("storage status counts %d bytes of a.txt's three versions", stored)
	}
	world.dropAndWriteOn(preview)
	world.checkDroppedVersionReaders(early, 3, "gamma")
}

// The same where a push in parts wrote a dropped version: the part that held it comes with zeros in it, so the parts no
// longer hash to the push's parts_sha256, and every other field of the statement still holds them.
func TestDroppedVersionReadersOfAPushInParts(t *testing.T) {
	world := newDropIndexClientWorld(t)
	early, preview := world.partsAndPreview()
	world.dropAndWriteOn(preview)
	world.checkDroppedVersionReaders(early, 2, "beta")
}

// Zeros evs sends for a version no DROP took are never taken for the version, whatever else the ref dropped. A mirror
// names the push's record missing, holds neither the record nor its version, and asks again at the next sync (§11.13's
// durability rows); each other reader refuses it.
func TestZerosNoDropTookAreRefused(t *testing.T) {
	world := newDropIndexClientWorld(t)
	preview := world.historyAndPreview()
	pushId := world.dropAndWriteOn(preview)
	zeroing := &entryZeroingTransport{next: world, pushId: pushId, zero: true}
	world.clientArgs.Transport = zeroing
	client := world.secondDevice(t)
	mirror, err := sidecar.NewEvsMirror(client, world.repoId, nil)
	if err != nil {
		t.Fatal(err)
	}
	recordKey := sidecar.EvsMirrorRecordKey(pushId, 0)
	recordName, err := recordKey.Name()
	if err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"the first sync", "the next sync"} {
		zeroedCount := zeroing.zeroedCount
		synced, err := mirror.Sync(world.ctx)
		if err != nil || synced.MissingCount != 1 {
			t.Fatalf("%s over zeros no DROP covers: %+v, %v", what, synced, err)
		}
		if zeroing.zeroedCount == zeroedCount {
			t.Errorf("%s did not ask for the record", what)
		}
		if held, err := mirror.Store().Has(recordKey); err != nil || held {
			t.Errorf("%s: a mirror holds a record of zeros no DROP covers: %t, %v", what, held, err)
		}
		coverage, err := mirror.Coverage(world.ctx)
		if err != nil || coverage.Full || len(coverage.Missing) != 1 || coverage.Missing[0].Name != recordName {
			t.Fatalf("%s: coverage %+v, %v", what, coverage, err)
		}
		missing := coverage.Missing[0]
		if ref, ok, err := mirror.Store().Ref(missing.RefId); err != nil || !ok || ref.Version != missing.Version-1 {
			t.Errorf("%s: the ref at %+v with version %d missing, %v", what, ref, missing.Version, err)
		}
	}
	if _, err := client.Repo(world.repoId).StorageStatus(world.ctx, nil); !errors.Is(err, sidecar.ErrEvsEntryRefused) {
		t.Errorf("a storage status took zeros no DROP covers: %v", err)
	}
	if _, err := client.Repo(world.repoId).Export(world.ctx, &sidecar.EvsExportArgs{Dir: t.TempDir() + "/export"}); !errors.Is(err, sidecar.ErrEvsEntryRefused) {
		t.Errorf("an export took zeros no DROP covers: %v", err)
	}
	if zeroing.zeroedCount == 0 {
		t.Error("no entry version was zeroed on the way")
	}
}

// evs's replies on their way to a device, looked through for the file entry versions pushId wrote as a payload frames
// them, u32 length | bytes. With zero, each goes on as zeros.
type entryZeroingTransport struct {
	next        http.RoundTripper
	pushId      sidecar.Id
	zero        bool
	zeroedCount int
}

func (self *entryZeroingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.next.RoundTrip(request)
	if err != nil || !strings.HasSuffix(request.URL.Path, "/read") {
		return response, err
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		return nil, err
	}
	// the entry's fields 1, a version below 128, and 2, its push id
	field := append([]byte{0x12, 0x10}, self.pushId.Bytes()...)
	for at := 0; ; {
		found := bytes.Index(body[at:], field)
		if found < 0 {
			break
		}
		start := at + found - 2
		at += found + len(field)
		if start < 4 || body[start] != 0x08 {
			continue
		}
		length := int(binary.BigEndian.Uint32(body[start-4 : start]))
		if length <= 0 || len(body) < start+length {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if proto.Unmarshal(body[start:start+length], entry) != nil || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
			continue
		}
		if self.zero {
			clear(body[start : start+length])
			self.zeroedCount += 1
		}
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}
