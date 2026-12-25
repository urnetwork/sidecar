// File erasures whose device cannot end them, on the real engine (§11.12's file and reconcile rows;
// evs_file_erase_journal.go's stalled, held and erased rows): what a gone device left is ended by another admin's that
// lists it, whatever stands at the path; every key its ERASEs named goes, an index file's too; and an erasure whose content
// something else deleted ends.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// The label w names m's sidecar from now on, which administers the repo in w's place: w's device has lost its right, and
// a new device of the label is another admin's.
func (self *epochWorld) replaceAdmin() {
	self.signers["w"], self.signers["m"] = self.signers["m"], self.signers["w"]
	self.advance([]string{"w", "v", "m", "r", "d"}, 0, nil)
}

// What a dry run of the world finds: every path's list as its device counted it, and no slot or segment the drop would
// free alone.
type epochDryRun struct{}

// See evsservice.DropResolver.
func (self *epochDryRun) Resolve(ctx context.Context, request *evsservice.DropResolveRequest) (*evsservice.DropResolveResult, error) {
	return nil, errors.New("a dry run resolves no drop's job")
}

// See evsservice.DropResolver.
func (self *epochDryRun) Preview(ctx context.Context, request *evsservice.DropPreviewResolveRequest) (*evsservice.DropPreviewResolveResult, error) {
	candidates, err := evsservice.EncodeDropIdFile(evsservice.DropFileCand, request.RepoId, request.PreviewId, 0, nil)
	if err != nil {
		return nil, err
	}
	files := evsservice.NewDropFiles(request.SegmentCluster, request.RepoId, request.PreviewId, evsservice.DefaultDropSettings())
	if err := files.Put(ctx, evsservice.DropFileCand, 0, candidates); err != nil {
		return nil, err
	}
	found := &evsservice.DropPreviewResolveResult{}
	for _, path := range request.Request.GetPaths() {
		found.Paths = append(found.Paths, &protocol.EvsDropPreviewPath{ListMatch: true, Count: path.GetCount(), MapParts: path.GetMapParts(), Linked: true})
	}
	return found, nil
}

// See evsservice.DropMarker.
func (self *epochDryRun) Mark(ctx context.Context, request *evsservice.DropMarkRequest) (*evsservice.DropMarkResult, error) {
	files := evsservice.NewDropFiles(request.SegmentCluster, request.RepoId, request.JobId, evsservice.DefaultDropSettings())
	sequence, err := files.NextSequence(ctx, evsservice.DropFileMark)
	if err != nil {
		return nil, err
	}
	marks := evsservice.EncodeDropMarkFile(request.RepoId, request.JobId, sequence, sidecar.Id{}, 0, nil)
	if err := files.Put(ctx, evsservice.DropFileMark, sequence, marks); err != nil {
		return nil, err
	}
	return &evsservice.DropMarkResult{}, nil
}

// Lets the network drop history, which costs a dry run and a drop of each day's, and runs evs's dry runs as soon as a
// device asks for the result of one, as taskworker would. The interceptor that does is set, and answered for a test that
// sets its own.
func (self *epochWorld) allowDrops() func(device *epochDevice, request *http.Request) error {
	self.t.Helper()
	self.host.Quota.SetLimits(connect.Id(self.networkId), &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{
		"evs_drops_per_day": 10, "evs_drop_previews_per_day": 10,
	}})
	previews, err := evsservice.NewDropPreviews(self.host.ServiceHost(), &evsservice.DropPreviewDeps{Resolver: &epochDryRun{}, Marker: &epochDryRun{}})
	if err != nil {
		self.t.Fatal(err)
	}
	run := func(_ *epochDevice, request *http.Request) error {
		if request.Method != http.MethodGet || !strings.Contains(request.URL.Path, "/drops/preview/") {
			return nil
		}
		_, err := previews.Run(self.ctx, self.cluster.ClusterId(), self.repoId)
		return err
	}
	self.setIntercept(run)
	return run
}

// The state of each erasure device lists of path, oldest first.
func (self *epochDevice) erasureStates(path string) string {
	self.world.t.Helper()
	erasures, err := self.repo.Erasures(self.world.ctx)
	if err != nil {
		self.world.t.Fatal(err)
	}
	states := []string{}
	for _, erasure := range erasures {
		if erasure.Path == path {
			states = append(states, erasure.State)
		}
	}
	return fmt.Sprint(states)
}

// How many unfinished erasures device keeps a record of.
func (self *epochDevice) fileEraseRecordCount() int {
	self.world.t.Helper()
	entries, err := self.store.List("file-erases/")
	if err != nil {
		self.world.t.Fatal(err)
	}
	return len(entries)
}

// How many erasures the search index's erasure set lists, as device reads it, 0 where no CUT wrote one.
func (self *epochDevice) indexErasureCount() int {
	self.world.t.Helper()
	content := &bytes.Buffer{}
	_, err := self.repo.ReadHead(self.world.ctx, &sidecar.EvsReadArgs{Path: ".ur-index/x", Fresh: true}, content)
	if errors.Is(err, sidecar.ErrEvsPathAbsent) {
		return 0
	}
	if err != nil {
		self.world.t.Fatal(err)
	}
	erasureSet := &protocol.IndexErasureSet{}
	if err := proto.Unmarshal(content.Bytes(), erasureSet); err != nil {
		self.world.t.Fatal(err)
	}
	return len(erasureSet.GetErasures())
}

// w's ERASE has committed and w never comes back, and v's new file at the path is one to keep. An admin who lists the
// repo's erasures once it is stalled has their device end it, and the file stays. A device that may not erase takes up
// nothing, nor does w's own once it lost its right, whose record goes with the erasure.
func TestEvsFileEraseStalledIsTakenUpWhereItIsListedEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	world.replaceAdmin()
	admin := world.format2Device("w")
	if states := admin.erasureStates(path); states != "[rewriting]" || admin.fileEraseRecordCount() != 0 {
		t.Errorf("while its own device may be at it: %s, %d records", states, admin.fileEraseRecordCount())
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	if states := v.erasureStates(path); states != "[stalled]" || v.fileEraseRecordCount() != 0 {
		t.Errorf("on a device that may not erase: %s, %d records", states, v.fileEraseRecordCount())
	}
	admin.erasureStates(path)
	if next, err := admin.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("taken up: due %s, %v", next, err)
	}
	v.requireErased("taken up", 1)
	world.requireReads("taken up", path, []byte("newer"))
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
		t.Errorf("the first device, with no right: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}

	// a later erasure of the path is complete, so the path cannot be erased again, and the device that ran it is gone too
	world = newFileEraseWorld(t)
	w, v = world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if erased, err := world.format2Device("w").eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the new file's erasure: %+v, %v", erased, err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	third := world.format2Device("w")
	if _, err := third.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileErased) {
		t.Fatalf("a path whose newest erasure is complete: %v", err)
	}
	if states := v.erasureStates(path); states != "[stalled done]" {
		t.Fatalf("before it is taken up: %s", states)
	}
	third.erasureStates(path)
	if next, err := third.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("under a complete one: due %s, %v", next, err)
	}
	v.requireErased("under a complete one", 2)
}

// The file written at the path since is longer than an erasure's search documents may be. What was erased before it was
// short, so an admin's device that takes that erasure up ends it, and the longer file stays.
func TestEvsFileEraseTakenUpIsNoLongerThanWhatItErasedEndToEnd(t *testing.T) {
	path := "team/secret.bin"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	longer := versionlessContent("a longer file", 2*1024)
	if _, err := v.write(path, longer); err != nil {
		t.Fatal(err)
	}
	world.replaceAdmin()
	admin := world.device("w", func(settings *sidecar.EvsSettings) {
		// 2 KiB that may give 8 chunks of text, of which an erasure takes 6
		settings.FileEraseTextGrowthFactor, settings.FileEraseDocumentMaxCount, settings.FileErasePartMaxCount = 4*1024, 2, 3
	})
	admin.client.SetFormat2Source(func() bool { return true })
	admin.client.EnableFormat2Reader()
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	admin.erasureStates(path)
	if next, err := admin.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("taken up: due %s, %v", next, err)
	}
	v.requireErased("taken up", 1)
	world.requireReads("taken up", path, longer)
}

// A directory stands at the path since, so evs shows no version of what was erased there. An admin's device that lists the
// erasure ends it all the same, and what the directory holds stays.
func TestEvsFileEraseIsTakenUpUnderADirectoryEndToEnd(t *testing.T) {
	path := "team/secret"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path+"/notes.txt", []byte("notes")); err != nil {
		t.Fatal(err)
	}
	world.replaceAdmin()
	admin := world.device("w", func(settings *sidecar.EvsSettings) {
		// a few documents, all of which are cut
		settings.FileEraseDocumentMaxCount, settings.FileErasePartMaxCount = 2, 3
	})
	admin.client.SetFormat2Source(func() bool { return true })
	admin.client.EnableFormat2Reader()
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	if states := admin.erasureStates(path); states != "[stalled]" && states != "[waiting]" {
		t.Errorf("before it is taken up: %s", states)
	}
	if next, err := admin.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("taken up: due %s, %v", next, err)
	}
	v.requireErased("taken up", 1)
	world.requireReads("taken up", path+"/notes.txt", []byte("notes"))
}

// Two devices are gone, each with an erasure of the path whose ERASE has committed. The one that erases the path again
// carries the newest on, and takes up the one before it.
func TestEvsFileEraseTakesUpTheEarlierOfTwoLeftEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	world.format2Device("w").eraseFileCutOff(path)
	third := world.format2Device("w")
	if erased, err := third.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the path erased again: %+v, %v", erased, err)
	}
	// evs holds a push back while it keeps all the refusals of the ref it may: it just refused to destroy gone keys again
	world.clock.Advance(time.Minute)
	if next, err := third.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("the earlier one: due %s, %v", next, err)
	}
	v.requireErased("both", 2)
}

// An ERASE whose note names a file, under an id that is not that file's erasure's, is no erasure a person confirmed of
// it: nobody takes it up, and the removed file it names keeps its versions.
func TestEvsFileEraseTakesUpNoNoteOfAnotherIdEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	path, other := "team/kept.txt", "team/other.txt"
	if _, err := w.write(path, []byte("kept")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.write(other, []byte("other")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.write(path, nil); err != nil {
		t.Fatal(err)
	}
	keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{other})
	if err != nil {
		t.Fatal(err)
	}
	note := fmt.Sprintf("ur-file-erasure\n%s\n1 3\n%s", world.mainRefId(w), path)
	if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: sidecar.NewId(), Keys: keys, Note: []byte(note)}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().ErasureStallAfter + time.Minute)
	if states := w.erasureStates(path); states != "[stalled]" {
		t.Fatalf("the note's file is listed %s", states)
	}
	if _, err := w.client.ResumeFileErasures(world.ctx); err != nil {
		t.Fatal(err)
	}
	keys, err = w.repo.SlotKeysOf(world.ctx, nil, []string{path})
	if err != nil || len(keys) != 1 || world.slotKeyCount(keys[0].SlotId) == 0 {
		t.Fatalf("the removed file's keys are gone: %v, %v", keys, err)
	}
}

// The id of a part of an erasure's search documents, as every device names it (DESIGN-DETAILS 15.2.13).
func fileErasePartId(erasureId sidecar.Id) sidecar.Id {
	head := sha256.Sum256(append([]byte("UR evs 1.0 erasure part"), erasureId.Bytes()...))
	return sidecar.Id(append(slices.Clone(head[:12]), 0x40, 0, 0, 0))
}

// An erasure's later ERASEs destroy the old keys of the index files that held the file. One whose slot evs could not
// rewrite after the commit leaves such a key: the erasure's next try names it to evs again, as it does the file's own. The
// index files of an erasure of many documents go under the ids of its parts.
func TestEvsFileEraseFinishesEachEraseItCommittedEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	for _, c := range []struct {
		part     bool
		complete bool
	}{{}, {complete: true}, {part: true}, {part: true, complete: true}} {
		t.Logf("Case the last ERASE %+v", c)
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		if _, err := w.write(path, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		// stands for an index file's old version
		if _, err := w.write("team/index.bin", []byte("postings")); err != nil {
			t.Fatal(err)
		}
		keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{"team/index.bin"})
		if err != nil || len(keys) != 1 {
			t.Fatalf("%d keys: %v", len(keys), err)
		}
		w.eraseFileCutOff(path)
		if _, err := world.host.Blobs.Faults().Add(&FaultPlan{
			Op: FaultOpPut, KeyPrefix: evsservice.SlotKey(world.repoId, keys[0].SlotId), Result: FailBeforeApply, Repeat: -1,
		}); err != nil {
			t.Fatal(err)
		}
		erasureId := v.onlyErasure().ErasureId
		if c.part {
			erasureId = fileErasePartId(erasureId)
		}
		if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: erasureId, Keys: keys, Complete: c.complete}); err == nil || world.slotKeyCount(keys[0].SlotId) == 0 {
			t.Fatalf("an ERASE whose slot was not rewritten: %v", err)
		}
		world.host.Blobs.Faults().Clear()
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || 0 < world.slotKeyCount(keys[0].SlotId) {
			t.Errorf("the next try: due %s, %v, %d keys left", next, err, world.slotKeyCount(keys[0].SlotId))
		}
		v.requireErased("after the next try", 1)
	}
}

// evs records each ERASE that finds nothing left, and holds the repo's next one back while such a record is fresh or it
// keeps all it may. The try after a cut names the keys of every ERASE its erasure committed at once, so it meets one such
// answer, whatever their number, and its completion goes out right after.
func TestEvsFileEraseNamesTheKeysOfItsErasesTogetherEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	// stand for index files' old versions
	indexPaths := []string{"team/index1.bin", "team/index2.bin", "team/index3.bin"}
	for _, indexPath := range indexPaths {
		if _, err := w.write(indexPath, []byte("postings")); err != nil {
			t.Fatal(err)
		}
	}
	w.eraseFileCutOff(path)
	erasureId := v.onlyErasure().ErasureId
	for _, indexPath := range indexPaths {
		keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{indexPath})
		if err != nil || len(keys) != 1 {
			t.Fatalf("%d keys: %v", len(keys), err)
		}
		if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: erasureId, Keys: keys}); err != nil {
			t.Fatal(err)
		}
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	eraseCount := atomic.Int32{}
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == w && fileEraseIsErase(request) {
			eraseCount.Add(1)
		}
		return nil
	})
	next, err := w.client.ResumeFileErasures(world.ctx)
	world.setIntercept(nil)
	// the one that names every key, and the completion
	if err != nil || !next.IsZero() || eraseCount.Load() != 2 {
		t.Fatalf("the next try: due %s, %v, %d ERASEs", next, err, eraseCount.Load())
	}
	v.requireErased("after the next try", 1)
}

// The purge deletes a removed file whose versioning is off, its slot with it, a minute after the removal. An erasure cut
// off between the two finds no key to destroy at its next start, and ends.
func TestEvsFileEraseEndsThoughItsContentWasPurgedEndToEnd(t *testing.T) {
	path := "team/secret.bin"
	world := newFileEraseWorld(t)
	purger := world.startPurger()
	w := world.format2Device("w")
	before := world.slotKeys()
	if _, err := w.writeSetting(path, versionlessContent("secret", 40*1024), sidecar.EvsVersioningOff); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	preview, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	killed, kill := context.WithCancel(world.ctx)
	defer kill()
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if fileEraseIsErase(request) {
			kill()
			return context.Canceled
		}
		return nil
	})
	if _, err := w.repo.EraseFile(killed, &sidecar.EvsFileEraseArgs{PreviewId: preview.PreviewId, ConfirmPath: path, ConfirmWord: sidecar.EvsFileEraseConfirmWord}); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
		t.Fatalf("an erasure cut off: %v", err)
	}
	world.setIntercept(nil)
	if count := w.indexErasureCount(); count != 1 {
		t.Fatalf("cut off after its CUT: %d erasures wait in the search index", count)
	}
	world.purgeDue(purger)
	// evs calls a replaced version collected from a minute after the end of its replacement's minute
	world.clock.Advance(time.Minute)
	if count := world.slotKeyCount(slots[0]); 0 < count {
		t.Fatalf("the purge left %d keys", count)
	}
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
		t.Fatalf("the next start: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}
	if states := w.erasureStates(path); states != "[]" {
		t.Fatalf("the erasure is listed %s", states)
	}
	if count := w.indexErasureCount(); count != 0 {
		t.Fatalf("%d erasures wait in the search index for good", count)
	}
}

// As above, where index files held the file: the erasure's first ERASE is then an index file's, which says nothing of what
// it erased. A device cut off after that one ends the erasure under the file's path, as every device lists it.
func TestEvsFileEraseOfPurgedContentIsListedByItsPathEndToEnd(t *testing.T) {
	path := "team/secret.bin"
	world := newFileEraseWorld(t)
	purger := world.startPurger()
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.writeSetting(path, versionlessContent("secret", 40*1024), sidecar.EvsVersioningOff); err != nil {
		t.Fatal(err)
	}
	// stands for an index file's old version
	if _, err := w.write("team/index.bin", []byte("postings")); err != nil {
		t.Fatal(err)
	}
	keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{"team/index.bin"})
	if err != nil || len(keys) != 1 {
		t.Fatalf("%d keys: %v", len(keys), err)
	}
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if fileEraseIsErase(request) {
			return errors.New("the ERASE was not sent")
		}
		return nil
	})
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
		t.Fatalf("an erasure whose ERASE fails: %v", err)
	}
	world.setIntercept(nil)
	world.purgeDue(purger)
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: w.onlyErasure().ErasureId, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
		t.Fatalf("the next try: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}
	if states := v.erasureStates(path); states != "[done]" {
		t.Fatalf("the erasure is listed %s", states)
	}
}

// The search index's erasure set has room for few erasures, and an erasure cut off between its CUT and its ERASE waits in
// it. Where a later erasure of the path takes its versions, no ERASE of its own ever ends it: its device takes it off,
// whether it held the erasure, since the file was written again, or ran the later one itself.
func TestEvsFileEraseLeavesTheIndexOnceALaterOneTookItsVersionsEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	for _, c := range []struct {
		held bool
		self bool
	}{{held: true}, {}, {self: true}} {
		t.Logf("Case %+v", c)
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		if _, err := w.write(path, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		world.setIntercept(func(device *epochDevice, request *http.Request) error {
			if device == w && fileEraseIsErase(request) {
				return errors.New("the ERASE was not sent")
			}
			return nil
		})
		if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
			t.Fatalf("an erasure whose ERASE fails: %v", err)
		}
		world.setIntercept(nil)
		if _, err := v.write(path, []byte("newer")); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if c.held {
			if _, err := w.client.ResumeFileErasures(world.ctx); err != nil {
				t.Fatal(err)
			}
			if held := w.onlyErasure(); held.State != sidecar.SidecarErasureStalled {
				t.Fatalf("a file written since is listed %+v", held)
			}
		}
		later := w
		if !c.self {
			later = world.format2Device("w")
		}
		if erased, err := later.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
			t.Fatalf("the later erasure: %+v, %v", erased, err)
		}
		if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
			t.Fatalf("after the later erasure: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
		}
		// the later one may stay listed until the next CUT, complete
		if count := w.indexErasureCount(); 1 < count {
			t.Fatalf("%d erasures wait in the search index", count)
		}
		w.requireErased("after the later erasure", 1)
	}
}

// w is cut off between the removal and its DROP, loses its right, and another admin erases the file. w's own record ends
// at its next try, which only has to read that the versions are gone.
func TestEvsFileEraseOfALostRightEndsOnceItsVersionsAreGoneEndToEnd(t *testing.T) {
	path := "secret.txt"
	world := newVersionlessWorldOf(t, protocol.RepoKind_REPO_KIND_GENERAL)
	runDryRuns := world.allowDrops()
	w := world.format2Device("w")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	// the preview's dry run goes through, and the one that follows the removal does not
	dryRunCount := atomic.Int32{}
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == w && strings.HasSuffix(request.URL.Path, "/drops/preview") && 1 < dryRunCount.Add(1) {
			return errors.New("the device is offline")
		}
		return runDryRuns(device, request)
	})
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) || w.fileEraseRecordCount() != 1 {
		t.Fatalf("an erasure cut off after its removal: %v, %d records", err, w.fileEraseRecordCount())
	}
	world.setIntercept(runDryRuns)
	world.replaceAdmin()
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 1 {
		t.Fatalf("with no right, its versions standing: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}
	if _, err := world.format2Device("w").eraseFile(path); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Minute)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
		t.Fatalf("once its versions are gone: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}
}

// An inbox file removed and dropped, before the drop's job: the drop took its versions from every reader at once, and the
// slot that holds their key, which this answers, goes only with the job, about a day later (§11.7).
func (self *epochDevice) dropInboxFile(path string) sidecar.Id {
	world := self.world
	world.t.Helper()
	for _, content := range [][]byte{[]byte("secret"), nil} {
		if _, err := self.write(path, content); err != nil {
			world.t.Fatal(err)
		}
	}
	keys, err := self.repo.SlotKeysOf(world.ctx, nil, []string{path})
	if err != nil || len(keys) != 1 {
		world.t.Fatalf("%d keys: %v", len(keys), err)
	}
	preview, err := self.repo.DropHistoryPreview(world.ctx, &sidecar.EvsDropPreviewArgs{Paths: []string{path}})
	if err != nil {
		world.t.Fatal(err)
	}
	if _, err := self.repo.DropHistory(world.ctx, &sidecar.EvsDropHistoryArgs{
		PreviewId: preview.PreviewId, ConfirmPath: sidecar.EvsDropConfirmText(preview), Now: true, ConfirmNow: sidecar.EvsDropConfirmNow,
	}); err != nil {
		world.t.Fatal(err)
	}
	world.clock.Advance(time.Minute)
	world.requireNoVersionOpens("dropped", path, 2)
	if count := world.slotKeyCount(keys[0].SlotId); count != 1 {
		world.t.Fatalf("%d keys in the slot before the drop's job", count)
	}
	return keys[0].SlotId
}

// Erases the dropped file at path, whose slot is slotId: done at once, with no key left, no version that opens and no record
// kept, and another device then lists its erasures as listed.
func (self *epochDevice) eraseDroppedFile(path string, slotId sidecar.Id, listed string) {
	world := self.world
	world.t.Helper()
	erased, err := self.eraseFile(path)
	if err != nil || erased.State != sidecar.SidecarErasureDone || erased.Route != sidecar.EvsFileEraseKeys || self.fileEraseRecordCount() != 0 {
		world.t.Fatalf("a dropped file erased: %+v, %v, %d records", erased, err, self.fileEraseRecordCount())
	}
	if count := world.slotKeyCount(slotId); 0 < count {
		world.t.Fatalf("the slot holds %d keys after the erasure", count)
	}
	world.requireNoVersionOpens("erased", path, 2)
	if states := world.format2Device("v").erasureStates(path); states != listed {
		world.t.Fatalf("another device lists the erasure as %s, not %s", states, listed)
	}
}

// Erasing a dropped inbox file before the drop's job destroys its key at once (§11.12's file row: one ERASE of every key
// any version names).
func TestEvsFileEraseOfADroppedInboxFileDestroysItsKeyEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	world.allowDrops()
	w := world.format2Device("w")
	w.eraseDroppedFile(path, w.dropInboxFile(path), "[done]")
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileErased) {
		t.Fatalf("erased again: %v", err)
	}
}

// Once the drop's job took the slot no key is left to name, and the erasure ends all the same: it commits no ERASE, so no
// device lists it.
func TestEvsFileEraseOfADroppedInboxFileEndsEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	world.allowDrops()
	w := world.format2Device("w")
	slotId := w.dropInboxFile(path)
	if err := world.cluster.Delete(world.ctx, evsservice.SlotKey(world.repoId, slotId)); err != nil {
		t.Fatal(err)
	}
	w.eraseDroppedFile(path, slotId, "[]")
	// nor does it keep a place in the search index's erasure set, which only an ERASE that says it complete lets a CUT drop
	if count := w.indexErasureCount(); count != 0 {
		t.Fatalf("%d erasures wait in the search index for good", count)
	}
}

// As the held case above, in a repo that is locked as the device looks again: a lock lasts a while, and only this device
// takes its erasure off the search index's erasure set. It keeps the record until the lock ends, and lists the erasure
// there no longer than that.
func TestEvsFileEraseOfALockedRepoLeavesTheIndexOnceTheLockEndsEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	readers := []string{"w", "v", "m", "r", "d"}
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device == w && fileEraseIsErase(request) {
			return errors.New("the ERASE was not sent")
		}
		return nil
	})
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
		t.Fatalf("an erasure whose ERASE fails: %v", err)
	}
	world.setIntercept(nil)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if _, err := w.client.ResumeFileErasures(world.ctx); err != nil {
		t.Fatal(err)
	}
	if erased, err := world.format2Device("w").eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the later erasure: %+v, %v", erased, err)
	}

	world.lock = protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED
	world.advance(readers, 0, nil)
	if _, err := w.client.ResumeFileErasures(world.ctx); err != nil || w.fileEraseRecordCount() != 1 {
		t.Fatalf("while the repo is locked: %v, %d records", err, w.fileEraseRecordCount())
	}
	world.lock = protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED
	world.advance(readers, 0, nil)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || w.fileEraseRecordCount() != 0 {
		t.Fatalf("once the lock ended: due %s, %v, %d records", next, err, w.fileEraseRecordCount())
	}
	// the later one may stay listed until the next CUT, complete
	if count := w.indexErasureCount(); 1 < count {
		t.Fatalf("%d erasures wait in the search index", count)
	}
}

// The lock ends while the device looks at its erasure, which a later one took the content of. The refusal it looked by
// holds the record all the same, whether it was held already or not, and the next look takes the erasure off the search
// index's erasure set before the record goes.
func TestEvsFileEraseKeepsItsRecordWhereALockEndsAsItLooksEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	readers := []string{"w", "v", "m", "r", "d"}
	for _, held := range []bool{true, false} {
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		if _, err := w.write(path, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		world.setIntercept(func(device *epochDevice, request *http.Request) error {
			if device == w && fileEraseIsErase(request) {
				return errors.New("the ERASE was not sent")
			}
			return nil
		})
		if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
			t.Fatalf("held %t: an erasure whose ERASE fails: %v", held, err)
		}
		world.setIntercept(nil)
		if _, err := v.write(path, []byte("newer")); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if held {
			if _, err := w.client.ResumeFileErasures(world.ctx); err != nil {
				t.Fatal(err)
			}
		}
		if erased, err := world.format2Device("w").eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
			t.Fatalf("held %t: the later erasure: %+v, %v", held, erased, err)
		}

		world.lock = protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED
		world.advance(readers, 0, nil)
		endLock := sync.OnceFunc(func() {
			world.lock = protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED
			world.advance(readers, 0, nil)
		})
		world.setIntercept(func(device *epochDevice, _ *http.Request) error {
			if device == w {
				endLock()
			}
			return nil
		})
		_, err := w.client.ResumeFileErasures(world.ctx)
		world.setIntercept(nil)
		if err != nil || world.lock != protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED || w.fileEraseRecordCount() != 1 {
			t.Fatalf("held %t: as the lock ends: %v, %s, %d records", held, err, world.lock, w.fileEraseRecordCount())
		}
		if _, err := w.client.ResumeFileErasures(world.ctx); err != nil || w.fileEraseRecordCount() != 0 {
			t.Fatalf("held %t: the next look: %v, %d records", held, err, w.fileEraseRecordCount())
		}
		// the later one may stay listed until the next CUT, complete
		if count := w.indexErasureCount(); 1 < count {
			t.Fatalf("held %t: %d erasures wait in the search index", held, count)
		}
	}
}
