// Erasing one file on the real engine (§11.12's file and holders rows; STORE-4; evs_file_erase.go, evs_erase_holders.go):
// sidecar.EvsClient devices in the format2 gate against an evsservice.EvsEngine over FakeHost's stores, in a group
// inbox, whose files keep their keys in slots.
//
//	keys     w previews a file of two versions, types its path and the word, and the path is removed, no version of it
//	         opens on any device, its slots hold no key, its search documents are cut and the erasure reads done; a
//	         second file is untouched
//	holders  the preview lists every other device that reads the repo. After the erasure the list leaves out w; v and r
//	         leave it by the head of the erasure ref each names in a HeadCheck, and only by one at or past the ERASE; v's
//	         next write, which stands on the removal, shows nothing of the keys v holds; d, removed since, stays and is
//	         marked so, a later ERASE of the same erasure, which d could no longer read, taking it off no list
//	again    the same path refuses as erased, and a run cut off after the removal is finished by the same act
//	carried  a run cut off before the ERASE is carried on by the device's next start, at once, one that failed once its
//	         wait is over, and one whose file was written again since by nobody until the person erases it again, unless
//	         its ERASE had committed: that one ends, whatever stands at the path; a removal that never landed leaves the
//	         file as it was; and an erasure another admin's device ended meanwhile is answered as erased
//	refuse   a device that administers nothing, a wrong path or word, and a write that landed since the preview change
//	         nothing

package sidecartest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// The labels of holders, sorted, each removed one marked with a minus.
func (self *epochWorld) holderLabels(holders []*sidecar.SidecarErasureHolder) []string {
	labels := []string{}
	for _, holder := range holders {
		for label, signer := range self.signers {
			if signer.SidecarId == holder.SidecarId {
				if holder.Removed {
					label = "-" + label
				}
				labels = append(labels, label)
			}
		}
	}
	slices.Sort(labels)
	return labels
}

// The one erasure device lists.
func (self *epochDevice) onlyErasure() *sidecar.SidecarErasure {
	self.world.t.Helper()
	erasures, err := self.repo.Erasures(self.world.ctx)
	if err != nil || len(erasures) != 1 {
		self.world.t.Fatalf("%s lists the erasures %v: %v", self.label, erasures, err)
	}
	return erasures[0]
}

// Previews path and erases it as a person who typed what the preview shows.
func (self *epochDevice) eraseFile(path string) (*sidecar.EvsFileErased, error) {
	preview, err := self.repo.PreviewFileErase(self.world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		return nil, err
	}
	return self.repo.EraseFile(self.world.ctx, &sidecar.EvsFileEraseArgs{
		PreviewId: preview.PreviewId, ConfirmPath: path, ConfirmWord: sidecar.EvsFileEraseConfirmWord,
	})
}

func newFileEraseWorld(t *testing.T) *epochWorld {
	t.Helper()
	return newVersionlessWorldWithInbox(t, protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_GROUP)
}

func TestEvsFileEraseOfAnInboxFileDestroysItsKeysEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	kept := versionlessContent("kept", 2*1024)
	if _, err := w.write("team/keep.bin", kept); err != nil {
		t.Fatal(err)
	}
	before := world.slotKeys()
	path := "team/secret.bin"
	for _, label := range []string{"secret one", "secret two"} {
		if _, err := w.write(path, versionlessContent(label, 2*1024)); err != nil {
			t.Fatal(err)
		}
	}
	slots := epochNewSlots(before, world.slotKeys())
	if len(slots) == 0 {
		t.Fatal("the file's versions added no slot")
	}
	preview, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Route != sidecar.EvsFileEraseKeys || preview.VersionCount != 2 || preview.Removed {
		t.Fatalf("the preview %+v", preview)
	}
	if labels := world.holderLabels(preview.Holders); !slices.Equal(labels, []string{"d", "m", "r", "v"}) {
		t.Fatalf("the preview's holders %v", labels)
	}
	// nothing changed yet
	world.requireReads("after the preview", path, versionlessContent("secret two", 2*1024))

	erased, err := w.repo.EraseFile(world.ctx, &sidecar.EvsFileEraseArgs{
		PreviewId: preview.PreviewId, ConfirmPath: path, ConfirmWord: sidecar.EvsFileEraseConfirmWord,
	})
	if err != nil {
		t.Fatal(err)
	}
	if erased.State != sidecar.SidecarErasureDone || erased.Route != sidecar.EvsFileEraseKeys {
		t.Fatalf("the erasure %+v", erased)
	}
	for _, slotId := range slots {
		if count := world.slotKeyCount(slotId); 0 < count {
			t.Fatalf("slot %s holds %d keys after the erasure", slotId, count)
		}
	}
	// the two versions and the removal, none of them opening
	world.requireNoVersionOpens("after the erasure", path, 3)
	world.requireReads("after the erasure", "team/keep.bin", kept)

	listed := world.format2Device("m").onlyErasure()
	if listed.ErasureId != erased.ErasureId || listed.State != sidecar.SidecarErasureDone || listed.Path != path ||
		listed.EraserSidecarId != w.signer.SidecarId || listed.ErasedAt.IsZero() {
		t.Fatalf("the erasure as another device lists it: %+v", listed)
	}
	if _, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path}); !errors.Is(err, sidecar.ErrEvsFileErased) {
		t.Fatalf("erased again: %v", err)
	}
}

func TestEvsFileEraseHoldersLeaveOnlyOnProofEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w, v, m := world.format2Device("w"), world.format2Device("v"), world.format2Device("m")
	if _, err := v.write("team/v.txt", []byte("v before")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.write("team/secret.txt", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Hour)
	if _, err := w.eraseFile("team/secret.txt"); err != nil {
		t.Fatal(err)
	}
	refId := world.mainRefId(w)
	removal := world.head(refId).GetVersion()
	list := func(when string, want ...string) *sidecar.SidecarErasure {
		t.Helper()
		erasure := w.onlyErasure()
		if labels := world.holderLabels(erasure.Holders); !erasure.HoldersKnown || !slices.Equal(labels, want) {
			t.Fatalf("%s: holders %v (known %t), want %v", when, labels, erasure.HoldersKnown, want)
		}
		return erasure
	}
	first := list("just erased", "d", "m", "r", "v")
	for _, holder := range first.Holders {
		// v's write before the erasure is the last this device knows of it, and it knows of no other's
		if (holder.SidecarId == v.signer.SidecarId) == holder.LastSync.IsZero() || first.ErasedAt.Before(holder.LastSync) {
			t.Fatalf("holder %+v of an erasure at %s", holder, first.ErasedAt)
		}
		if holder.MemberId == nil || *holder.MemberId != world.memberId {
			t.Fatalf("holder %+v names no member", holder)
		}
	}

	world.clock.Advance(time.Minute)
	if _, err := v.write("team/v.txt", []byte("v after")); err != nil {
		t.Fatal(err)
	}
	// v read the removal, which says nothing of the keys it holds, and its last sync shown stays the one before
	for _, holder := range list("after v's write", "d", "m", "r", "v").Holders {
		if holder.SidecarId == v.signer.SidecarId && (holder.LastSync.IsZero() || first.ErasedAt.Before(holder.LastSync)) {
			t.Fatalf("v of an erasure at %s: %+v", first.ErasedAt, holder)
		}
	}

	// what a peer names in a HeadCheck: the removal, or a head of the erasure ref below the ERASE, proves nothing
	erasureRefId := sidecar.EvsErasureRefId(world.repoId)
	named := func(refId sidecar.Id, version uint64) []*protocol.RefHead {
		return []*protocol.RefHead{{RepoId: world.repoId.Bytes(), RefId: refId.Bytes(), Version: version, Chain: bytes.Repeat([]byte{1}, 32)}}
	}
	erase := world.head(erasureRefId).GetVersion()
	w.client.NotePeerRefs(world.signers["r"].SidecarId, named(refId, removal))
	list("after r named the removal", "d", "m", "r", "v")
	w.client.NotePeerRefs(world.signers["r"].SidecarId, named(erasureRefId, erase-1))
	list("after r named an old erasure", "d", "m", "r", "v")
	w.client.NotePeerRefs(world.signers["r"].SidecarId, named(erasureRefId, erase))
	list("after r named the ERASE", "d", "m", "v")
	w.client.NotePeerRefs(v.signer.SidecarId, named(erasureRefId, erase))
	list("after v named the ERASE", "d", "m")

	// d loses its access without syncing: its copy is not recalled
	world.advance([]string{"w", "v", "m", "r"}, 0, nil)
	list("after d was removed", "-d", "m")
	// what m itself holds is not its own to list
	if labels := world.holderLabels(m.onlyErasure().Holders); slices.Contains(labels, "m") || slices.Contains(labels, "w") {
		t.Fatalf("m lists %v", labels)
	}
}

func TestEvsFileEraseCutOffAfterTheRemovalIsFinishedByTheSameActEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	path := "team/secret.txt"
	before := world.slotKeys()
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	// what a device killed after its removal leaves: the path gone, its kept version standing
	if _, err := w.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Remove: true}); err != nil {
		t.Fatal(err)
	}
	if count := world.slotKeyCount(slots[0]); count == 0 {
		t.Fatal("a removal alone took the key")
	}
	erased, err := w.eraseFile(path)
	if err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the erasure of a removed file: %+v %v", erased, err)
	}
	for _, slotId := range slots {
		if count := world.slotKeyCount(slotId); 0 < count {
			t.Fatalf("slot %s holds %d keys", slotId, count)
		}
	}
	if listed := w.onlyErasure(); listed.Path != path || listed.ErasureId != erased.ErasureId {
		t.Fatalf("the erasure listed %+v", listed)
	}
}

func TestEvsFileEraseRefusalsChangeNothingEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	path := "team/secret.txt"
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	preview, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	head := func() uint64 { return world.head(world.mainRefId(w)).GetVersion() }
	standing := head()
	if _, err := v.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path}); !errors.Is(err, sidecar.ErrEvsFileEraseRefused) {
		t.Fatalf("a device that administers nothing: %v", err)
	}
	for _, args := range []*sidecar.EvsFileEraseArgs{
		{PreviewId: preview.PreviewId, ConfirmPath: "team/secret", ConfirmWord: sidecar.EvsFileEraseConfirmWord},
		{PreviewId: preview.PreviewId, ConfirmPath: path},
	} {
		if _, err := w.repo.EraseFile(world.ctx, args); !errors.Is(err, sidecar.ErrEvsFileEraseConfirm) {
			t.Fatalf("confirmed by %q and %q: %v", args.ConfirmPath, args.ConfirmWord, err)
		}
	}
	if _, err := w.repo.EraseFile(world.ctx, &sidecar.EvsFileEraseArgs{PreviewId: sidecar.NewId(), ConfirmPath: path, ConfirmWord: sidecar.EvsFileEraseConfirmWord}); !errors.Is(err, sidecar.ErrEvsFileErasePreviewMissing) {
		t.Fatalf("an unknown preview: %v", err)
	}
	for _, reserved := range []string{"m/202612/00/x", "vault/00/x", ".ur-index/i1/settings", "team"} {
		if _, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: reserved}); !errors.Is(err, sidecar.ErrEvsFileErasePath) {
			t.Fatalf("%s: %v", reserved, err)
		}
	}
	if head() != standing {
		t.Fatalf("a refusal moved the head from %d to %d", standing, head())
	}
	// another device's write since the preview: the person was shown another file
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.repo.EraseFile(world.ctx, &sidecar.EvsFileEraseArgs{PreviewId: preview.PreviewId, ConfirmPath: path, ConfirmWord: sidecar.EvsFileEraseConfirmWord}); !errors.Is(err, sidecar.ErrEvsFileEraseStale) {
		t.Fatalf("a file written since: %v", err)
	}
	world.requireReads("after the refusals", path, []byte("newer"))
	if erasures, err := w.repo.Erasures(world.ctx); err != nil || len(erasures) != 0 {
		t.Fatalf("erasures after refusals: %v %v", erasures, err)
	}
}

// An erasure's index rewrite sends ERASEs of its own after the first, so a device that read the repo at the first and
// lost its access before the last keeps its place.
func TestEvsErasureHoldersCountTheReadersAtEachEraseEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	erasureId := sidecar.NewId()
	erase := func(path string, complete bool) {
		t.Helper()
		if _, err := w.write(path, []byte(path)); err != nil {
			t.Fatal(err)
		}
		keys, err := w.repo.SlotKeysOf(world.ctx, nil, []string{path})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: erasureId, Keys: keys, Complete: complete}); err != nil {
			t.Fatal(err)
		}
	}
	erase("team/first.txt", false)
	world.advance([]string{"w", "v", "m", "r"}, 0, nil)
	world.clock.Advance(time.Hour)
	erase("team/last.txt", true)
	if labels := world.holderLabels(w.onlyErasure().Holders); !slices.Equal(labels, []string{"-d", "m", "r", "v"}) {
		t.Fatalf("the holders %v", labels)
	}
}

// Whether a request destroys keys: an ERASE.
func fileEraseIsErase(request *http.Request) bool {
	return strings.HasSuffix(request.URL.Path, "/slots/delete")
}

func TestEvsFileEraseCutOffIsCarriedOnAtTheNextStartEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	path := "team/secret.txt"
	before := world.slotKeys()
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	preview, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	// the device dies as it sends the ERASE, its removal committed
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
	if count := world.slotKeyCount(slots[0]); count == 0 {
		t.Fatal("the key went with no ERASE")
	}

	restart := func() *epochDevice {
		device := world.deviceOn("w", w.store, nil)
		device.client.SetFormat2Source(func() bool { return true })
		device.client.EnableFormat2Reader()
		return device
	}
	started := restart()
	cut := started.onlyErasure()
	// nothing carries it on until the client's loop, or its caller, does
	if cut.State != sidecar.SidecarErasureStalled || cut.Path != path || cut.EraserSidecarId != w.signer.SidecarId || cut.HoldersKnown {
		t.Fatalf("the erasure cut off is listed %+v", cut)
	}
	if next, err := started.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Fatalf("the next start: due %s, %v", next, err)
	}
	for _, slotId := range slots {
		if count := world.slotKeyCount(slotId); 0 < count {
			t.Fatalf("slot %s holds %d keys", slotId, count)
		}
	}
	if done := restart().onlyErasure(); done.State != sidecar.SidecarErasureDone || done.ErasureId != cut.ErasureId || done.Path != path || !done.HoldersKnown {
		t.Fatalf("the erasure carried on is listed %+v", done)
	}
	world.requireNoVersionOpens("carried on", path, 2)
}

func TestEvsFileEraseThatFailedWaitsAndIsHeldOnceTheFileChangedEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	path := "team/secret.txt"
	fail := func() {
		t.Helper()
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
	}
	wait := sidecar.DefaultEvsSettings().FileEraseRetryInterval
	before := world.slotKeys()
	if _, err := w.write(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	fail()
	due := world.clock.Now().Add(wait)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || next.IsZero() || due.Before(next) || world.slotKeyCount(slots[0]) == 0 {
		t.Fatalf("before its wait is over: due %s, %v", next, err)
	}
	world.clock.Advance(wait)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || 0 < world.slotKeyCount(slots[0]) {
		t.Fatalf("once its wait is over: due %s, %v", next, err)
	}

	// v writes the path again before the next is carried on: the person confirmed another file
	path = "team/other.txt"
	before = world.slotKeys()
	if _, err := w.write(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	slots = epochNewSlots(before, world.slotKeys())
	fail()
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(wait)
	for range 2 {
		if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || world.slotKeyCount(slots[0]) == 0 {
			t.Fatalf("a file written since: due %s, %v", next, err)
		}
		world.clock.Advance(wait)
	}
	world.requireReads("held", path, []byte("newer"))
	erasures, err := w.repo.Erasures(world.ctx)
	if err != nil || len(erasures) != 2 || erasures[1].State != sidecar.SidecarErasureStalled || erasures[1].Path != path {
		t.Fatalf("the held erasure is listed %v: %v", erasures, err)
	}
	// erased again as it now stands, both versions go and the held one with them
	if erased, err := w.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone || 0 < world.slotKeyCount(slots[0]) {
		t.Fatalf("erased again: %+v, %v", erased, err)
	}
	if erasures, err = w.repo.Erasures(world.ctx); err != nil || len(erasures) != 2 || erasures[1].State != sidecar.SidecarErasureDone {
		t.Fatalf("the erasures at the end %v: %v", erasures, err)
	}
}

// w goes offline once its ERASE has committed, before the index is known to hold none of the file and the erasure is said
// to be complete; before it tries again v makes a new file at the path, or a directory there, which v may remove again.
// The try ends the erasure and leaves v's file as it is. Where the person erased the new file too meanwhile, both
// erasures end.
func TestEvsFileEraseEndsThoughThePathIsWrittenAgainEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	for _, c := range []struct {
		again        string
		erasedAgain  bool
		removedAgain bool
	}{{again: path}, {again: path + "/notes.txt"}, {again: path + "/notes.txt", removedAgain: true}, {again: path, erasedAgain: true}} {
		t.Logf("Case %+v", c)
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		before := world.slotKeys()
		if _, err := w.write(path, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		slots := epochNewSlots(before, world.slotKeys())
		offline := atomic.Bool{}
		world.setAnswered(func(device *epochDevice, request *http.Request, response *http.Response) {
			if device == w && fileEraseIsErase(request) && response.StatusCode == http.StatusOK {
				offline.Store(true)
			}
		})
		world.setIntercept(func(device *epochDevice, _ *http.Request) error {
			if device == w && offline.Load() {
				return errors.New("the device is offline")
			}
			return nil
		})
		if erased, err := w.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureRewriting || !offline.Load() || 0 < world.slotKeyCount(slots[0]) {
			t.Fatalf("an erasure cut off after its ERASE: %+v, %v", erased, err)
		}
		world.setAnswered(nil)
		world.setIntercept(nil)

		if _, err := v.write(c.again, []byte("newer")); err != nil {
			t.Fatal(err)
		}
		erasureCount := 1
		if c.erasedAgain {
			if erased, err := w.eraseFile(c.again); err != nil || erased.State != sidecar.SidecarErasureDone {
				t.Fatalf("the new file's erasure: %+v, %v", erased, err)
			}
			erasureCount = 2
		}
		if c.removedAgain {
			if _, err := v.writePaths(map[string][]byte{path: nil}); err != nil {
				t.Fatal(err)
			}
		}
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
			t.Fatalf("once its wait is over: due %s, %v", next, err)
		}
		// as every admin's device lists it, from evs's state alone
		erasures, err := v.repo.Erasures(world.ctx)
		if err != nil || len(erasures) != erasureCount {
			t.Fatalf("%d erasures listed, %v", len(erasures), err)
		}
		for _, erasure := range erasures {
			if erasure.State != sidecar.SidecarErasureDone || erasure.Path != path {
				t.Fatalf("an erasure is listed %+v", erasure)
			}
		}
		if !c.erasedAgain && !c.removedAgain {
			world.requireReads("after the erasure", c.again, []byte("newer"))
		}
	}
}

// evs commits an ERASE before it rewrites the slots, so one whose rewrite failed leaves a key that every device's list
// calls erased. w learns nothing more of it before v writes the path again: its try has evs finish the slot before it
// says the erasure complete.
func TestEvsFileEraseEndsOnlyOnceItsKeysAreGoneEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	path := "team/secret.txt"
	before := world.slotKeys()
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	if _, err := world.host.Blobs.Faults().Add(&FaultPlan{
		Op: FaultOpPut, KeyPrefix: evsservice.SlotKey(world.repoId, slots[0]), Result: FailBeforeApply, Repeat: -1,
	}); err != nil {
		t.Fatal(err)
	}
	offline := atomic.Bool{}
	world.setAnswered(func(device *epochDevice, request *http.Request, _ *http.Response) {
		if device == w && fileEraseIsErase(request) {
			offline.Store(true)
		}
	})
	world.setIntercept(func(device *epochDevice, _ *http.Request) error {
		if device == w && offline.Load() {
			return errors.New("the device is offline")
		}
		return nil
	})
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) || !offline.Load() || world.slotKeyCount(slots[0]) == 0 {
		t.Fatalf("an erasure whose slot was not rewritten: %v, %d keys left", err, world.slotKeyCount(slots[0]))
	}
	world.setAnswered(nil)
	world.setIntercept(nil)

	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	// the first try meets the slot as it was
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || next.IsZero() || world.slotKeyCount(slots[0]) == 0 {
		t.Fatalf("its slot not rewritten yet: due %s, %v, %d keys left", next, err, world.slotKeyCount(slots[0]))
	}
	if erasures, err := v.repo.Erasures(world.ctx); err != nil || len(erasures) != 1 || erasures[0].State == sidecar.SidecarErasureDone {
		t.Fatalf("with a key left the erasure is listed %v: %v", erasures, err)
	}
	world.host.Blobs.Faults().Clear()
	world.clock.Advance(2 * sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || 0 < world.slotKeyCount(slots[0]) {
		t.Fatalf("once its wait is over: due %s, %v, %d keys left", next, err, world.slotKeyCount(slots[0]))
	}
	if erasures, err := v.repo.Erasures(world.ctx); err != nil || len(erasures) != 1 || erasures[0].State != sidecar.SidecarErasureDone {
		t.Fatalf("the erasure is listed %v: %v", erasures, err)
	}
	world.requireReads("after the erasure", path, []byte("newer"))
}

func TestEvsFileEraseWhoseRemovalNeverLandedLeavesTheFileEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w := world.format2Device("w")
	path := "team/secret.txt"
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	preview, err := w.repo.PreviewFileErase(world.ctx, &sidecar.EvsFileErasePreviewArgs{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	killed, kill := context.WithCancel(world.ctx)
	defer kill()
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if strings.HasSuffix(request.URL.Path, "/push") {
			kill()
			return context.Canceled
		}
		return nil
	})
	if _, err := w.repo.EraseFile(killed, &sidecar.EvsFileEraseArgs{PreviewId: preview.PreviewId, ConfirmPath: path, ConfirmWord: sidecar.EvsFileEraseConfirmWord}); err == nil {
		t.Fatal("an erasure whose removal was not sent answered as done")
	}
	world.setIntercept(nil)
	// a removal still on its way may land yet
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || next.IsZero() {
		t.Fatalf("just cut off: due %s, %v", next, err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Fatalf("once it must have landed: due %s, %v", next, err)
	}
	world.requireReads("after the tries", path, []byte("secret"))
	if erasures, err := w.repo.Erasures(world.ctx); err != nil || len(erasures) != 0 {
		t.Fatalf("the erasures %v: %v", erasures, err)
	}
}

// Another admin's device ends the same erasure while this one's ERASE is lost: the file is erased, and nothing is left to
// carry on.
func TestEvsFileEraseThatAnotherDeviceEndedReadsErasedEndToEnd(t *testing.T) {
	world := newFileEraseWorld(t)
	w, second := world.format2Device("w"), world.format2Device("w")
	path := "team/secret.txt"
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device != w || !fileEraseIsErase(request) {
			return nil
		}
		if _, err := second.eraseFile(path); err != nil && !errors.Is(err, sidecar.ErrEvsFileErased) {
			t.Errorf("the second device: %v", err)
		}
		return errors.New("the ERASE was not sent")
	})
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileErased) || errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
		t.Fatalf("a file another device erased: %v", err)
	}
	world.setIntercept(nil)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Fatalf("what is left: due %s, %v", next, err)
	}
	if listed := w.onlyErasure(); listed.State != sidecar.SidecarErasureDone {
		t.Fatalf("the erasure %+v", listed)
	}
}

// Erases path and goes offline once the ERASE has committed, before the index is known to hold none of the file and the
// erasure is said to be complete.
func (self *epochDevice) eraseFileCutOff(path string) {
	self.world.t.Helper()
	offline := atomic.Bool{}
	self.world.setAnswered(func(device *epochDevice, request *http.Request, response *http.Response) {
		if device == self && fileEraseIsErase(request) && response.StatusCode == http.StatusOK {
			offline.Store(true)
		}
	})
	self.world.setIntercept(func(device *epochDevice, _ *http.Request) error {
		if device == self && offline.Load() {
			return errors.New("the device is offline")
		}
		return nil
	})
	if erased, err := self.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureRewriting || !offline.Load() {
		self.world.t.Fatalf("an erasure cut off after its ERASE: %+v, %v", erased, err)
	}
	self.world.setAnswered(nil)
	self.world.setIntercept(nil)
}

// Every erasure device lists is done, count of them.
func (self *epochDevice) requireErased(when string, count int) {
	self.world.t.Helper()
	erasures, err := self.repo.Erasures(self.world.ctx)
	if err != nil || len(erasures) != count {
		self.world.t.Fatalf("%s: %s lists %d erasures: %v", when, self.label, len(erasures), err)
	}
	for _, erasure := range erasures {
		if erasure.State != sidecar.SidecarErasureDone {
			self.world.t.Fatalf("%s: %s lists %+v", when, self.label, erasure)
		}
	}
}

// Changes the one record of an erasure that device keeps, as another build or another clock left it.
func (self *epochDevice) changeFileEraseRecord(change func(record map[string]any)) {
	self.world.t.Helper()
	entries, err := self.store.List("file-erases/")
	if err != nil || len(entries) != 1 {
		self.world.t.Fatalf("%d records: %v", len(entries), err)
	}
	reader, err := self.store.Open(entries[0].Name)
	if err != nil {
		self.world.t.Fatal(err)
	}
	defer reader.Close()
	record := map[string]any{}
	if err := json.NewDecoder(reader).Decode(&record); err != nil {
		self.world.t.Fatal(err)
	}
	change(record)
	writer, err := self.store.Create(entries[0].Name)
	if err != nil {
		self.world.t.Fatal(err)
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(record); err != nil {
		self.world.t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		self.world.t.Fatal(err)
	}
}

// A completion names a key that its erasure's ERASE named first and no other ERASE since. Another ERASE may have named
// every one: an older build's, which erased the file made at the path since with every key of the path's history, or this
// erasure's own from a second device, sent while evs had yet to rewrite the slot. The erasure ends all the same.
func TestEvsFileEraseEndsThoughItsKeysWereNamedAgainEndToEnd(t *testing.T) {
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
	older := world.format2Device("w")
	if _, err := older.write(path, nil); err != nil {
		t.Fatal(err)
	}
	keys, err := older.repo.SlotKeysOf(world.ctx, nil, []string{path})
	if err != nil || len(keys) != 2 {
		t.Fatalf("%d keys of the path's history: %v", len(keys), err)
	}
	if _, err := older.repo.Erase(world.ctx, &sidecar.EvsEraseArgs{ErasureId: sidecar.NewId(), Keys: keys, Complete: true}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("after an older build's erasure: due %s, %v", next, err)
	}
	v.requireErased("after an older build's erasure", 2)

	world = newFileEraseWorld(t)
	w, v = world.format2Device("w"), world.format2Device("v")
	second := world.format2Device("w")
	before := world.slotKeys()
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	sent := false
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device != w || !fileEraseIsErase(request) || sent {
			return nil
		}
		sent = true
		if _, err := world.host.Blobs.Faults().Add(&FaultPlan{
			Op: FaultOpPut, KeyPrefix: evsservice.SlotKey(world.repoId, slots[0]), Result: FailBeforeApply, Repeat: -1,
		}); err != nil {
			t.Error(err)
		}
		if _, err := second.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) {
			t.Errorf("the second device's erasure, its slot not rewritten: %v", err)
		}
		world.host.Blobs.Faults().Clear()
		return nil
	})
	if _, err := w.eraseFile(path); err != nil || !sent {
		t.Fatalf("two devices at once: %v", err)
	}
	world.setIntercept(nil)
	for _, device := range []*epochDevice{w, second} {
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if next, err := device.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
			t.Errorf("after two devices at once: due %s, %v", next, err)
		}
	}
	v.requireErased("after two devices at once", 1)
}

// An erasure this device holds has destroyed nothing yet, or an older build held it though its ERASE had committed: the
// one ends once another device's erasure of the path took its versions, the other as any that is cut off.
func TestEvsFileEraseHeldEndsOnceItsContentIsGoneEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	wait := sidecar.DefaultEvsSettings().FileEraseRetryInterval
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	w.changeFileEraseRecord(func(record map[string]any) {
		record["held"] = true
		delete(record, "padded_size")
	})
	world.clock.Advance(wait)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("held by an older build: due %s, %v", next, err)
	}
	w.requireErased("held by an older build", 1)
	world.requireReads("held by an older build", path, []byte("newer"))

	world = newFileEraseWorld(t)
	w, v = world.format2Device("w"), world.format2Device("v")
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
	world.clock.Advance(wait)
	if _, err := w.client.ResumeFileErasures(world.ctx); err != nil {
		t.Fatal(err)
	}
	if held := w.onlyErasure(); held.State != sidecar.SidecarErasureStalled {
		t.Fatalf("a file written since is listed %+v", held)
	}
	if erased, err := world.format2Device("w").eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("another device's erasure: %+v, %v", erased, err)
	}
	if _, err := v.write(path, []byte("newest")); err != nil {
		t.Fatal(err)
	}
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("after another device's erasure: due %s, %v", next, err)
	}
	w.requireErased("after another device's erasure", 1)
	world.requireReads("after another device's erasure", path, []byte("newest"))
}

// w's ERASE has committed and w never comes back. Whoever erases the file made at the path since ends w's erasure too.
func TestEvsFileEraseEndsWithoutItsDeviceEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	world := newFileEraseWorld(t)
	w, v, second := world.format2Device("w"), world.format2Device("v"), world.format2Device("w")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	if erased, err := second.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the new file's erasure: %+v, %v", erased, err)
	}
	if next, err := second.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("the lost device's erasure: due %s, %v", next, err)
	}
	v.requireErased("without its device", 2)
}

// An erasure whose ERASE has committed is not given up where its device may not erase for a while: it goes on once the
// device may again.
func TestEvsFileEraseGoesOnAfterALostRightEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	wait := sidecar.DefaultEvsSettings().FileEraseRetryInterval
	world := newFileEraseWorld(t)
	w, v := world.format2Device("w"), world.format2Device("v")
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	w.eraseFileCutOff(path)
	if _, err := v.write(path, []byte("newer")); err != nil {
		t.Fatal(err)
	}
	// m administers the repo in w's place, and w after it again
	swap := func() {
		world.signers["w"], world.signers["m"] = world.signers["m"], world.signers["w"]
		world.advance([]string{"w", "v", "m"}, 0, nil)
	}
	swap()
	world.clock.Advance(wait)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || next.IsZero() {
		t.Errorf("with no rights: due %s, %v", next, err)
	}
	swap()
	world.clock.Advance(4 * wait)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Errorf("with its rights back: due %s, %v", next, err)
	}
	v.requireErased("with its rights back", 1)
}

// A try that meets the store away at one of its first requests is made again by itself.
func TestEvsFileEraseTriesAgainOnceTheStoreAnswersEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	wait := sidecar.DefaultEvsSettings().FileEraseRetryInterval
	for failed := 1; failed <= 4; failed += 1 {
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		if _, err := w.write(path, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		w.eraseFileCutOff(path)
		if _, err := v.write(path, []byte("newer")); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(wait)
		sent := 0
		world.setIntercept(func(device *epochDevice, _ *http.Request) error {
			if device != w {
				return nil
			}
			if sent += 1; sent == failed {
				return errors.New("the store is away")
			}
			return nil
		})
		next, err := w.client.ResumeFileErasures(world.ctx)
		if err != nil || sent < failed {
			t.Fatalf("request %d of %d failed: %v", failed, sent, err)
		}
		world.setIntercept(nil)
		if !next.IsZero() {
			world.clock.Advance(next.Sub(world.clock.Now()))
			if next, err = w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
				t.Errorf("request %d failed: due %s, %v", failed, next, err)
				continue
			}
		}
		v.requireErased(fmt.Sprintf("request %d failed", failed), 1)
	}
}

// A wait that a clock a year ahead set is over once the clock is set back.
func TestEvsFileEraseTriesOnceTheClockIsSetBackEndToEnd(t *testing.T) {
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
	w.changeFileEraseRecord(func(record map[string]any) {
		ahead := world.clock.Now().Add(365 * 24 * time.Hour)
		record["set_at_ms"] = ahead.UnixMilli()
		record["next_try_ms"] = ahead.Add(sidecar.DefaultEvsSettings().FileEraseRetryInterval).UnixMilli()
	})
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
		t.Fatalf("once the clock is right: due %s, %v", next, err)
	}
	v.requireErased("once the clock is right", 1)
}

// A format-1 network's one ERASE says the erasure complete as it commits. Where evs could not rewrite the slot after it,
// the person is not told that the file is erased, and the device has evs finish the slot later.
func TestEvsFileEraseOfAFormat1NetworkEndsOnlyOnceItsKeysAreGoneEndToEnd(t *testing.T) {
	world := newEpochWorldWithInbox(t, protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoInbox_REPO_INBOX_GROUP)
	w := world.device("w", nil)
	w.client.SetFormat2Source(func() bool { return false })
	path := "team/secret.txt"
	before := world.slotKeys()
	if _, err := w.write(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	if _, err := world.host.Blobs.Faults().Add(&FaultPlan{
		Op: FaultOpPut, KeyPrefix: evsservice.SlotKey(world.repoId, slots[0]), Result: FailBeforeApply, Repeat: -1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseUnfinished) || world.slotKeyCount(slots[0]) == 0 {
		t.Fatalf("an erasure whose slot was not rewritten: %v, %d keys left", err, world.slotKeyCount(slots[0]))
	}
	world.host.Blobs.Faults().Clear()
	world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
	if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() || 0 < world.slotKeyCount(slots[0]) {
		t.Fatalf("once its wait is over: due %s, %v, %d keys left", next, err, world.slotKeyCount(slots[0]))
	}
	w.requireErased("a format-1 network", 1)
}

// A file of more search documents than the erasure set holds of one erasure (evs_index_parts.go) is erased all the
// same, with one erasure listed, and one of more than an erasure's parts take is refused before anything changed.
func TestEvsFileEraseOfMoreDocumentsThanOneCutEndsEndToEnd(t *testing.T) {
	path := "team/secret.bin"
	content := versionlessContent("a long file", 2*1024)
	world := newFileEraseWorld(t)
	bound := func(partCount int) func(settings *sidecar.EvsSettings) {
		return func(settings *sidecar.EvsSettings) {
			// 2 KiB that may give 8 chunks of text, two a CUT
			settings.FileEraseTextGrowthFactor, settings.FileEraseDocumentMaxCount, settings.FileErasePartMaxCount = 4*1024, 2, partCount
		}
	}
	device := func(label string, partCount int) *epochDevice {
		device := world.device(label, bound(partCount))
		device.client.SetFormat2Source(func() bool { return true })
		device.client.EnableFormat2Reader()
		return device
	}
	before := world.slotKeys()
	w := device("w", 8)
	if _, err := w.write(path, content); err != nil {
		t.Fatal(err)
	}
	slots := epochNewSlots(before, world.slotKeys())
	if _, err := device("w", 3).eraseFile(path); !errors.Is(err, sidecar.ErrEvsFileEraseTooLarge) {
		t.Fatalf("a file past an erasure's parts: %v", err)
	}
	world.requireReads("after the refusal", path, content)

	erased, err := w.eraseFile(path)
	if err != nil || erased.State != sidecar.SidecarErasureDone {
		t.Fatalf("the erasure %+v, %v", erased, err)
	}
	for _, slotId := range slots {
		if count := world.slotKeyCount(slotId); 0 < count {
			t.Fatalf("slot %s holds %d keys after the erasure", slotId, count)
		}
	}
	if listed := world.format2Device("m").onlyErasure(); listed.ErasureId != erased.ErasureId || listed.State != sidecar.SidecarErasureDone {
		t.Fatalf("the erasure as another device lists it: %+v", listed)
	}
}
