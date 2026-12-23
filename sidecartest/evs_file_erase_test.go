// Erasing one file on the real engine (§11.12's file and holders rows; STORE-4; evs_file_erase.go, evs_erase_holders.go):
// sidecar.EvsClient devices in the format2 gate against an evsservice.EvsEngine over FakeHost's stores, in a group
// inbox, whose files keep their keys in slots.
//
//	keys     w previews a file of two versions, types its path and the word, and the path is removed, no version of it
//	         opens on any device, its slots hold no key, its search documents are cut and the erasure reads done; a
//	         second file is untouched
//	holders  the preview lists every other device that reads the repo. After the erasure the list leaves out w; v leaves
//	         it by its next write, which stands on the removal; r, which writes nothing, by the head it names in a
//	         HeadCheck, and only by one at or past the removal; d, removed since, stays and is marked so
//	again    the same path refuses as erased, and a run cut off after the removal is finished by the same act
//	refuse   a device that administers nothing, a wrong path or word, and a write that landed since the preview change
//	         nothing

package sidecartest

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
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
	list("after v's write", "d", "m", "r")

	// what a peer names in a HeadCheck: a head below the removal proves nothing, one at it does
	named := func(version uint64) []*protocol.RefHead {
		return []*protocol.RefHead{{RepoId: world.repoId.Bytes(), RefId: refId.Bytes(), Version: version, Chain: bytes.Repeat([]byte{1}, 32)}}
	}
	w.client.NotePeerRefs(world.signers["r"].SidecarId, named(1))
	list("after r named an old head", "d", "m", "r")
	w.client.NotePeerRefs(world.signers["r"].SidecarId, named(removal))
	list("after r named the removal", "d", "m")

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
