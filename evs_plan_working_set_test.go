//go:build !js && !ios_extension

// The write planner's working set (owner decisions 814 and 815; R-EVS-14; §11's evs working set row: at most 4 MiB in
// the iOS app process, never a whole file, segment or delta base over 1 MiB in RAM): a write's content, the read of
// its previous version and its diff share the write's one blob budget, past which each goes to the sealed store on
// disk, never a buffer, the previous version and the new content read through one chunk at a time; and a delta the
// checkpoint rules drop gives its chunks and budget back at once.
//
// The planner's diff step is measured alone, planChain, with the content and the previous version copied into the
// write's budget as Write and the plan's read put them there. The read itself is the read path's to bound
// (evs_reconstruct.go), and the seal after the plan evs_upload.go's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Planning an update in the write's one budget, the content, the previous version and the diff all in it, the measure
// taking in their copies, grows the live heap by less than the budget, the encoder's settings' worth and eight chunks
// for the readers', the writers' and the sealed store's buffers: under §11's 4 MiB. On a desktop, a file just under
// the 8 MiB chunk threshold whose opening 3 MiB changed, whose content and previous version pass the budget to the
// store, and whose delta then takes it. On a phone, with its settings, a file just under 1 MiB, the most a phone diffs,
// whose opening 384 KiB changed, whose content takes the whole budget, the previous version and the delta then going to
// the store. Each is a diff the checkpoint rules keep, which applied to the previous version gives the new content's
// SHA-256, and once the plan's blobs are closed no chunk is left.
func TestEvsPlanDiffWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, evsComponentName)
	test := newEvsTestClient(t, http.NotFoundHandler(), store)
	repo := test.client.Repo(evsTestId("plan repo"))
	deltaSettings := DefaultEvsGitDeltaSettings()
	// the encoder's index at 10 B an entry, its window, and a chunk of the base and of the delta
	encoderByteCount := int64(deltaSettings.IndexBlockCount*10 + deltaSettings.WindowByteCount + 2*deltaSettings.ChunkByteCount)
	cases := []struct {
		name    string
		size    int64
		changed int64
		phone   bool
	}{
		{name: "desktop", size: EvsChunkThresholdByteCount - 64*1024, changed: 3 * 1024 * 1024},
		{name: "phone", size: 1024*1024 - 4*1024, changed: 384 * 1024, phone: true},
	}
	for _, c := range cases {
		if c.phone {
			ApplyMobileEvsSettings(test.client.settings)
		}
		if EvsChunked(uint64(c.size)) || test.client.settings.DiffMaxByteCount < c.size {
			t.Fatalf("%s: %d B is not diffed", c.name, c.size)
		}
		previousSource := &evsGitGeneratedSource{seed: 815, size: c.size}
		contentSource := &evsGitGeneratedSource{seed: 815, size: c.size, otherUntil: c.changed}
		oid, err := EvsGitBlobOid(io.NewSectionReader(contentSource, 0, c.size), c.size)
		if err != nil {
			t.Fatal(err)
		}
		locator := &protocol.EvsLocator{
			Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: evsTestBytes("plan segment", 32),
			Length: uint32(EvsRecordByteCount(uint64(c.size))),
		}
		previous := &EvsChainState{RecordCount: 1, KeyGeneration: 1, Size: uint64(c.size), LastRecordId: NewEvsSlotId()}
		verified := &EvsVerifiedPath{Entry: &protocol.EvsEntryVersion{Chain: []*protocol.EvsLocator{locator}}}
		plan := &EvsWritePlan{Generation: 1}
		defer plan.closeContents()
		planned := &EvsPlannedPath{Path: "big.bin", Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
		var content, previousContent *Blob
		growth := evsHeapGrowthWhile(t, func() {
			// the write's one budget, as Write makes it: its content first, then the previous version the plan reads
			budget := test.client.newBlobBudget()
			if content, err = CopyToBlob(store, budget, io.NewSectionReader(contentSource, 0, c.size), c.size); err != nil {
				return
			}
			if previousContent, err = CopyToBlob(store, budget, io.NewSectionReader(previousSource, 0, c.size), c.size); err != nil {
				return
			}
			plan.budget = budget
			write := &EvsPathWrite{Path: "big.bin", Content: content}
			err = repo.planChain(context.Background(), plan, planned, write, verified, previous, previousContent, nil, oid)
		})
		if content != nil {
			defer content.Close()
		}
		if previousContent != nil {
			defer previousContent.Close()
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if planned.Checkpoint != EvsCheckpointNone || len(planned.Chain) != 2 || planned.Chain[0].Kept != locator {
			t.Fatalf("%s: checkpoint reason %d, a chain of %d", c.name, planned.Checkpoint, len(planned.Chain))
		}
		record := planned.Chain[1].Record
		if record == nil || record.Kind != protocol.EvsRecordKind_EVS_RECORD_DIFF || record.BaseRecordId != previous.LastRecordId {
			t.Fatalf("%s: the diff's record: %+v", c.name, record)
		}
		deltaSize := record.Body.Size()
		if deltaSize < c.changed || c.size/2 <= deltaSize {
			t.Errorf("%s: a delta of %d B", c.name, deltaSize)
		}
		base, delta := previousContent.Reader(), NewBlobReader(record.Body)
		applied := sha256.New()
		_, err = EvsGitDeltaApply(base, delta, c.size, applied, deltaSettings)
		base.Close()
		delta.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := sha256.New()
		if _, err := io.Copy(want, io.NewSectionReader(contentSource, 0, c.size)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(applied.Sum(nil), want.Sum(nil)) {
			t.Errorf("%s: the diff applied to the previous version is not the new content", c.name)
		}
		bound := uint64(test.client.settings.DeltaBaseMemoryByteCount + encoderByteCount + 8*blobChunkByteCount)
		t.Logf("%s: planning a %d B diff of a %d B file in one budget grew the live heap by %d B, of %d B", c.name, deltaSize, c.size, growth, bound)
		if bound <= growth || evsTestWorkingSetByteCount <= growth {
			t.Errorf("%s: planning grew the live heap by %d B, past the write's budget and the encoder, %d B", c.name, growth, bound)
		}
		plan.closeContents()
		previousContent.Close()
		content.Close()
		if entries, err := blobStoreOf(store).List(blobDirectory); err != nil || len(entries) != 0 {
			t.Errorf("%s: chunks left: %d %v", c.name, len(entries), err)
		}
	}
}

// A delta the checkpoint rules drop, here one that takes the chain's diffs past half the file, is closed as the plan
// falls back to a checkpoint: the plan holds no blob for it, its budget is whole again, and none of its chunks is left,
// whether it was in memory or, with no budget, in the store.
func TestEvsPlanClosesADeltaTheRulesDrop(t *testing.T) {
	store := newEvsTestStore(t)
	repo := newEvsTestClient(t, http.NotFoundHandler(), store).client.Repo(evsTestId("plan repo"))
	const size = 256 * 1024
	previousBytes := make([]byte, size)
	if _, err := (&evsGitGeneratedSource{seed: 815, size: size}).ReadAt(previousBytes, 0); err != nil {
		t.Fatal(err)
	}
	previousContent := BlobOf(previousBytes)
	content := &evsGitGeneratedSource{seed: 815, size: size, otherUntil: 96 * 1024}
	for _, budgetByteCount := range []int64{1024 * 1024, 0} {
		previous := &EvsChainState{
			RecordCount: 2, DiffCount: 1, DiffByteCount: 64 * 1024, KeyGeneration: 1, Size: size, LastRecordId: NewEvsSlotId(),
		}
		verified := &EvsVerifiedPath{Entry: &protocol.EvsEntryVersion{Chain: []*protocol.EvsLocator{
			{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: evsTestBytes("checkpoint", 32)},
			{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: evsTestBytes("diff", 32)},
		}}}
		plan := &EvsWritePlan{Generation: 1, budget: NewBlobBudget(budgetByteCount)}
		planned := &EvsPlannedPath{Path: "dropped.bin", Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
		write := &EvsPathWrite{Path: "dropped.bin", Content: content}
		if err := repo.planChain(context.Background(), plan, planned, write, verified, previous, previousContent, nil, EvsGitOid{}); err != nil {
			t.Fatal(err)
		}
		if planned.Checkpoint != EvsCheckpointDiffsHeavy || len(planned.Chain) != 1 || planned.Chain[0].Record.Kind != protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT {
			t.Fatalf("budget %d: checkpoint reason %d, a chain of %d", budgetByteCount, planned.Checkpoint, len(planned.Chain))
		}
		if len(plan.contents) != 0 || plan.budget.left.Load() != budgetByteCount {
			t.Errorf("budget %d: the plan holds %d blobs, its budget %d left", budgetByteCount, len(plan.contents), plan.budget.left.Load())
		}
		if entries, err := blobStoreOf(store).List(blobDirectory); err != nil || len(entries) != 0 {
			t.Errorf("budget %d: chunks left: %d %v", budgetByteCount, len(entries), err)
		}
	}
}
