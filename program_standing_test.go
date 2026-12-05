//go:build !ios_extension && !sidecar_http

// Signed Program history cases that standing approval must account for.
package sidecar_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The last proved version can have the original entry and digest after a selected execution change is erased.
func TestProgramStandingManifestCanReappearAfterErasedExecutionChange(t *testing.T) {
	const originalDigest = "704d5cf601e186a23feff3195f7f0829aece100d786e9f1b65b994b1ea6e1284"
	const changedDigest = "19755facbcb1db2bbf79a88a95d618aeba39638c7a1c4ca2e68090ef39dbc1b7"

	ctx := t.Context()
	world := newTestRecordWorld(t)
	first := world.device(true)
	eraser, _ := world.eraserDevice()
	firstRecord, eraserRecord := first.open(), eraser.open()
	firstStore := testOpenProgramStore(t, firstRecord)
	eraserStore := testOpenProgramStore(t, eraserRecord)
	observerRecord := world.device(true).open()
	program := testVaultProgram()

	requireCurrent := func(record *sidecar.SidecarRecord, ref, predecessor *sidecar.RecordEntryRef, writerId sidecar.Id,
		name, wantDigest string) *sidecar.RecordReadEntry {
		t.Helper()
		version, err := testOpenProgramStore(t, record).Get(ctx, program.Id)
		if err != nil || version == nil || version.Program == nil {
			t.Fatalf("read current program for %s: %+v, %v", ref.EntryId, version, err)
		}
		if version.EntryId != ref.EntryId || version.Program.Id != program.Id || version.Program.Name != name ||
			version.WriterSidecarId != writerId || version.Seq != ref.Seq {
			t.Fatalf("current program for %s: %+v", ref.EntryId, version)
		}
		digest, err := sidecar.ProgramManifestSha256(version.Program)
		if err != nil || hex.EncodeToString(digest[:]) != wantDigest {
			t.Fatalf("current execution digest for %s: %x, %v", ref.EntryId, digest, err)
		}

		entry, ok := record.Reader().Entry(world.vaultId, ref.EntryId)
		if !ok || entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || len(entry.SignedBytes) == 0 {
			t.Fatalf("live signed program entry %s: %t, %+v", ref.EntryId, ok, entry)
		}
		header := entry.Header.Header
		if ref.LogId != world.vaultId || entry.LogId != ref.LogId || entry.EntryId != ref.EntryId || entry.Leaf != ref.Leaf ||
			!bytes.Equal(header.GetLogId(), ref.LogId[:]) || !bytes.Equal(header.GetEntryId(), ref.EntryId[:]) ||
			!bytes.Equal(header.GetWriterSidecarId(), writerId[:]) || header.GetSeq() != ref.Seq ||
			!bytes.Equal(header.GetBodyCommitment(), ref.Commitment[:]) {
			t.Fatalf("signed entry %s differs from the landed ref", ref.EntryId)
		}
		body := &protocol.ProgramBody{}
		if err := proto.Unmarshal(entry.Body, body); err != nil || hex.EncodeToString(body.GetManifestSha256()) != wantDigest {
			t.Fatalf("stored execution digest for %s: %x, %v", ref.EntryId, body.GetManifestSha256(), err)
		}

		content := header.GetContent()
		if predecessor == nil {
			if version.Replaces != nil || len(content) != 0 || version.Source != sidecar.RecordSourceObserved {
				t.Fatalf("the observed root has a predecessor or wrong source: %+v, %v", version, content)
			}
		} else if version.Source != sidecar.RecordSourceApprover ||
			version.Replaces == nil || *version.Replaces != predecessor.EntryId || len(content) != 1 ||
			!bytes.Equal(content[0].GetRepoId(), predecessor.LogId[:]) ||
			!bytes.Equal(content[0].GetObjectId(), predecessor.EntryId[:]) ||
			!bytes.Equal(content[0].GetCommitment(), predecessor.Commitment[:]) {
			t.Fatalf("signed entry %s does not replace the proved predecessor %s", ref.EntryId, predecessor.EntryId)
		}
		return entry
	}
	land := func(record *sidecar.SidecarRecord, ref *sidecar.RecordEntryRef) {
		t.Helper()
		if err := record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
			t.Fatalf("land program entry %s: %v", ref.EntryId, err)
		}
	}

	originalRef := testPutVaultProgram(t, firstStore, program, nil, sidecar.RecordSourceObserved)
	land(firstRecord, originalRef)
	requireCurrent(observerRecord, originalRef, nil, first.sidecarId, program.Name, originalDigest)

	world.clock.Advance(time.Second)
	renamed := *program
	renamed.Name = "Renamed example"
	renamedRef := testPutVaultProgram(t, firstStore, &renamed, &originalRef.EntryId, sidecar.RecordSourceApprover)
	land(firstRecord, renamedRef)
	renamedSigned := requireCurrent(observerRecord, renamedRef, originalRef, first.sidecarId, renamed.Name, originalDigest).SignedBytes

	world.clock.Advance(time.Second)
	changed := renamed
	changed.Agents = slices.Clone(renamed.Agents)
	changed.Agents[0].Spec.Instructions = "Review a different example.\n"
	changedRef := testPutVaultProgram(t, eraserStore, &changed, &renamedRef.EntryId, sidecar.RecordSourceApprover)
	land(eraserRecord, changedRef)
	changedSigned := requireCurrent(observerRecord, changedRef, renamedRef, eraser.sidecarId, changed.Name, changedDigest).SignedBytes

	world.clock.Advance(time.Second)
	revertedRef := testPutVaultProgram(t, firstStore, &renamed, &changedRef.EntryId, sidecar.RecordSourceApprover)
	land(firstRecord, revertedRef)
	revertedEntry := requireCurrent(observerRecord, revertedRef, changedRef, first.sidecarId, renamed.Name, originalDigest)

	erasure, err := eraserRecord.Eraser().Erase(ctx, &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{changedRef.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	})
	if err != nil || erasure == nil || erasure.ErasureId == (sidecar.Id{}) || erasure.LogId != world.vaultId ||
		!slices.Equal(erasure.Erased, []sidecar.Id{changedRef.EntryId}) || len(erasure.Missing) != 0 {
		t.Fatalf("erase the selected execution edit: %+v, %v", erasure, err)
	}
	erasures, err := world.streams.For(eraser.sidecarId).ReadErasures(ctx, world.vaultId, 0)
	if err != nil || !slices.ContainsFunc(erasures, func(entry *sidecar.RecordStreamErasure) bool {
		return entry.ErasureId == erasure.ErasureId && entry.EraserSidecarId == eraser.sidecarId && entry.Complete
	}) {
		t.Fatalf("read the committed erasure %s: %v, %v", erasure.ErasureId, erasures, err)
	}

	coldRecord := world.device(true).open()
	coldReader := coldRecord.Reader()
	if err := coldReader.Sync(ctx, world.vaultId); err != nil {
		t.Fatal(err)
	}
	if entry, ok := coldReader.Entry(world.vaultId, changedRef.EntryId); !ok ||
		entry.State != sidecar.RecordEntryErased || entry.Body != nil || entry.Salt != nil ||
		entry.Leaf != changedRef.Leaf || !bytes.Equal(entry.SignedBytes, changedSigned) {
		t.Fatalf("the erased edit's original signed header: %t, %+v", ok, entry)
	}
	if entry, ok := coldReader.Entry(world.vaultId, revertedRef.EntryId); !ok ||
		entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || entry.Leaf != revertedRef.Leaf ||
		!bytes.Equal(entry.SignedBytes, revertedEntry.SignedBytes) || !bytes.Equal(entry.Body, revertedEntry.Body) {
		t.Fatalf("the revert's retained signed entry and body: %t, %+v", ok, entry)
	}

	// The revert has a readable body, and its ancestry is unavailable.
	coldStore := testOpenProgramStore(t, coldRecord)
	edit := sidecar.ProgramPutArgs{
		Program: &renamed, Replaces: &revertedRef.EntryId, Source: sidecar.RecordSourceApprover, Confirmed: true,
	}
	if ref, err := coldStore.Put(ctx, &edit); ref != nil || !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("a confirmed edit used the revert's unresolved ancestry: %+v, %v", ref, err)
	}
	surviving := requireCurrent(coldRecord, renamedRef, originalRef, first.sidecarId, renamed.Name, originalDigest)
	if !bytes.Equal(surviving.SignedBytes, renamedSigned) {
		t.Fatal("the surviving signed definition differs from the one read before the execution edit")
	}
	edit.Replaces = &renamedRef.EntryId
	if ref, err := coldStore.Put(ctx, &edit); err != nil || ref == nil || ref.Spooled ||
		ref.LogId != world.vaultId || ref.EntryId == (sidecar.Id{}) || ref.EntryId == renamedRef.EntryId {
		t.Fatalf("the same writer could not edit the surviving proved version: %+v, %v", ref, err)
	}
}
