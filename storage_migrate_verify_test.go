//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageMigrateSourceHeadsMustMatchItsVerifiedMirror(t *testing.T) {
	ref := &EvsMirrorRef{RefId: Id{1}, Version: 3, Chain: [32]byte{1}}
	other := &EvsMirrorRef{RefId: Id{2}, Version: 1, Chain: [32]byte{2}}
	refHead := &protocol.EvsHeadSummary{RefId: ref.RefId.Bytes(), Version: ref.Version, Chain: ref.Chain[:]}
	otherHead := &protocol.EvsHeadSummary{RefId: other.RefId.Bytes(), Version: other.Version, Chain: other.Chain[:]}
	heads := []*protocol.EvsHeadSummary{refHead, otherHead}
	client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		after := request.URL.Query().Get(EvsMigrationRefsAfterParameter)
		reply := &protocol.EvsRefsReply{Format: 1}
		next := EvsMigrationRefsEnd
		for _, head := range heads {
			key := evsUrlId(Id(head.GetRefId()))
			if key <= after {
				continue
			}
			if len(reply.Refs) == 1 {
				next = evsUrlId(Id(reply.Refs[0].GetRefId()))
				break
			}
			reply.Refs = append(reply.Refs, head)
		}
		reply.All = after == "" && next == EvsMigrationRefsEnd
		writer.Header().Set(EvsMigrationRefsNextHeader, next)
		body, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
			return
		}
		writer.Write(body)
	}), newEvsTestStore(t)).client
	client.settings.MigrationRefPageCount = 1
	repoId := evsTestId("frozen inventory repo")
	mirror, err := newEvsMigrationMirror(client, repoId, evsTestId("frozen inventory migration"), DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	if err := mirror.captureMigrationRefs(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, held := range []*EvsMirrorRef{ref, other} {
		if err := mirror.store.RaiseRef(held); err != nil {
			t.Fatal(err)
		}
	}
	if err := mirror.store.publishMigrationRefInventory(); err != nil {
		t.Fatal(err)
	}
	fold := NewEvsMigrationRefsFold(repoId)
	fold.Add(ref.RefId, ref.Version, ref.Chain)
	fold.Add(other.RefId, other.Version, other.Chain)
	if got, err := mirror.checkMigrationSourceRefs(t.Context()); err != nil || got.Digest() != fold.Digest() {
		t.Fatalf("matching inventory: %+v, %v", got, err)
	}
	heads = heads[:1]
	if _, err := mirror.checkMigrationSourceRefs(t.Context()); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("an extra mirrored ref: %v", err)
	}
	if err := mirror.captureMigrationRefs(t.Context()); !errors.Is(err, ErrEvsMirrorHeadLower) {
		t.Fatalf("capture dropped a previously copied ref: %v", err)
	}
	heads = []*protocol.EvsHeadSummary{refHead, otherHead, {RefId: Id{3}.Bytes(), Version: 1, Chain: other.Chain[:]}}
	if _, err := mirror.checkMigrationSourceRefs(t.Context()); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("a missing mirrored ref: %v", err)
	}
	heads = heads[:2]
	refHead.Version--
	if _, err := mirror.checkMigrationSourceRefs(t.Context()); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("a source behind the verified mirror: %v", err)
	}
	refHead.Version = ref.Version
	refHead.Chain = other.Chain[:]
	if _, err := mirror.checkMigrationSourceRefs(t.Context()); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("a source on a different chain: %v", err)
	}
	refHead.Chain = ref.Chain[:]
	// A new ref advanced after the successful round, but the driver stopped before updating copied-refs.
	// Its independently durable mirror record still has to participate in both capture and cut-over.
	extra := &EvsMirrorRef{RefId: Id{3}, Version: 2, Chain: [32]byte{3}}
	if err := mirror.store.RaiseRef(extra); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.checkMigrationSourceRefs(t.Context()); !errors.Is(err, ErrStorageMigrateCopy) {
		t.Fatalf("stale manifest authorized a boundary with an omitted ref: %v", err)
	}
	if err := mirror.captureMigrationRefs(t.Context()); !errors.Is(err, ErrEvsMirrorHeadLower) {
		t.Fatalf("stale manifest hid a partly copied ref: %v", err)
	}
	for _, name := range []string{evsMigrationCopiedRefs, evsMigrationListedRefs} {
		if err := mirror.store.store.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := mirror.captureMigrationRefs(t.Context()); !errors.Is(err, ErrEvsMirrorHeadLower) {
		t.Fatalf("older mirror with no manifests lost a ref: %v", err)
	}
	extraHead := &protocol.EvsHeadSummary{RefId: extra.RefId.Bytes(), Version: 1, Chain: extra.Chain[:]}
	heads = append(heads, extraHead)
	if err := mirror.captureMigrationRefs(t.Context()); !errors.Is(err, ErrEvsMirrorHeadLower) {
		t.Fatalf("older mirror accepted a rollback: %v", err)
	}
	extraHead.Version, extraHead.Chain = extra.Version, other.Chain[:]
	if err := mirror.captureMigrationRefs(t.Context()); !errors.Is(err, ErrEvsMirrorHeadLower) {
		t.Fatalf("older mirror accepted a fork: %v", err)
	}
	extraHead.Chain = extra.Chain[:]
	if err := mirror.captureMigrationRefs(t.Context()); err != nil {
		t.Fatalf("matching older mirror could not recover its inventory: %v", err)
	}
	if err := mirror.store.publishMigrationRefInventory(); err != nil {
		t.Fatal(err)
	}
	fold.Add(extra.RefId, extra.Version, extra.Chain)
	if got, err := mirror.checkMigrationSourceRefs(t.Context()); err != nil || got.Digest() != fold.Digest() {
		t.Fatalf("rebuilt inventory: %+v, %v", got, err)
	}
}
