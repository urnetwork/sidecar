//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The phone's held copy still decides the writer, stream, version and erasure of a shared record.
func TestMemberRequesterAcceptsVerifiedSharedRecord(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	net := team.net
	now := time.UnixMilli(net.timeMs)
	repo, reader, writer := team.danaVault, team.benPhone.sidecarId, team.danaLaptop.sidecarId
	ref, leaf := NewId(), [32]byte{1}
	path, err := RecordStreamPath(1)
	if err != nil {
		t.Fatal(err)
	}
	hit := SearchHit{Repo: repo, Ref: ref, Signer: writer, Version: 1, Time: now, Path: path, DocKind: int(IndexDocRecord)}
	copy := &RecordEntryCopy{StreamSidecarId: writer, Version: 1, Path: path, TimeMillis: now.UnixMilli()}
	entry := &RecordReadEntry{Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: writer.Bytes(), Kind: uint32(RecordKindNote)}},
		State: RecordEntryLive, Copies: []*RecordEntryCopy{copy}}
	log := &recordReadLog{complete: true, streamRefIds: map[Id]Id{writer: ref},
		streamPushes: map[Id][]*RecordReadPush{writer: {{Version: 1, Leaves: []RecordReadPushLeaf{{Leaf: leaf}}}}},
		leafEntries:  map[[32]byte]*RecordReadEntry{leaf: entry}}
	source := &memberSearchSource{
		host: &memberSearchHost{running: &Sidecar{clock: &testConfigClock{now: now}}},
		record: &SidecarRecord{writer: &recordWriter{sidecarId: reader, authFunc: func() RecordAuthView { return NewRecordAuthView(net.log.State()) }},
			reader: &RecordReader{logs: map[Id]*recordReadLog{repo: log}}},
	}
	judge := func() func(SearchHit) bool {
		return source.remoteRowsFor(t.Context(), net.log.State(), repo, &SearchRequest{}, map[Id]func() bool{})
	}
	accept := judge()
	if accept == nil || !accept(hit) {
		t.Fatal("the owner's indexed note remained unavailable to its read-only share")
	}
	other := hit
	other.Signer = reader
	if accept(other) {
		t.Fatal("a different writer's claim passed")
	}
	card := hit
	card.DocKind = int(IndexDocDerived)
	card.Path = string(indexRunCardName(NewId()))
	if accept(card) {
		t.Fatal("a derived run without a verified fold passed")
	}
	entry.State = RecordEntryErased
	if accept(hit) {
		t.Fatal("an erased note passed")
	}
	entry.State = RecordEntryLive
	source.record.writer.sidecarId = team.auditorLaptop.sidecarId
	if audit := judge(); audit != nil && audit(hit) {
		t.Fatal("an audit reader without an EvsShare accepted a remote claim")
	}
	source.record.writer.sidecarId = reader
	net.mustPost(team.danaLaptop, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repo.Bytes(), Subject: reader.Bytes()})
	if revoked := judge(); revoked != nil && revoked(hit) {
		t.Fatal("the revoked share accepted another remote claim")
	}
}

// Losing the verified cache ref leaves neither a coverage pin nor a usable erasure check.
func TestMemberRequesterWithholdsHitsWithoutThePhysicalIndexRef(t *testing.T) {
	host := &memberSearchHost{ctx: t.Context(), running: &Sidecar{}}
	host.engine = &SearchEngine{args: SearchEngineArgs{Scope: &memberSearchSource{host: host}}}
	local := memberRequesterLocal{member: host}
	repo, ref := NewId(), NewId()
	if _, _, _, found := local.ownIndex(repo, ref); found {
		t.Fatal("a requester whose source lost standing reported a coverage pin")
	}
	if !local.masked(repo, ref, [16]byte{1}, 1) {
		t.Fatal("a requester whose erasure mask cannot be located admitted a hit")
	}
}

// A phone follows an index before the index's first run is made, and a member's indexer may answer for the same ref by
// then: the rows are held against the erasure masks alone, and one the masks name is still withheld.
func TestMemberRequesterReadsAnIndexWithNoVersionTable(t *testing.T) {
	world := newTestSyncWorld(t, false)
	// one push of ordinary files, whose writer has not indexed them yet
	func() {
		index := world.head.ref
		index.stateLock.Lock()
		defer index.stateLock.Unlock()
		index.states = append(index.states, &testIndexState{head: &indexRefHead{version: 1, chain: [32]byte{1}}, files: map[string][]*testIndexFile{}})
	}()
	world.round(t)
	if world.snapshot(t).Versions() != nil {
		t.Fatal("an index no run was made for has a version table")
	}
	ref, kept, erased := NewId(), testIndexId("doc", 0), testIndexId("doc", 1)
	masked := func(key [16]byte) bool {
		return searchRowMasked(world.sync, world.cache.cache, world.repoId, world.refId, ref, key, 1)
	}
	if masked(kept) || masked(erased) {
		t.Fatal("a row nothing erased was withheld")
	}
	if err := world.cache.cache.ApplyErase(t.Context(), &SearchErase{RepoId: world.repoId, ErasureId: evsTestId("erasure"),
		Documents: []*SearchErasedDocuments{{RefId: world.refId, Keys: [][indexIdByteCount]byte{erased}}}}); err != nil {
		t.Fatal(err)
	}
	if masked(kept) || !masked(erased) {
		t.Fatalf("after the erasure of one row, the kept one masked %t and the erased one %t", masked(kept), masked(erased))
	}
}
