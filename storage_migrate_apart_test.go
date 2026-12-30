//go:build !ios_extension && !sidecar_http

package sidecar

// What a merge's compare passes of the segments that only the destination lists.

import (
	"crypto/sha256"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A small versionless file's segment lies in its push's batch record at the source and in seg/ at the destination. The
// compare passes it, and stops at a segment that no version of the source names so or whose bytes are others.
func TestStorageMigrateComparePassesVersionlessContentTheDestinationAloneLists(t *testing.T) {
	repoId, refId := evsTestId("repo"), evsTestId("ref")
	digestOf := func(text string) []byte {
		digest := sha256.Sum256([]byte(text))
		return digest[:]
	}
	object := func(key EvsMirrorKey, digest []byte) *protocol.EvsListedObject {
		name, err := key.Name()
		if err != nil {
			t.Fatal(err)
		}
		return &protocol.EvsListedObject{Key: name, ByteCount: 1, Sha256: digest}
	}
	lister := func(objects ...*protocol.EvsListedObject) *EvsClient {
		return newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			body, err := proto.Marshal(&protocol.EvsObjectsReply{Objects: objects})
			if err != nil {
				t.Error(err)
			}
			writer.Write(body)
		}), newEvsTestStore(t)).client
	}
	history := &EvsMirrorStore{repoId: repoId, store: newEvsTestStore(t), migrationReplay: true}
	named, kept, stranger := digestOf("a setting"), digestOf("a file"), digestOf("nobody's")
	entry, err := proto.Marshal(&protocol.EvsEntryVersion{Chain: []*protocol.EvsLocator{
		{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT), Id: named, Staged: true},
		{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: kept},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := evsMigrationNameVersionless(history.store, &EvsCheckedChange{Change: &protocol.EvsChange{EntrySha256: []byte{1}}, EntryVersion: entry}); err != nil {
		t.Fatal(err)
	}
	statement := object(EvsMirrorStatementKey(refId, 1), digestOf("a statement"))
	mapped := object(EvsMirrorMapPartKey(refId, 1, digestOf("a map"), 0), digestOf("a part"))
	for _, row := range []struct {
		name        string
		destination []*protocol.EvsListedObject
		source      []*protocol.EvsListedObject
		want        string
	}{
		{name: "versionless content", destination: []*protocol.EvsListedObject{object(EvsMirrorSegmentKey(named), named), statement}, source: []*protocol.EvsListedObject{statement}},
		{name: "versionless content last", destination: []*protocol.EvsListedObject{mapped, object(EvsMirrorSegmentKey(named), named)}, source: []*protocol.EvsListedObject{mapped}},
		{name: "other bytes", destination: []*protocol.EvsListedObject{object(EvsMirrorSegmentKey(named), stranger), statement}, source: []*protocol.EvsListedObject{statement}, want: object(EvsMirrorSegmentKey(named), nil).GetKey()},
		{name: "kept content", destination: []*protocol.EvsListedObject{object(EvsMirrorSegmentKey(kept), kept), statement}, source: []*protocol.EvsListedObject{statement}, want: object(EvsMirrorSegmentKey(kept), nil).GetKey()},
		{name: "a segment of no version", destination: []*protocol.EvsListedObject{mapped, object(EvsMirrorSegmentKey(stranger), stranger)}, source: []*protocol.EvsListedObject{mapped}, want: object(EvsMirrorSegmentKey(stranger), nil).GetKey()},
		{name: "a statement of its own", destination: []*protocol.EvsListedObject{mapped, statement}, source: []*protocol.EvsListedObject{mapped}, want: statement.GetKey()},
	} {
		key, err := storageMigrateCompare(t.Context(), lister(row.source...), lister(row.destination...), repoId, true,
			func(string) (bool, error) { return false, nil },
			func(object *protocol.EvsListedObject) (bool, error) {
				return storageMigrateCarriedApart(object, func() (*EvsMirrorStore, error) { return history, nil })
			}, func(*protocol.EvsListedObject) {})
		if err != nil || key != row.want {
			t.Errorf("%s: %q, want %q, %v", row.name, key, row.want, err)
		}
	}
}
