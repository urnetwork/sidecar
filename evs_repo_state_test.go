//go:build !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo/ object in a state, with the deletion fields that state carries.
func evsTestRepoObject(state protocol.EvsRepoState, deletionLabel string) *protocol.EvsRepoObject {
	object := &protocol.EvsRepoObject{
		RepoId:    evsTestId("repo").Bytes(),
		Kind:      protocol.RepoKind_REPO_KIND_GENERAL,
		State:     state,
		StateMs:   1,
		Format:    EvsRepoFormat1,
		NetworkId: evsTestId("network").Bytes(),
	}
	if deletionLabel != "" {
		object.DeletionId = evsTestId(deletionLabel).Bytes()
		object.StateMs = 2
	}
	if state == protocol.EvsRepoState_EVS_REPO_DELETED {
		object.StateSigner = evsTestId("signer").Bytes()
	}
	return object
}

// §11.12's state machine: the edges it takes, each state's deletion fields, and nothing else.
func TestEvsRepoTransitionsTakeOnlyTheMachinesEdges(t *testing.T) {
	keying := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_KEYING, "")
	active := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	deleted := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_DELETED, "deletion 1")
	shredding := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_SHREDDING, "deletion 1")
	deletedLater := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_DELETED, "deletion 2")
	deletedLater.StateMs = deleted.GetStateMs() + 1
	deletedLaterUnsigned := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_DELETED, "deletion 2")
	deletedLaterUnsigned.StateMs, deletedLaterUnsigned.StateSigner = deletedLater.GetStateMs(), nil
	shreddingOther := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_SHREDDING, "deletion 2")
	shredded := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_SHREDDED, "deletion 1")
	shreddedOther := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_SHREDDED, "deletion 2")
	cases := []struct {
		name  string
		prior *protocol.EvsRepoObject
		next  *protocol.EvsRepoObject
		ok    bool
	}{
		{name: "activate", prior: keying, next: active, ok: true},
		{name: "delete", prior: active, next: deleted, ok: true},
		{name: "delete now", prior: active, next: shredding, ok: true},
		{name: "restore", prior: deleted, next: active, ok: true},
		{name: "start", prior: deleted, next: shredding, ok: true},
		{name: "a newer now", prior: deleted, next: shreddingOther, ok: true},
		{name: "a later deletion", prior: deleted, next: deletedLater, ok: true},
		{name: "a later deletion with no signer", prior: deleted, next: deletedLaterUnsigned},
		{name: "an earlier deletion", prior: deletedLater, next: deleted},
		{name: "tombstone", prior: shredding, next: shredded, ok: true},
		{name: "another deletion's tombstone", prior: shredding, next: shreddedOther},
		{name: "keying to deleted", prior: keying, next: deleted},
		{name: "back to keying", prior: active, next: keying},
		{name: "a shred restored", prior: shredding, next: active},
		{name: "a tombstone restored", prior: shredded, next: active},
		{name: "active straight to a tombstone", prior: active, next: shredded},
	}
	for _, c := range cases {
		err := CheckEvsRepoTransition(c.prior, c.next)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrEvsRepoTransition)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	unsigned := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_DELETED, "deletion 1")
	unsigned.StateSigner = nil
	if err := CheckEvsRepoTransition(active, unsigned); !errors.Is(err, ErrEvsRepoTransition) {
		t.Errorf("deleted with no signer: %v", err)
	}
	activeNamingDeletion := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "deletion 1")
	if err := CheckEvsRepoTransition(deleted, activeNamingDeletion); !errors.Is(err, ErrEvsRepoTransition) {
		t.Errorf("active naming a deletion: %v", err)
	}
	otherKind := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	otherKind.Kind = protocol.RepoKind_REPO_KIND_RECORD
	if err := CheckEvsRepoTransition(keying, otherKind); !errors.Is(err, ErrEvsRepoTransition) {
		t.Errorf("a kind changed: %v", err)
	}
	format2 := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	format2.Format = EvsRepoFormat2
	if err := CheckEvsRepoTransition(active, format2); err != nil {
		t.Errorf("the format rising: %v", err)
	}
	if err := CheckEvsRepoTransition(format2, active); !errors.Is(err, ErrEvsRepoTransition) {
		t.Errorf("the format falling: %v", err)
	}
}

// repo/'s codec: what it writes it reads back, and ids of any width but 16 or 0 are refused.
func TestEvsRepoObjectCodecHoldsItsShape(t *testing.T) {
	object := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_DELETED, "deletion 1")
	objectBytes, err := MarshalEvsRepoObject(object)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEvsRepoObject(evsTestId("repo"), objectBytes)
	if err != nil || Id(parsed.GetDeletionId()) != evsTestId("deletion 1") {
		t.Fatalf("%v %v", parsed, err)
	}
	if _, err := ParseEvsRepoObject(evsTestId("other repo"), objectBytes); !errors.Is(err, ErrEvsRepoInvalid) {
		t.Errorf("another repo's: %v", err)
	}
	object.StateSigner = []byte("short")
	if _, err := MarshalEvsRepoObject(object); !errors.Is(err, ErrEvsRepoInvalid) {
		t.Errorf("a signer of 5 bytes: %v", err)
	}
	unknownKind := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	unknownKind.Kind = protocol.RepoKind(99)
	if _, err := MarshalEvsRepoObject(unknownKind); !errors.Is(err, ErrEvsRepoInvalid) {
		t.Errorf("an unknown kind: %v", err)
	}
	if !EvsRepoKindKnown(protocol.RepoKind_REPO_KIND_DIRECTORY) || EvsRepoKindKnown(protocol.RepoKind_REPO_KIND_UNSPECIFIED) ||
		!EvsRepoKindOwnerBound(protocol.RepoKind_REPO_KIND_SECRET) || EvsRepoKindOwnerBound(protocol.RepoKind_REPO_KIND_DIRECTORY) {
		t.Error("the kinds table")
	}
}

// A repo/ object in a migration's state under migrationLabel, a moved one naming mode.
func evsTestMigrationObject(state protocol.EvsRepoState, migrationLabel string, mode protocol.EvsStoreMode) *protocol.EvsRepoObject {
	object := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	object.State = state
	object.MigrationId = evsTestId(migrationLabel).Bytes()
	object.MovedTo = mode
	return object
}

// §11.12's Migration's edges (D-EVS-77; owner decision 816): active to moving and back under its migration, moving to
// moved under it naming a mode, arriving to active clearing it, a moved tombstone arriving again only under another
// migration (QD-1559); every state naming its migration, moved alone its mode, and no other edge.
func TestEvsRepoMigrationTransitionsTakeOnlyTheirEdges(t *testing.T) {
	active := evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "")
	moving := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVING, "m1", 0)
	moved := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", protocol.EvsStoreMode_EVS_STORE_NETWORK)
	arriving := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_ARRIVING, "m2", 0)
	begun := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", protocol.EvsStoreMode_EVS_STORE_NETWORK)
	begun.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN
	done := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", protocol.EvsStoreMode_EVS_STORE_NETWORK)
	done.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE
	// a hidden copy that is given up, under the migration that brought it
	givenUp := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m2", protocol.EvsStoreMode_EVS_STORE_ISLAND)
	givenUp.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN
	givenUpWhole := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m2", protocol.EvsStoreMode_EVS_STORE_ISLAND)
	whole := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, "m2", 0)
	bound := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, "m2", 0)
	bound.MigrationGroupForms = bytes.Repeat([]byte{4}, GkmWholeFormsInventoryByteCount)
	bound.MovedGkmFloor = 3
	bound.MigrationWitnessRevision = 1
	bound.MigrationWitnessUpdate = bytes.Repeat([]byte{5}, EvsWholeWitnessUpdateByteCount)
	floorKept := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m2", protocol.EvsStoreMode_EVS_STORE_ISLAND)
	floorKept.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN
	floorKept.MovedGkmFloor = 3
	// a merge's hidden copy, and the next one, which follows only the one given up before it
	merged := func(migrationId Id) *protocol.EvsRepoObject {
		object := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, "m2", 0)
		object.MigrationId, object.MigrationSourceGenesis = migrationId.Bytes(), bytes.Repeat([]byte{6}, sha256.Size)
		return object
	}
	givenUpId := evsTestId("m2")
	givenUpDone := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m2", protocol.EvsStoreMode_EVS_STORE_ISLAND)
	givenUpDone.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE
	givenUpGenesis := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m2", protocol.EvsStoreMode_EVS_STORE_ISLAND)
	givenUpGenesis.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN
	givenUpGenesis.MigrationSourceGenesis = bytes.Repeat([]byte{6}, sha256.Size)
	wholeArriving := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, "m1", 0)
	registering := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, "m1", 0)
	registering.MigrationGroupForms, registering.MigrationWitnessRevision = make([]byte, GkmWholeFormsInventoryByteCount), 1
	registering.MigrationWitnessUpdate = make([]byte, EvsWholeWitnessUpdateByteCount)
	sealed := proto.CloneOf(registering)
	sealed.State, sealed.MigrationWitnessUpdate = protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED, nil
	cases := []struct {
		prior, next *protocol.EvsRepoObject
		ok          bool
	}{
		{prior: arriving, next: givenUp, ok: true},
		{prior: whole, next: givenUp, ok: true},
		{prior: bound, next: givenUp, ok: true},
		{prior: merged(givenUpId), next: givenUp, ok: true},
		{prior: merged(givenUpId), next: givenUpWhole},
		{prior: merged(givenUpId), next: givenUpGenesis},
		{prior: merged(evsTestId("m3")), next: givenUp},
		{prior: givenUpDone, next: merged(NextHostedMergeArrivalId(givenUpId)), ok: true},
		{prior: givenUp, next: merged(NextHostedMergeArrivalId(givenUpId))},
		{prior: givenUpDone, next: merged(givenUpId)},
		{prior: givenUpDone, next: merged(evsTestId("m3"))},
		{prior: givenUpDone, next: merged(NextHostedMergeArrivalId(NextHostedMergeArrivalId(givenUpId)))},
		{prior: active, next: merged(givenUpId)},
		{prior: arriving, next: givenUpWhole},
		{prior: arriving, next: begun},
		{prior: bound, next: floorKept},
		{prior: active, next: givenUp},
		{prior: done, next: whole, ok: true},
		{prior: moved, next: whole},
		{prior: begun, next: whole},
		{prior: active, next: moving, ok: true},
		{prior: moving, next: active, ok: true},
		{prior: moving, next: moved, ok: true},
		{prior: arriving, next: active, ok: true},
		{prior: moved, next: arriving, ok: true},
		{prior: moved, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_ARRIVING, "m1", 0)},
		{prior: moving, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m3", protocol.EvsStoreMode_EVS_STORE_NETWORK)},
		{prior: moving, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", 0)},
		{prior: active, next: moved},
		{prior: moved, next: active},
		{prior: arriving, next: moving},
		{prior: active, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVING, "m1", protocol.EvsStoreMode_EVS_STORE_HOSTED)},
		{prior: active, next: &protocol.EvsRepoObject{RepoId: moving.RepoId, Kind: moving.Kind, State: moving.State, Format: moving.Format, NetworkId: moving.NetworkId}},
		{prior: moving, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_ACTIVE, "m1", 0)},
		{prior: moved, next: evsTestRepoObject(protocol.EvsRepoState_EVS_REPO_SHREDDING, "deletion")},
		{prior: moved, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", protocol.EvsStoreMode_EVS_STORE_ISLAND)},
		// the frees' beginning and end, and no arrival between them
		{prior: moved, next: begun, ok: true},
		{prior: begun, next: done, ok: true},
		{prior: done, next: begun, ok: true},
		{prior: begun, next: moved},
		{prior: begun, next: arriving},
		{prior: done, next: arriving, ok: true},
		// a whole arrival is given back by its own migration alone, naming the store that keeps the repo, its frees begun
		{prior: wholeArriving, next: begun, ok: true},
		{prior: wholeArriving, next: moved},
		// what a registration that was cut off has still to write goes with the copy, and holds up every other end
		{prior: registering, next: begun, ok: true},
		{prior: registering, next: sealed},
		{prior: sealed, next: moved},
		{prior: wholeArriving, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m3", protocol.EvsStoreMode_EVS_STORE_ISLAND)},
		{prior: wholeArriving, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", 0)},
		{prior: arriving, next: evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m2", protocol.EvsStoreMode_EVS_STORE_ISLAND)},
	}
	for i, c := range cases {
		err := CheckEvsRepoTransition(c.prior, c.next)
		if c.ok != (err == nil) {
			t.Errorf("case %d, %s to %s: %v", i, c.prior.GetState(), c.next.GetState(), err)
		}
	}
	for _, object := range []*protocol.EvsRepoObject{moving, moved, arriving, begun, done} {
		objectBytes, err := MarshalEvsRepoObject(object)
		if err != nil {
			t.Fatalf("%s: %v", object.GetState(), err)
		}
		if parsed, err := ParseEvsRepoObject(evsTestId("repo"), objectBytes); err != nil || parsed.GetState() != object.GetState() {
			t.Fatalf("%s parses as %v: %v", object.GetState(), parsed, err)
		}
	}
	short := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_MOVED, "m1", protocol.EvsStoreMode_EVS_STORE_NETWORK)
	short.MigrationId = short.MigrationId[:8]
	if _, err := MarshalEvsRepoObject(short); !errors.Is(err, ErrEvsRepoInvalid) {
		t.Fatalf("a migration id of 8 bytes: %v", err)
	}
	freed := evsTestMigrationObject(protocol.EvsRepoState_EVS_REPO_ARRIVING, "m2", 0)
	freed.MovedFrees = protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE
	if _, err := MarshalEvsRepoObject(freed); !errors.Is(err, ErrEvsRepoInvalid) {
		t.Fatalf("an arrival with frees: %v", err)
	}
}
