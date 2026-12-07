// The keys carry's own rules (storage_migrate_keys.go, storage_migrate_readmit.go), apart from any gkm: the plan from
// two stores' holders, the first write's rotation cause, a carry that needs its form first, the record a restart
// reads, and grants filed again only for subjects the destination admits. FS-134's schedule (sidecartest/fault) runs
// the carry through its kills.

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func storageMigrateKeysHolder(kind sidecar.GkmHolderKind) sidecar.GkmHolder {
	return sidecar.GkmHolder{Kind: kind, Id: sidecar.NewId().Bytes()}
}

func TestStorageMigrateKeysPlan(t *testing.T) {
	leaf := storageMigrateKeysHolder(sidecar.GkmHolderLeaf)
	agent := storageMigrateKeysHolder(sidecar.GkmHolderAgent)
	recovery := storageMigrateKeysHolder(sidecar.GkmHolderRecovery)
	gone := storageMigrateKeysHolder(sidecar.GkmHolderAgent)

	plan := sidecar.PlanStorageMigrateKeys(sidecar.GkmHolders{leaf}, sidecar.GkmHolders{leaf, agent, recovery})
	if len(plan.Deliver) != 2 || len(plan.Recovery) != 1 || len(plan.Behind) != 0 || plan.Cause != sidecar.GkmCauseRequest {
		t.Fatalf("a destination holding every source holder: %+v", plan)
	}
	plan = sidecar.PlanStorageMigrateKeys(sidecar.GkmHolders{leaf, gone}, sidecar.GkmHolders{leaf})
	if len(plan.Deliver) != 1 || len(plan.Behind) != 1 || plan.Cause != sidecar.GkmCauseRemove {
		t.Fatalf("a source holder the destination does not admit: %+v", plan)
	}
}

// A fake gkm counting what the carry asks.
type storageMigrateKeysFake struct {
	source, destination sidecar.GkmHolders
	forms, deliveries   int
	failDeliver         error
	// what a recovery wrap answers, and how many were written
	failRecovery error
	recoveries   int
	marked       sidecar.GkmCause
	// a delivery asked before the rotation's mark was kept
	deliveredUnmarked bool
}

func (self *storageMigrateKeysFake) SourceHolders(ctx context.Context, repoId sidecar.Id) (sidecar.GkmHolders, error) {
	return self.source, nil
}
func (self *storageMigrateKeysFake) DestinationHolders(ctx context.Context, repoId sidecar.Id) (sidecar.GkmHolders, error) {
	return self.destination, nil
}
func (self *storageMigrateKeysFake) Form(ctx context.Context, repoId sidecar.Id) error {
	self.forms += 1
	return nil
}
func (self *storageMigrateKeysFake) Deliver(ctx context.Context, repoId sidecar.Id, holder sidecar.GkmHolder) error {
	if self.marked == 0 {
		self.deliveredUnmarked = true
	}
	if self.failDeliver != nil {
		return self.failDeliver
	}
	self.deliveries += 1
	return nil
}
func (self *storageMigrateKeysFake) RecoveryWrap(ctx context.Context, repoId sidecar.Id, memberId []byte) error {
	if self.failRecovery != nil {
		return self.failRecovery
	}
	self.recoveries += 1
	return nil
}
func (self *storageMigrateKeysFake) MarkRotation(ctx context.Context, repoId sidecar.Id, cause sidecar.GkmCause) error {
	self.marked = cause
	return nil
}

func TestStorageMigrateKeysResumesFromItsRecord(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	leaf := storageMigrateKeysHolder(sidecar.GkmHolderLeaf)
	fake := &storageMigrateKeysFake{source: sidecar.GkmHolders{leaf}, destination: sidecar.GkmHolders{leaf, storageMigrateKeysHolder(sidecar.GkmHolderAgent)}}
	keys, err := sidecar.NewStorageMigrateKeys(store, fake, nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationId, repoId := sidecar.NewId(), sidecar.NewId()
	if _, err := keys.Deliver(t.Context(), migrationId, repoId); !errors.Is(err, sidecar.ErrStorageMigrationState) {
		t.Fatalf("deliveries before the form: %v", err)
	}
	if err := keys.Form(t.Context(), migrationId, repoId); err != nil {
		t.Fatal(err)
	}
	// a gkm that fails a delivery stops the carry with nothing recorded for it
	fake.failDeliver = errors.New("gkm unreachable")
	if _, err := keys.Deliver(t.Context(), migrationId, repoId); err == nil {
		t.Fatal("a failed delivery passed")
	}
	fake.failDeliver = nil
	// a restart reads the record: no second form, each delivery once
	restarted, err := sidecar.NewStorageMigrateKeys(store, fake, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Form(t.Context(), migrationId, repoId); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		result, err := restarted.Deliver(t.Context(), migrationId, repoId)
		if err != nil {
			t.Fatal(err)
		}
		if result.Delivered != 2 || result.Cause != sidecar.GkmCauseRequest {
			t.Fatalf("the carry: %+v", result)
		}
	}
	if fake.forms != 1 || fake.deliveries != 2 || fake.marked != sidecar.GkmCauseRequest {
		t.Fatalf("formed %d, delivered %d, marked %d", fake.forms, fake.deliveries, fake.marked)
	}
	// the engine's record listing skips the carry's records
	engine, err := sidecar.NewStorageMigrationEngine(&sidecar.StorageMigrationEngineArgs{
		Store: store,
		Client: func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			return nil, errors.New("no store")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if migrations, err := engine.List(); err != nil || len(migrations) != 0 {
		t.Fatalf("the engine read %d records: %v", len(migrations), err)
	}
}

type storageMigrateKeysRows struct {
	rows    map[sidecar.Id]*bridge.SidecarRow
	members map[sidecar.Id]*bridge.MemberRow
}

func (self *storageMigrateKeysRows) SidecarIds() []sidecar.Id {
	ids := []sidecar.Id{}
	for id := range self.rows {
		ids = append(ids, id)
	}
	return ids
}
func (self *storageMigrateKeysRows) SidecarRow(sidecarId sidecar.Id) *bridge.SidecarRow {
	return self.rows[sidecarId]
}
func (self *storageMigrateKeysRows) Member(memberId sidecar.Id) *bridge.MemberRow {
	return self.members[memberId]
}

func TestStorageMigrateKeysReadmitGrants(t *testing.T) {
	admitted, member, stranger := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	destination := &storageMigrateKeysRows{
		rows:    map[sidecar.Id]*bridge.SidecarRow{admitted: {SidecarId: admitted.Bytes()}},
		members: map[sidecar.Id]*bridge.MemberRow{member: {}},
	}
	grants := []*sidecar.StorageMigrateGrant{{SubjectId: admitted}, {SubjectId: stranger}, {SubjectId: member}}
	filed := []sidecar.Id{}
	behind, err := sidecar.StorageMigrateRefileGrants(t.Context(), grants, destination, func(ctx context.Context, grant *sidecar.StorageMigrateGrant) error {
		filed = append(filed, grant.SubjectId)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(filed) != 2 || len(behind) != 1 || behind[0].SubjectId != stranger {
		t.Fatalf("filed %v, behind %d", filed, len(behind))
	}
	// a revoked row in the destination is no admission
	source := &storageMigrateKeysRows{rows: map[sidecar.Id]*bridge.SidecarRow{
		admitted: {SidecarId: admitted.Bytes(), DelegationId: make([]byte, 32)},
	}}
	destination.rows[admitted].RevokedAt = 9
	if readmit := sidecar.StorageMigrateReadmitList(source, destination); len(readmit) != 1 || readmit[0].Kind != sidecar.StorageMigrateReadmitAgent {
		t.Fatalf("an agent revoked at the destination: %+v", readmit)
	}
}

// A delivery that waits is neither delivered nor refused: the carry goes on, the mark is kept first, and a restart's
// Resume runs every repo's carry the migration left, each delivery once.
func TestStorageMigrateKeysWaitsAndResumes(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	leaf := storageMigrateKeysHolder(sidecar.GkmHolderLeaf)
	gone := storageMigrateKeysHolder(sidecar.GkmHolderAgent)
	fake := &storageMigrateKeysFake{source: sidecar.GkmHolders{leaf, gone}, destination: sidecar.GkmHolders{leaf, storageMigrateKeysHolder(sidecar.GkmHolderAgent)}}
	keys, err := sidecar.NewStorageMigrateKeys(store, fake, nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationId, repoIds := sidecar.NewId(), []sidecar.Id{sidecar.NewId(), sidecar.NewId()}
	for _, repoId := range repoIds {
		if err := keys.Form(t.Context(), migrationId, repoId); err != nil {
			t.Fatal(err)
		}
	}
	fake.failDeliver = sidecar.ErrStorageMigrateKeysWaits
	result, err := keys.Deliver(t.Context(), migrationId, repoIds[0])
	if err != nil {
		t.Fatalf("a carry whose deliveries wait: %v", err)
	}
	if result.Waiting != 2 || result.Delivered != 0 || result.Refused != 0 || result.Behind != 1 || result.Cause != sidecar.GkmCauseRemove {
		t.Fatalf("the waiting carry: %+v", result)
	}
	if fake.marked != sidecar.GkmCauseRemove || fake.deliveredUnmarked {
		t.Fatalf("the mark was not kept before the deliveries: %d", fake.marked)
	}
	fake.failDeliver = nil
	restarted, err := sidecar.NewStorageMigrateKeys(store, fake, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		results, err := restarted.Resume(t.Context(), migrationId)
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 2 {
			t.Fatalf("resumed %d carries", len(results))
		}
		for _, result := range results {
			if result.Delivered != 2 || result.Waiting != 0 {
				t.Fatalf("a resumed carry: %+v", result)
			}
		}
	}
	if fake.deliveries != 4 {
		t.Fatalf("%d deliveries for 4 recipients", fake.deliveries)
	}
	if results, err := restarted.Resume(t.Context(), sidecar.NewId()); err != nil || len(results) != 0 {
		t.Fatalf("another migration's carries: %d %v", len(results), err)
	}
}

// A recovery wrap is judged as a delivery is: one that waits is tried again by the next run and stops nothing, one
// the destination's state refuses is recorded and never tried again, and one written is written once.
func TestStorageMigrateKeysRecoveryWaitsOrIsRefused(t *testing.T) {
	store := sidecartest.NewFakeStore().Root()
	leaf := storageMigrateKeysHolder(sidecar.GkmHolderLeaf)
	fake := &storageMigrateKeysFake{source: sidecar.GkmHolders{leaf}, destination: sidecar.GkmHolders{
		leaf, storageMigrateKeysHolder(sidecar.GkmHolderRecovery), storageMigrateKeysHolder(sidecar.GkmHolderRecovery),
	}}
	keys, err := sidecar.NewStorageMigrateKeys(store, fake, nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationId, repoId := sidecar.NewId(), sidecar.NewId()
	if err := keys.Form(t.Context(), migrationId, repoId); err != nil {
		t.Fatal(err)
	}
	fake.failRecovery = sidecar.ErrStorageMigrateKeysWaits
	result, err := keys.Deliver(t.Context(), migrationId, repoId)
	if err != nil {
		t.Fatalf("a carry whose recovery wraps wait: %v", err)
	}
	if result.Delivered != 1 || result.Waiting != 2 || result.Recovered != 0 || result.Refused != 0 {
		t.Fatalf("the waiting carry: %+v", result)
	}
	// a restart tries them again: written once each, and a third run writes nothing
	fake.failRecovery = nil
	restarted, err := sidecar.NewStorageMigrateKeys(store, fake, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		result, err = restarted.Deliver(t.Context(), migrationId, repoId)
		if err != nil {
			t.Fatal(err)
		}
		if result.Waiting != 0 || result.Recovered != 2 || result.Refused != 0 {
			t.Fatalf("the carry after its recovery wraps: %+v", result)
		}
	}
	if fake.recoveries != 2 || fake.deliveries != 1 {
		t.Fatalf("%d recovery wraps and %d deliveries for 2 members and 1 holder", fake.recoveries, fake.deliveries)
	}
	// a member the destination's state gives no reading binding when its wrap is made gets none, for good
	otherRepoId := sidecar.NewId()
	if err := keys.Form(t.Context(), migrationId, otherRepoId); err != nil {
		t.Fatal(err)
	}
	fake.failRecovery = sidecar.ErrStorageMigrateKeysRefused
	if result, err = keys.Deliver(t.Context(), migrationId, otherRepoId); err != nil || result.Refused != 2 || result.Recovered != 0 || result.Waiting != 0 {
		t.Fatalf("recovery wraps the destination refused: %+v %v", result, err)
	}
	fake.failRecovery = nil
	if result, err = keys.Deliver(t.Context(), migrationId, otherRepoId); err != nil || result.Refused != 2 || result.Recovered != 0 {
		t.Fatalf("a refused recovery wrap was tried again: %+v %v", result, err)
	}
	if fake.recoveries != 2 {
		t.Fatalf("%d recovery wraps written", fake.recoveries)
	}
}
