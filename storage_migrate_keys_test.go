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
	marked              sidecar.GkmCause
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
	if self.failDeliver != nil {
		return self.failDeliver
	}
	self.deliveries += 1
	return nil
}
func (self *storageMigrateKeysFake) RecoveryWrap(ctx context.Context, repoId sidecar.Id, memberId []byte) error {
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
