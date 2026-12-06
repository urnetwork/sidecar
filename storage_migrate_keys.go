// Keys across a migration (§11.13.1's keys row, §10.5's handoff and merge rows, D-KEYS-29; owner decision 816).
//
//	handoff  a whole move carries the gkm objects byte for byte with evs's, their pins on the same log, so nothing is
//	         re-keyed (the engine's Groups hook copies them; storage_migrate_whole.go)
//	merge    into a store with a log of its own, each moved repo keeps its id and keys and carries its group as a
//	         re-form does: before the repo's other objects, a GroupForm at the destination's pin naming the old group
//	         and its newest generation g, and the old GenRotates byte for byte by the ladder route (Form, which the
//	         engine's Groups hook runs: StorageMigrateKeys.Groups)
//	deliver  then RK_g to each destination holder lacking it, a LATE delivery each judged at the destination's state
//	         when it is made, so a sidecar revoked between the move and its delivery gets none; a RecoveryWrap of RK_g
//	         to each reading member's current binding; wraps to recipients the destination does not admit stay behind
//	rotate   the first write there waits for a rotation at the destination's pin, cause REMOVE where a source holder
//	         is no destination holder, else REQUEST (MarkRotation, which GkmGroupClient.EnsureWritable runs:
//	         gkm_access.go)
//	resume   each repo's progress is a record beside the migration's, migrate/<migration>-<repo>.keys in the mover's
//	         sealed store, saved after each act, so a kill anywhere, between a repo's free and its deliveries among
//	         them, resumes and delivers each once; gkm's create-once PUT answers a delivery made but not recorded
//	islands  each island's groups and generations are its own: nothing here opens a key of one store in another but
//	         the moved repo's own, and only to the destination's holders
//
// Incomplete: the engine runs Form through its Groups hook, but no step after its free calls Deliver, and
// Sidecar.StorageMigrations() wires no keys api (storage_migrate.go is the engine's); the GkmGroupClient adapter has
// no per-member RecoveryWrap route and fails closed there (ErrStorageMigrationIncomplete).

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// What the keys carry asks of the source's and the destination's gkm: GkmGroupClient's flows, behind a seam so a
// test fakes them (storageMigrateGkmKeys adapts two GkmGroupClients).
type StorageMigrateKeysApi interface {
	// The repo's key holders at the source's newest state.
	SourceHolders(ctx context.Context, repoId Id) (GkmHolders, error)
	// The repo's key holders at the destination's newest state, read afresh each call.
	DestinationHolders(ctx context.Context, repoId Id) (GkmHolders, error)
	// The GroupForm at the destination's pin naming the old group and its newest generation, and the old GenRotates
	// by the ladder route; done once a form stands, so a rerun forms nothing twice.
	Form(ctx context.Context, repoId Id) error
	// One LATE delivery of RK_g to holder, judged at the destination's state as it is made.
	// ErrStorageMigrateKeysRefused where that state no longer holds it.
	Deliver(ctx context.Context, repoId Id, holder GkmHolder) error
	// A RecoveryWrap of RK_g to the member's current binding.
	RecoveryWrap(ctx context.Context, repoId Id, memberId []byte) error
	// The rotation the first write at the destination waits for.
	MarkRotation(ctx context.Context, repoId Id, cause GkmCause) error
}

// A delivery the destination's state refused when it was made: no holder there any more.
var ErrStorageMigrateKeysRefused = errors.New("storage: the destination does not admit this recipient")

// The barriers a test stops the keys carry at, after each recorded act.
const (
	StorageMigrateBarrierKeysForm     StorageMigrateBarrier = "keys-form"
	StorageMigrateBarrierKeysDeliver  StorageMigrateBarrier = "keys-deliver"
	StorageMigrateBarrierKeysRecovery StorageMigrateBarrier = "keys-recovery"
)

// What the carry decides from the two stores' holders, before any act.
type StorageMigrateKeysPlan struct {
	// Destination holders that take a LATE delivery: leaves, agents, Delegations and forwarding holders.
	Deliver GkmHolders
	// Members whose current binding takes a RecoveryWrap.
	Recovery GkmHolders
	// Source holders the destination does not admit: their wraps stay behind.
	Behind GkmHolders
	// The first write's rotation: REMOVE where any source holder is no destination holder, else REQUEST.
	Cause GkmCause
}

// The plan of a merge's keys from the source's and the destination's holders of one repo.
func PlanStorageMigrateKeys(source GkmHolders, destination GkmHolders) *StorageMigrateKeysPlan {
	plan := &StorageMigrateKeysPlan{Cause: GkmCauseRequest}
	destination = slices.Clone(destination)
	slices.SortFunc(destination, gkmHolderCmp)
	for _, holder := range destination {
		if holder.Kind == GkmHolderRecovery {
			plan.Recovery = append(plan.Recovery, holder)
		} else {
			plan.Deliver = append(plan.Deliver, holder)
		}
	}
	// an agent whose admitting Delegation the destination holds is covered there (GkmHolders.Dropped)
	if plan.Behind = source.Dropped(destination); 0 < len(plan.Behind) {
		plan.Cause = GkmCauseRemove
	}
	slices.SortFunc(plan.Deliver, gkmHolderCmp)
	slices.SortFunc(plan.Recovery, gkmHolderCmp)
	slices.SortFunc(plan.Behind, gkmHolderCmp)
	return plan
}

// One repo's carry as the mover's store records it.
type storageMigrateKeysRecord struct {
	MigrationId Id     `json:"migration_id"`
	RepoId      Id     `json:"repo_id"`
	Formed      bool   `json:"formed,omitempty"`
	Planned     bool   `json:"planned,omitempty"`
	Cause       uint32 `json:"cause,omitempty"`
	// holder identities, hex: delivered, refused at their own state, and the plan's
	Deliver   []string `json:"deliver,omitempty"`
	Recovery  []string `json:"recovery,omitempty"`
	Behind    []string `json:"behind,omitempty"`
	Delivered []string `json:"delivered,omitempty"`
	Refused   []string `json:"refused,omitempty"`
	Recovered []string `json:"recovered,omitempty"`
	Marked    bool     `json:"marked,omitempty"`
}

// What one repo's carry did: the Readmit and wizard's view of it.
type StorageMigrateKeysResult struct {
	RepoId    Id
	Delivered int
	Refused   int
	Recovered int
	Behind    int
	Cause     GkmCause
}

// The keys carry of a merge. See the file header.
type StorageMigrateKeys struct {
	store   SidecarStore
	api     StorageMigrateKeysApi
	barrier func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error
}

// A carry over the mover's sealed store and api; barrier is a test's, nil in production.
func NewStorageMigrateKeys(store SidecarStore, api StorageMigrateKeysApi, barrier func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error) (*StorageMigrateKeys, error) {
	if store == nil || api == nil {
		return nil, fmt.Errorf("%w: a keys carry needs a store and its gkm", errInvalidSettings)
	}
	return &StorageMigrateKeys{store: store, api: api, barrier: barrier}, nil
}

// The engine's Groups hook for a merge: the form and the ladder, before the repo's other objects, recorded so a rerun
// forms nothing twice.
func (self *StorageMigrateKeys) Groups() StorageMigrationGroupsFunction {
	return func(ctx context.Context, migrationId Id, source StorageStoreRef, destination StorageStoreRef, repoId Id) error {
		return self.Form(ctx, migrationId, repoId)
	}
}

// The GroupForm and the ladder of repoId (see the file header's merge row).
func (self *StorageMigrateKeys) Form(ctx context.Context, migrationId Id, repoId Id) error {
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	if record.Formed {
		return nil
	}
	if err := self.api.Form(ctx, repoId); err != nil {
		return err
	}
	record.Formed = true
	if err := self.save(record); err != nil {
		return err
	}
	return self.stop(StorageMigrateBarrierKeysForm, migrationId, repoId)
}

// The deliveries, recovery wraps and the rotation's mark of a moved repo, after its free (see the file header's
// deliver, rotate and resume rows). Run again after a kill, it makes each act once.
func (self *StorageMigrateKeys) Deliver(ctx context.Context, migrationId Id, repoId Id) (*StorageMigrateKeysResult, error) {
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return nil, err
	}
	if !record.Formed {
		return nil, fmt.Errorf("%w: repo %s's group is not formed at the destination", ErrStorageMigrationState, repoId)
	}
	if !record.Planned {
		source, err := self.api.SourceHolders(ctx, repoId)
		if err != nil {
			return nil, err
		}
		destination, err := self.api.DestinationHolders(ctx, repoId)
		if err != nil {
			return nil, err
		}
		plan := PlanStorageMigrateKeys(source, destination)
		record.Deliver = storageMigrateHolderNames(plan.Deliver)
		record.Recovery = storageMigrateHolderNames(plan.Recovery)
		record.Behind = storageMigrateHolderNames(plan.Behind)
		record.Cause = uint32(plan.Cause)
		record.Planned = true
		if err := self.save(record); err != nil {
			return nil, err
		}
	}
	for _, name := range record.Deliver {
		if slices.Contains(record.Delivered, name) || slices.Contains(record.Refused, name) {
			continue
		}
		holder, err := storageMigrateHolderOf(name)
		if err != nil {
			return nil, err
		}
		// judged at its own state: the destination's holders now, not the plan's
		holders, err := self.api.DestinationHolders(ctx, repoId)
		if err != nil {
			return nil, err
		}
		holders = slices.Clone(holders)
		slices.SortFunc(holders, gkmHolderCmp)
		if holders.Contains(holder.Kind, holder.Id) {
			err = self.api.Deliver(ctx, repoId, holder)
		} else {
			err = ErrStorageMigrateKeysRefused
		}
		switch {
		case err == nil:
			record.Delivered = append(record.Delivered, name)
		case errors.Is(err, ErrStorageMigrateKeysRefused):
			record.Refused = append(record.Refused, name)
		default:
			return nil, err
		}
		if err := self.save(record); err != nil {
			return nil, err
		}
		if err := self.stop(StorageMigrateBarrierKeysDeliver, migrationId, repoId); err != nil {
			return nil, err
		}
	}
	for _, name := range record.Recovery {
		if slices.Contains(record.Recovered, name) {
			continue
		}
		holder, err := storageMigrateHolderOf(name)
		if err != nil {
			return nil, err
		}
		if err := self.api.RecoveryWrap(ctx, repoId, holder.Id); err != nil {
			return nil, err
		}
		record.Recovered = append(record.Recovered, name)
		if err := self.save(record); err != nil {
			return nil, err
		}
		if err := self.stop(StorageMigrateBarrierKeysRecovery, migrationId, repoId); err != nil {
			return nil, err
		}
	}
	if !record.Marked {
		if err := self.api.MarkRotation(ctx, repoId, GkmCause(record.Cause)); err != nil {
			return nil, err
		}
		record.Marked = true
		if err := self.save(record); err != nil {
			return nil, err
		}
	}
	return &StorageMigrateKeysResult{
		RepoId: repoId, Delivered: len(record.Delivered), Refused: len(record.Refused), Recovered: len(record.Recovered),
		Behind: len(record.Behind), Cause: GkmCause(record.Cause),
	}, nil
}

func (self *StorageMigrateKeys) stop(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error {
	if self.barrier == nil {
		return nil
	}
	return self.barrier(barrier, migrationId, repoId)
}

// migrate/<migration>-<repo>.keys: beside the migration's record, which the engine's load skips (it reads .json).
func storageMigrateKeysRecordName(migrationId Id, repoId Id) string {
	return storageMigrateRecordPrefix + migrationId.String() + "-" + repoId.String() + ".keys"
}

func (self *StorageMigrateKeys) load(migrationId Id, repoId Id) (*storageMigrateKeysRecord, error) {
	reader, err := self.store.Open(storageMigrateKeysRecordName(migrationId, repoId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &storageMigrateKeysRecord{MigrationId: migrationId, RepoId: repoId}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, storageMigrateRecordMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if storageMigrateRecordMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: a keys record is too large", ErrSidecarStoreFailed)
	}
	record := &storageMigrateKeysRecord{}
	if err := json.Unmarshal(data, record); err != nil || record.MigrationId != migrationId || record.RepoId != repoId {
		return nil, fmt.Errorf("%w: a keys record does not parse", ErrSidecarStoreFailed)
	}
	return record, nil
}

func (self *StorageMigrateKeys) save(record *storageMigrateKeysRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if storageMigrateRecordMaxByteCount < len(data) {
		return fmt.Errorf("%w: a keys record past its bound", errInvalidSettings)
	}
	writer, err := self.store.Create(storageMigrateKeysRecordName(record.MigrationId, record.RepoId))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// A holder's identity (§10.5's identity bytes), hex, as the record keeps it.
func storageMigrateHolderNames(holders GkmHolders) []string {
	names := make([]string, 0, len(holders))
	for _, holder := range holders {
		names = append(names, hex.EncodeToString(holder.Identity()))
	}
	return names
}

func storageMigrateHolderOf(name string) (GkmHolder, error) {
	identity, err := hex.DecodeString(name)
	if err != nil || len(identity) < 2 {
		return GkmHolder{}, fmt.Errorf("%w: a keys record's holder", ErrSidecarStoreFailed)
	}
	return GkmHolder{Kind: GkmHolderKind(identity[0]), Id: bytes.Clone(identity[1:])}, nil
}

// The keys api over two GkmGroupClients: the driver's client of the source's gkm, and of the destination's.
type storageMigrateGkmKeys struct {
	source      *GkmGroupClient
	destination *GkmGroupClient
}

// A StorageMigrateKeysApi over the driver's gkm clients of the two stores.
func NewStorageMigrateGkmKeys(source *GkmGroupClient, destination *GkmGroupClient) StorageMigrateKeysApi {
	return &storageMigrateGkmKeys{source: source, destination: destination}
}

func storageMigrateHoldersOf(ctx context.Context, client *GkmGroupClient, repoId Id) (GkmHolders, error) {
	state, err := client.currentState()
	if err != nil {
		return nil, err
	}
	return KeyHolders(state, repoId, client.clock.Now())
}

func (self *storageMigrateGkmKeys) SourceHolders(ctx context.Context, repoId Id) (GkmHolders, error) {
	return storageMigrateHoldersOf(ctx, self.source, repoId)
}

func (self *storageMigrateGkmKeys) DestinationHolders(ctx context.Context, repoId Id) (GkmHolders, error) {
	return storageMigrateHoldersOf(ctx, self.destination, repoId)
}

// The re-form's form and ladder alone (GkmReformArgs.Reseed): all gkm takes while the destination's repo/ arrives.
func (self *storageMigrateGkmKeys) Form(ctx context.Context, repoId Id) error {
	_, err := self.destination.ReformGroup(ctx, &GkmReformArgs{RepoId: repoId, Reseed: true})
	return err
}

// gkm's deliver row, which judges the recipient at the destination's state and writes nothing for one it no longer
// holds; a sidecar holder by s:<id>, a Delegation by d:<id>. A leaf or forwarding holder is a sidecar's.
func (self *storageMigrateGkmKeys) Deliver(ctx context.Context, repoId Id, holder GkmHolder) error {
	prefix := "s:"
	if holder.Kind == GkmHolderDelegation {
		prefix = "d:"
	}
	return self.destination.DeliverLate(ctx, repoId, prefix+hex.EncodeToString(holder.Id))
}

func (self *storageMigrateGkmKeys) RecoveryWrap(ctx context.Context, repoId Id, memberId []byte) error {
	return fmt.Errorf("%w: a member's RecoveryWrap of a moved repo has no per-member route yet", ErrStorageMigrationIncomplete)
}

func (self *storageMigrateGkmKeys) MarkRotation(ctx context.Context, repoId Id, cause GkmCause) error {
	return self.destination.MarkMigrationRotation(repoId, cause)
}
