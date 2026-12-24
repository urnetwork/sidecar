//go:build !ios_extension && !sidecar_http

// Keys across a migration (§11.13.1's keys row, §10.5's handoff and merge rows, D-KEYS-29; owner decision 816).
//
//	handoff  a whole move carries the gkm objects byte for byte with evs's, their pins on the same log, so nothing is
//	         re-keyed (the engine's Groups hook copies them; storage_migrate_whole.go)
//	merge    into a store with a log of its own, each moved repo keeps its id and keys and carries its group as a
//	         re-form does: before the repo's other objects, a GroupForm at the destination's pin naming the old group
//	         and its newest generation g, and the old GenRotates byte for byte by the ladder route (Form, which the
//	         engine's Groups hook runs: StorageMigrateKeys.Groups)
//	follow   the source still takes writes while its history is copied, and turns the repo's key where one is due. Each
//	         round forms the destination's group again over the longer ladder before it sends what was sealed under it,
//	         and so does the last one after the cut, from which on the source's gkm turns no key (follow)
//	deliver  then RK_g to each destination holder lacking it, a LATE delivery each judged at the destination's state
//	         when it is made, so a sidecar revoked between the move and its delivery gets none; a RecoveryWrap of RK_g
//	         to each reading member's current binding. A verified moved form author can wrap to those bindings
//	         under the destination's policy. Wraps to recipients the destination does not admit stay behind.
//	waits    a holder with no key to seal to yet, a state the driver may not deliver at, or a delivery gkm itself
//	         refuses is neither delivered nor refused: the carry goes on to the others, and the run tries it again
//	         (StorageMigrateKeysResult.Waiting; storageMigrationRun's retryKeys), as does a later one
//	rotate   the first write there waits for a rotation at the destination's pin, cause REMOVE where a source holder
//	         is no destination holder, else REQUEST. Every writer uses the signed moved form's cause and pin for
//	         its carried generations. A destination holder lost after the form also calls for REMOVE. Before
//	         publication the driver checks that the signed form still covers the source's frozen ladder and cause.
//	resume   each repo's progress is a record beside the migration's, migrate/<migration>-<repo>.keys in the mover's
//	         sealed store, saved after each act, so a kill anywhere, between a repo's free and its deliveries among
//	         them, resumes and delivers each once (Resume runs every repo's a migration left); gkm's create-once PUT
//	         answers a delivery made but not recorded
//	islands  each island's groups and generations are its own: nothing here opens a key of one store in another but
//	         the moved repo's own, and only to the destination's holders
//
// Production cross-log migration requires a provider for independently verified policy and key clients, a
// destination statement filer, and an exact source freeze. The driver leaves the move pending when any is absent.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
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
	// One LATE delivery of RK_g to holder, judged at the destination's state as it is made: nil once gkm holds one,
	// ErrStorageMigrateKeysRefused where that state no longer holds the recipient, ErrStorageMigrateKeysWaits where
	// nothing could be written yet.
	Deliver(ctx context.Context, repoId Id, holder GkmHolder) error
	// A RecoveryWrap of RK_g to the member's current binding, judged at the destination's state as it is made: nil
	// once the member's recovery code opens the moved repo there, ErrStorageMigrateKeysRefused where that state no
	// longer gives the member a binding that reads it, ErrStorageMigrateKeysWaits where nothing could be written yet.
	RecoveryWrap(ctx context.Context, repoId Id, memberId []byte) error
	// The rotation the first write at the destination waits for.
	MarkRotation(ctx context.Context, repoId Id, cause GkmCause) error
}

// The verified GKM provider binds its form and final source proof to the recorded migration.
type storageMigrateVerifiedForms interface {
	// Safe to run again: formed is false where the standing form covers the source as it is now.
	formMoved(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) (formed bool, err error)
	checkMovedCutover(ctx context.Context, migrationId Id, repoId Id, cause GkmCause) error
}

// The signed destination GroupForm selected by the key carry, needed to bind protected activation.
type storageMigrateActivationKeys interface {
	MigrationGroupFormDigest(migrationId Id, repoId Id) ([sha256.Size]byte, error)
}

// A recovery carry that can confirm the exact current binding and group under the state used for delivery.
type storageMigrateBindingRecovery interface {
	recoveryWrap(ctx context.Context, migrationId Id, repoId Id, memberId []byte, completed string) (string, error)
}

// A delivery or a recovery wrap the destination's state refused when it was made: no holder there any more.
var ErrStorageMigrateKeysRefused = errors.New("storage: the destination does not admit this recipient")

// A delivery or a recovery wrap nothing was written for yet, which a later run tries again: the recipient published
// no key to seal to, or the driver may not hand the generation on at its state.
var ErrStorageMigrateKeysWaits = errors.New("storage: this delivery waits")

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
	// holder identities, hex: delivered, refused at their own state (a delivery's holder or a recovery wrap's
	// member), and the plan's
	Deliver   []string `json:"deliver,omitempty"`
	Recovery  []string `json:"recovery,omitempty"`
	Behind    []string `json:"behind,omitempty"`
	Delivered []string `json:"delivered,omitempty"`
	Refused   []string `json:"refused,omitempty"`
	Recovered []string `json:"recovered,omitempty"`
	Marked    bool     `json:"marked,omitempty"`
	// A completed GKM recovery delivery per member, tied to the exact binding, group and generation.
	RecoveryReceipts map[string]string `json:"recovery_receipts,omitempty"`
}

// What one repo's carry did: the Readmit and wizard's view of it.
type StorageMigrateKeysResult struct {
	RepoId    Id
	Delivered int
	// Deliveries and recovery wraps the destination's state refused when each was made.
	Refused int
	// Deliveries and recovery wraps nothing was written for yet (ErrStorageMigrateKeysWaits): the carry is done once
	// this is 0.
	Waiting   int
	Recovered int
	Behind    int
	Cause     GkmCause
}

// The keys carry of a merge. See the file header.
type StorageMigrateKeys struct {
	store   SidecarStore
	api     StorageMigrateKeysApi
	barrier func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error
	// the largest keys record, the engine's setting
	recordMaxByteCount int64
}

// A carry over the mover's sealed store and api; barrier is a test's, nil in production.
func NewStorageMigrateKeys(store SidecarStore, api StorageMigrateKeysApi, barrier func(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error) (*StorageMigrateKeys, error) {
	if store == nil || api == nil {
		return nil, fmt.Errorf("%w: a keys carry needs a store and its gkm", errInvalidSettings)
	}
	return &StorageMigrateKeys{store: store, api: api, barrier: barrier, recordMaxByteCount: storageMigrateRecordMaxByteCount(nil)}, nil
}

// The engine's Groups hook for a merge: the form and the ladder, before the repo's other objects, recorded so a rerun
// forms nothing twice.
func (self *StorageMigrateKeys) Groups() StorageMigrationGroupsFunction {
	return func(ctx context.Context, migrationId Id, source StorageStoreRef, destination StorageStoreRef, repoId Id) error {
		return self.Form(ctx, migrationId, repoId)
	}
}

// The GroupForm and the ladder of repoId, then the first write's rotation's mark (see the file header's merge and
// rotate rows).
func (self *StorageMigrateKeys) Form(ctx context.Context, migrationId Id, repoId Id) error {
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	if record.Formed && record.Marked {
		return nil
	}
	if !record.Formed {
		var err error
		if carry, ok := self.api.(storageMigrateVerifiedForms); ok {
			if record.Cause == 0 {
				plan, err := self.planKeys(ctx, repoId)
				if err != nil {
					return err
				}
				record.Cause = uint32(plan.Cause)
				if err := self.save(record); err != nil {
					return err
				}
			}
			_, err = carry.formMoved(ctx, migrationId, repoId, GkmCause(record.Cause))
		} else {
			err = self.api.Form(ctx, repoId)
		}
		if err != nil {
			return err
		}
		record.Formed = true
		if err := self.save(record); err != nil {
			return err
		}
	}
	if err := self.mark(ctx, record); err != nil {
		return err
	}
	return self.stop(StorageMigrateBarrierKeysForm, migrationId, repoId)
}

// Carries what the source's group took on since the form this move made: each generation its devices turned the key to
// while the copy went on, and a REMOVE where it lost a holder. The engine calls it with each round, after the source's
// history is read and before the destination takes it, since the destination refuses a push of a generation its group
// lacks; and once more before the activation. So a move that failed on one goes on from here when it is run again.
func (self *StorageMigrateKeys) follow(ctx context.Context, migrationId Id, repoId Id) error {
	carry, ok := self.api.(storageMigrateFollowedKeys)
	if !ok {
		return nil
	}
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	if !record.Formed {
		return fmt.Errorf("%w: repo %s's group is not formed at the destination", ErrStorageMigrationState, repoId)
	}
	plan, err := self.planKeys(ctx, repoId)
	if err != nil {
		return err
	}
	if plan.Cause == GkmCauseRemove && GkmCause(record.Cause) != GkmCauseRemove {
		// recorded before the form that says so, and nothing lowers it
		record.Cause, record.Marked = uint32(plan.Cause), false
		if err := self.save(record); err != nil {
			return err
		}
	}
	formed, err := carry.FollowMigrationSource(ctx, migrationId, repoId, GkmCause(record.Cause))
	if err != nil {
		return err
	}
	if formed && record.Planned {
		// planned at an earlier cut, and nothing is delivered before the activation
		record.Planned, record.Deliver, record.Recovery, record.Behind = false, nil, nil, nil
		if err := self.save(record); err != nil {
			return err
		}
	}
	return self.mark(ctx, record)
}

// The first write's rotation's mark, kept once: the record's cause, or, before any plan, one planned now from the two
// stores' holders.
func (self *StorageMigrateKeys) mark(ctx context.Context, record *storageMigrateKeysRecord) error {
	if record.Marked {
		return nil
	}
	if record.Cause == 0 {
		plan, err := self.planKeys(ctx, record.RepoId)
		if err != nil {
			return err
		}
		record.Cause = uint32(plan.Cause)
	}
	if err := self.api.MarkRotation(ctx, record.RepoId, GkmCause(record.Cause)); err != nil {
		return err
	}
	record.Marked = true
	return self.save(record)
}

// The carry under the two stores' currently verified policies.
func (self *StorageMigrateKeys) planKeys(ctx context.Context, repoId Id) (*StorageMigrateKeysPlan, error) {
	source, err := self.api.SourceHolders(ctx, repoId)
	if err != nil {
		return nil, err
	}
	destination, err := self.api.DestinationHolders(ctx, repoId)
	if err != nil {
		return nil, err
	}
	return PlanStorageMigrateKeys(source, destination), nil
}

// Records the holders and rotation cause before free, when the source's policy is still reachable.
func (self *StorageMigrateKeys) PrepareDeliveries(ctx context.Context, migrationId Id, repoId Id) error {
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return err
	}
	return self.prepareDeliveries(ctx, record)
}

// Preserves the delivery plan until the carry completes. The destination still rechecks each recipient at delivery.
func (self *StorageMigrateKeys) prepareDeliveries(ctx context.Context, record *storageMigrateKeysRecord) error {
	if !record.Formed {
		return fmt.Errorf("%w: repo %s's group is not formed at the destination", ErrStorageMigrationState, record.RepoId)
	}
	if !record.Planned {
		plan, err := self.planKeys(ctx, record.RepoId)
		if err != nil {
			return err
		}
		record.Deliver = storageMigrateHolderNames(plan.Deliver)
		record.Recovery = storageMigrateHolderNames(plan.Recovery)
		record.Behind = storageMigrateHolderNames(plan.Behind)
		// the form's mark stands unless this plan finds a source holder the destination does not hold: REMOVE raises
		// it, and nothing lowers it
		if record.Cause == 0 || plan.Cause == GkmCauseRemove && GkmCause(record.Cause) != GkmCauseRemove {
			record.Cause, record.Marked = uint32(plan.Cause), false
		}
		if carry, ok := self.api.(storageMigrateVerifiedForms); ok {
			if err := carry.checkMovedCutover(ctx, record.MigrationId, record.RepoId, GkmCause(record.Cause)); err != nil {
				return err
			}
		}
		record.Planned = true
		if err := self.save(record); err != nil {
			return err
		}
	}
	// the mark before any delivery: the driver's own deliveries and its rotation answer to the form's pin
	return self.mark(ctx, record)
}

// Delivers the moved repo's keys after free, recording each result so a restart resumes at the next recipient.
func (self *StorageMigrateKeys) Deliver(ctx context.Context, migrationId Id, repoId Id) (*StorageMigrateKeysResult, error) {
	record, err := self.load(migrationId, repoId)
	if err != nil {
		return nil, err
	}
	if err := self.prepareDeliveries(ctx, record); err != nil {
		return nil, err
	}
	waiting := 0
	for _, name := range record.Deliver {
		if slices.Contains(record.Delivered, name) || slices.Contains(record.Refused, name) {
			continue
		}
		holder, err := storageMigrateHolderOf(name)
		if err != nil {
			return nil, err
		}
		// judged at its own state: the destination's holders now, not the plan's, and the holder as that state has it
		holders, err := self.api.DestinationHolders(ctx, repoId)
		if err != nil {
			return nil, err
		}
		holders = slices.Clone(holders)
		slices.SortFunc(holders, gkmHolderCmp)
		if index, held := slices.BinarySearchFunc(holders, holder, gkmHolderCmp); held {
			err = self.api.Deliver(ctx, repoId, holders[index])
		} else {
			err = ErrStorageMigrateKeysRefused
		}
		switch {
		case err == nil:
			record.Delivered = append(record.Delivered, name)
		case errors.Is(err, ErrStorageMigrateKeysRefused):
			record.Refused = append(record.Refused, name)
		case errors.Is(err, ErrStorageMigrateKeysWaits):
			// nothing written and nothing recorded: the next run tries it again
			waiting += 1
			continue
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
	boundRecovery, _ := self.api.(storageMigrateBindingRecovery)
	recovered := 0
	if boundRecovery == nil {
		recovered = len(record.Recovered)
	}
	for _, name := range record.Recovery {
		refused := slices.Contains(record.Refused, name)
		if boundRecovery == nil && (slices.Contains(record.Recovered, name) || refused) {
			continue
		}
		holder, err := storageMigrateHolderOf(name)
		if err != nil {
			return nil, err
		}
		// Recheck the current binding on resumed GKM deliveries, even if the member's previous binding was covered.
		past := record.RecoveryReceipts[name]
		var receipt string
		if boundRecovery == nil {
			err = self.api.RecoveryWrap(ctx, repoId, holder.Id)
		} else {
			receipt, err = boundRecovery.recoveryWrap(ctx, migrationId, repoId, holder.Id, past)
		}
		switch {
		case err == nil:
			recovered++
			if boundRecovery == nil {
				record.Recovered = append(record.Recovered, name)
			} else {
				if receipt == past && !refused {
					continue
				}
				if record.RecoveryReceipts == nil {
					record.RecoveryReceipts = make(map[string]string)
				}
				record.RecoveryReceipts[name] = receipt
				record.Refused = slices.DeleteFunc(record.Refused, func(refused string) bool { return refused == name })
			}
		case errors.Is(err, ErrStorageMigrateKeysRefused):
			if refused && past == "" {
				continue
			}
			delete(record.RecoveryReceipts, name)
			if refused {
				break
			}
			record.Refused = append(record.Refused, name)
		case errors.Is(err, ErrStorageMigrateKeysWaits):
			waiting += 1
			if boundRecovery == nil || past == "" && !refused {
				continue
			}
			delete(record.RecoveryReceipts, name)
			record.Refused = slices.DeleteFunc(record.Refused, func(refused string) bool { return refused == name })
		default:
			return nil, err
		}
		if err := self.save(record); err != nil {
			return nil, err
		}
		if err := self.stop(StorageMigrateBarrierKeysRecovery, migrationId, repoId); err != nil {
			return nil, err
		}
	}
	return &StorageMigrateKeysResult{
		RepoId: repoId, Delivered: len(record.Delivered), Refused: len(record.Refused), Waiting: waiting,
		Recovered: recovered, Behind: len(record.Behind), Cause: GkmCause(record.Cause),
	}, nil
}

// The carries a migration left unfinished, each run again (Deliver): every repo of migrationId whose record this
// store keeps and whose group is formed, in the records' order. What a restarted driver calls after its engine
// resumed: a kill between a repo's free and its deliveries delivers each once. The first error ends it, the repos
// before it done.
func (self *StorageMigrateKeys) Resume(ctx context.Context, migrationId Id) ([]*StorageMigrateKeysResult, error) {
	entries, err := self.store.List(storageMigrateRecordPrefix + migrationId.String() + "-")
	if err != nil {
		return nil, err
	}
	results := []*StorageMigrateKeysResult{}
	for _, entry := range entries {
		// a store lists a name with its directory or without it
		name, ok := strings.CutPrefix(strings.TrimPrefix(entry.Name, storageMigrateRecordPrefix), migrationId.String()+"-")
		if !ok {
			continue
		}
		if name, ok = strings.CutSuffix(name, storageMigrateKeysRecordSuffix); !ok {
			continue
		}
		repoId, err := ParseId(name)
		if err != nil {
			continue
		}
		record, err := self.load(migrationId, repoId)
		if err != nil {
			return results, err
		}
		if !record.Formed {
			// the engine's place forms it, or formed it and was killed before the record: its rerun does
			continue
		}
		result, err := self.Deliver(ctx, migrationId, repoId)
		if err != nil {
			return results, err
		}
		results = append(results, result)
	}
	return results, nil
}

// A test's barrier after a recorded act, nil with none wired: its error stops the carry there, as a kill would.
func (self *StorageMigrateKeys) stop(barrier StorageMigrateBarrier, migrationId Id, repoId Id) error {
	if self.barrier == nil {
		return nil
	}
	return self.barrier(barrier, migrationId, repoId)
}

// What a keys record's name ends with.
const storageMigrateKeysRecordSuffix = ".keys"

// migrate/<migration>-<repo>.keys: beside the migration's record, which the engine's load skips (it reads .json).
func storageMigrateKeysRecordName(migrationId Id, repoId Id) string {
	return storageMigrateRecordPrefix + migrationId.String() + "-" + repoId.String() + storageMigrateKeysRecordSuffix
}

// The repo's keys record, an empty one where none is kept yet; one past its bound or that does not parse as this
// migration's and repo's is the store's failure, never an empty record.
func (self *StorageMigrateKeys) load(migrationId Id, repoId Id) (*storageMigrateKeysRecord, error) {
	reader, err := self.store.Open(storageMigrateKeysRecordName(migrationId, repoId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &storageMigrateKeysRecord{MigrationId: migrationId, RepoId: repoId}, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, self.recordMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if self.recordMaxByteCount < int64(len(data)) {
		return nil, fmt.Errorf("%w: a keys record is too large", ErrSidecarStoreFailed)
	}
	record := &storageMigrateKeysRecord{}
	if err := json.Unmarshal(data, record); err != nil || record.MigrationId != migrationId || record.RepoId != repoId {
		return nil, fmt.Errorf("%w: a keys record does not parse", ErrSidecarStoreFailed)
	}
	return record, nil
}

// Keeps record in the mover's sealed store, whole, in place of the one before it.
func (self *StorageMigrateKeys) save(record *storageMigrateKeysRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if self.recordMaxByteCount < int64(len(data)) {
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

// The holder a record's name stands for: its kind's byte, then its id.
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

// The repo's key holders at client's newest verified state, now on its clock.
func storageMigrateHoldersOf(ctx context.Context, client *GkmGroupClient, repoId Id) (GkmHolders, error) {
	state, err := client.currentState()
	if err != nil {
		return nil, err
	}
	return KeyHolders(state, repoId, client.clock.Now())
}

// The holders the source's log gives the repo, as the driver's client of it last verified.
func (self *storageMigrateGkmKeys) SourceHolders(ctx context.Context, repoId Id) (GkmHolders, error) {
	return storageMigrateHoldersOf(ctx, self.source, repoId)
}

// The holders the destination's log gives the repo now, read at each call, so a later call judges a later state.
func (self *storageMigrateGkmKeys) DestinationHolders(ctx context.Context, repoId Id) (GkmHolders, error) {
	return storageMigrateHoldersOf(ctx, self.destination, repoId)
}

// The re-form's form and ladder alone (GkmReformArgs.Reseed): all gkm takes while the destination's repo/ arrives.
func (self *storageMigrateGkmKeys) Form(ctx context.Context, repoId Id) error {
	_, err := self.destination.ReformGroup(ctx, &GkmReformArgs{RepoId: repoId, Reseed: true})
	return err
}

// gkm's deliver row with no jitter (GkmGroupClient.DeliverMigration), which judges the recipient at the destination's
// state and writes nothing for one it no longer holds: a leaf or an agent by s:<sidecar_id>, a Delegation by
// d:<delegation_id>, a forwarding holder by its live forwarding Delegation's id, as its DelegationWrap names it.
func (self *storageMigrateGkmKeys) Deliver(ctx context.Context, repoId Id, holder GkmHolder) error {
	recipient := "s:" + hex.EncodeToString(holder.Id)
	switch holder.Kind {
	case GkmHolderDelegation:
		recipient = "d:" + hex.EncodeToString(holder.Id)
	case GkmHolderForwarding:
		if len(holder.ForwardDelegationId) == 0 {
			return ErrStorageMigrateKeysRefused
		}
		recipient = "d:" + hex.EncodeToString(holder.ForwardDelegationId)
	}
	outcome, err := self.destination.DeliverMigration(ctx, repoId, recipient)
	switch {
	case err != nil:
		return err
	case outcome == GkmMigrationDelivered:
		return nil
	case outcome == GkmMigrationNoHolder:
		return ErrStorageMigrateKeysRefused
	}
	return ErrStorageMigrateKeysWaits
}

// Wraps the key to a reading member's current destination binding.
func (self *storageMigrateGkmKeys) RecoveryWrap(ctx context.Context, repoId Id, memberId []byte) error {
	_, err := self.recoveryWrap(ctx, Id{}, repoId, memberId, "")
	return err
}

// Rechecks the member's binding before accepting a saved receipt or recording a new one.
func (self *storageMigrateGkmKeys) recoveryWrap(ctx context.Context, migrationId Id, repoId Id, memberId []byte, completed string) (string, error) {
	id, err := IdFromBytes(memberId)
	if err != nil {
		return "", fmt.Errorf("%w: a keys record's member", ErrSidecarStoreFailed)
	}
	outcome, receipt, err := self.destination.recoveryWrapMigration(ctx, repoId, id, migrationId, completed)
	switch {
	case err != nil:
		return "", err
	case outcome == GkmMigrationDelivered:
		return receipt, nil
	case outcome == GkmMigrationNoHolder:
		return "", ErrStorageMigrateKeysRefused
	}
	return "", ErrStorageMigrateKeysWaits
}

// The destination client's mark of the first write's rotation (GkmGroupClient.MarkMigrationRotation), kept in its
// keychain, so it outlives the carry.
func (self *storageMigrateGkmKeys) MarkRotation(ctx context.Context, repoId Id, cause GkmCause) error {
	return self.destination.MarkMigrationRotation(repoId, cause)
}
