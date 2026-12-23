// The rooms no request will finish (DESIGN-COMPUTE.md §11.6, §11.11). A device that vanished during a launch leaves an
// incarnation nobody advances, a provider that accepted a delete may still hold the room, a running room may be lost
// while its network goes on paying for it, and a deleted network leaves nobody to remove its rooms (§9.9's closed). Each
// is reviewed here on the broker's own time.
package computeservice

import (
	"context"
	"errors"
	"slices"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The states with a timeout.
var enclaveTimedStates = []protocol.EnclaveState{enclaveRequested, enclaveCreating, enclaveAttesting, enclaveProvisioned, enclaveJoining}

// Per timed state, the latest time an incarnation can have entered it and be past its timeout.
type enclaveReviewTimes map[protocol.EnclaveState]time.Time

// The store's side of a review. The orchestrator rechecks every fact under the incarnation's lease.
type enclaveReviewStore interface {
	reviewRooms(ctx context.Context, before enclaveReviewTimes, limit int, after *EnclaveIncarnation) ([]*EnclaveRecord, error)
}

// Reviews a bounded page of rooms and keeps its place for the next pass, going on past a room that fails. An
// incarnation before running past its state's timeout fails and its room is destroyed, a failed or removed one whose
// room still stands is destroyed again, a running room its provider no longer runs fails, and the last incarnation of
// each enclave of a closed account is removed. Rooms that are stopping have their own, faster pass
// (ReconcileBalanceStops). Nothing here creates or advances a room.
func (self *EnclaveOrchestrator) ReviewRooms(ctx context.Context) error {
	store, ok := self.store.(enclaveReviewStore)
	if !ok {
		return ErrEnclaveInvalid
	}
	now := self.clock.Now()
	before := enclaveReviewTimes{}
	for _, state := range enclaveTimedStates {
		if timeout, timed := self.settings.Enclave.StateTimeout(state); timed {
			before[state] = now.Add(-timeout)
		}
	}
	from := self.reviewCursor.Load()
	records, err := store.reviewRooms(ctx, before, self.settings.SweepMaxCount, from)
	if err != nil {
		return err
	}
	var cursor *EnclaveIncarnation
	defer func() { self.reviewCursor.CompareAndSwap(from, cursor) }()
	for _, record := range records {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if self.installation != nil && !self.installation.balanceStopAllowed(ctx) {
			return errors.Join(err, ErrEnclaveProvider)
		}
		err = errors.Join(err, self.reviewRoom(ctx, record))
		cursor = &record.Ref
	}
	if len(records) < self.settings.SweepMaxCount {
		cursor = nil
	}
	return err
}

// A running room is asked about before its lease is taken, so a review never stands in the way of a person's stop.
func (self *EnclaveOrchestrator) reviewRoom(ctx context.Context, record *EnclaveRecord) error {
	if record.accountClosed && record.State != enclaveDeleting {
		_, err := self.Delete(ctx, record.Ref)
		if errors.Is(err, ErrEnclaveLease) {
			return nil
		}
		return err
	}
	if record.State == enclaveRunning {
		if !self.installation.reachable(ctx) {
			return ErrEnclaveProvider
		}
		callCtx, cancel := context.WithTimeout(ctx, self.settings.ProviderTimeout)
		defer cancel()
		vm, err := self.provider.VmStatus(callCtx, record.VmId)
		if err != nil || vm == nil || vm.VmId != record.VmId {
			return ErrEnclaveProvider
		}
		if vm.State == ComputeVmCreating || vm.State == ComputeVmRunning {
			return nil
		}
	}
	_, err := self.Reconcile(ctx, record.Ref)
	if errors.Is(err, ErrEnclaveLease) {
		// a request owns the enclave and finishes this itself, or leaves it for the next review
		return nil
	}
	return err
}

// Reads one page of the rooms to review, in key order.
func (self *EnclaveStore) reviewRooms(ctx context.Context, before enclaveReviewTimes, limit int, after *EnclaveIncarnation) ([]*EnclaveRecord, error) {
	var from EnclaveIncarnation
	if after != nil {
		from = *after
	}
	states, times := []int16{}, []time.Time{}
	for _, state := range enclaveTimedStates {
		if at, timed := before[state]; timed {
			states, times = append(states, int16(state)), append(times, at.UTC())
		}
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	records := []*EnclaveRecord{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		records = records[:0]
		rows, err := conn.Query(ctx, `
			SELECT network_id, enclave_id, incarnation, state, COALESCE(provider_vm_id, ''), ended FROM (
				SELECT room.*, EXISTS (
					SELECT 1 FROM compute_account AS account WHERE account.network_id = room.network_id AND account.state = $9
				) AND NOT EXISTS (
					SELECT 1 FROM compute_enclave AS newer
					WHERE newer.enclave_id = room.enclave_id AND newer.incarnation > room.incarnation
				) AS ended
				FROM compute_enclave AS room
				WHERE room.removed_time IS NULL AND (room.enclave_id, room.incarnation) > ($1, $2)
			) AS compute_enclave
			WHERE state IN ($3, $4)
				OR state = $5 AND NOT vm_gone AND provider_vm_id IS NOT NULL
				OR ended
				OR EXISTS (
					SELECT 1 FROM unnest($6::smallint[], $7::timestamptz[]) AS timed (state, entered)
					WHERE timed.state = compute_enclave.state AND compute_enclave.state_time <= timed.entered
				)
			ORDER BY enclave_id, incarnation LIMIT $8
		`, from.EnclaveId, int64(from.Incarnation), int16(enclaveRunning), int16(enclaveDeleting), int16(enclaveFailed),
			states, times, limit, int16(model.ComputeAccountStateClosed))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			record := &EnclaveRecord{}
			var incarnation int64
			var state int16
			if err := rows.Scan(&record.Ref.NetworkId, &record.Ref.EnclaveId, &incarnation, &state, &record.VmId, &record.accountClosed); err != nil {
				return err
			}
			record.Ref.Incarnation, record.State = uint64(incarnation), protocol.EnclaveState(state)
			if !record.Ref.valid() {
				return ErrEnclaveInvalid
			}
			records = append(records, record)
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	return slices.Clip(records), err
}

// Whether the newest verified state still admits an incarnation of the enclave, and true where this broker cannot
// tell, so a room is never destroyed early for want of an answer.
func (self *ComputeEngine) enclaveAdmitted(ctx context.Context, ref EnclaveIncarnation) bool {
	state, ok := self.deps.AuthState.(*AclComputeAuthState)
	if !ok || state == nil {
		return true
	}
	snapshot, _ := state.state(ctx, ref.NetworkId)
	if snapshot == nil || snapshot.Config == nil {
		return true
	}
	tagId := sidecar.EnclaveIdTagAtom(ref.EnclaveId)
	for _, sidecarId := range snapshot.Config.SidecarIds() {
		row := snapshot.Config.SidecarRow(sidecarId)
		admission, ok := sidecar.ConfigRowEnclaveAdmission(row)
		if ok && admission.EnclaveTagId == tagId && row.GetRevokedAt() == 0 {
			return true
		}
	}
	return false
}
