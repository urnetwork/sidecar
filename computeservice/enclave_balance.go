// QD-2225 and QD-2226. A held interval can end before its full period.
// Its private funded boundary and the eligibility to ask a keeper are
// separate. Neither belongs in EnclaveRecord or the device's public view.
package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// Shorten the current room's funded interval. A later
// top-up cannot extend a clipped hold. A replay can also cut a retained
// billing window without restoring restart eligibility.
func (self *EnclaveStore) ScheduleBalanceStop(ctx context.Context, ref EnclaveIncarnation, stopAt time.Time) error {
	if !ref.valid() || stopAt.IsZero() {
		return ErrEnclaveInvalid
	}
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		return scheduleEnclaveBalanceStop(ctx, tx, ref, stopAt, true)
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
}

// PostgreSQL timestamps have microsecond precision. Never round a funded
// deadline up. The meter signs off on a boundary at or after readiness.
func scheduleEnclaveBalanceStop(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation, stopAt time.Time, retained bool) error {
	stopAt = stopAt.UTC().Truncate(time.Microsecond)
	changed, err := tx.Exec(ctx, `
		UPDATE compute_enclave AS room
		SET balance_stop_time = least(balance_stop_time, $4)
		WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3
			AND ($6 OR (state = $5 AND NOT vm_gone AND removed_time IS NULL))
            AND (balance_stop_time IS NULL OR $4 < balance_stop_time)
            AND EXISTS (
                SELECT 1 FROM compute_enclave_event AS event
                WHERE event.enclave_id = room.enclave_id AND event.incarnation = room.incarnation
                    AND event.state_sequence = $7 AND event.state = $5 AND event.state_time <= $4
                    AND event.cause = $8
            )
	`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, stopAt, int16(enclaveRunning), retained, enclaveReadinessSequence, int16(EnclaveCauseNone))
	if err != nil || changed.RowsAffected == 1 {
		return err
	}
	stored, _, err := readEnclaveBalanceStop(ctx, tx, ref)
	if err != nil {
		return err
	}
	if stored.IsZero() || stored.After(stopAt) {
		return ErrEnclaveConflict
	}
	return nil
}

// Return the earlier committed deadline to the trusted meter,
// including after removal, while that exact incarnation is retained. A zero
// time means the existing row has no funded cutoff.
func (self *EnclaveStore) BalanceStopTime(ctx context.Context, ref EnclaveIncarnation) (time.Time, error) {
	if !ref.valid() {
		return time.Time{}, ErrEnclaveInvalid
	}
	db, err := self.env.Db()
	if err != nil {
		return time.Time{}, err
	}
	var deadline time.Time
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		deadline, _, err = readEnclaveBalanceStop(ctx, conn, ref)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return time.Time{}, err
	}
	return deadline, nil
}

// Read only on the granted primary. A missing incarnation has no authority.
func readEnclaveBalanceStop(ctx context.Context, db operator.DbQuerier, ref EnclaveIncarnation) (time.Time, bool, error) {
	rows, err := db.Query(ctx, `
		SELECT balance_stop_time, balance_restart FROM compute_enclave
		WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3
	`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
	if err != nil {
		return time.Time{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return time.Time{}, false, err
		}
		return time.Time{}, false, ErrEnclaveNotFound
	}
	var deadline *time.Time
	var restart bool
	if err := rows.Scan(&deadline, &restart); err != nil {
		return time.Time{}, false, err
	}
	if deadline == nil {
		if restart {
			return time.Time{}, false, ErrEnclaveInvalid
		}
		return time.Time{}, false, rows.Err()
	}
	return deadline.UTC(), restart, rows.Err()
}

// Whether the balance ended ref and it may resume (enclaveBalanceDirectory).
func (self *EnclaveStore) balanceRestart(ctx context.Context, ref EnclaveIncarnation) (bool, error) {
	db, err := self.env.Db()
	if err != nil {
		return false, err
	}
	restart := false
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		_, restart, err = readEnclaveBalanceStop(ctx, conn, ref)
		return err
	}, operator.DbRetryNone)
	return restart, err
}

// A person or run can stop an already stopping or stopped room. Revoke
// provisional eligibility in the same fenced transaction even when there is
// no further state event. Keep the deadline for the final meter replay.
func (self *EnclaveOrchestrator) intentionalStop(ctx context.Context, lease *enclaveLease, change func(*EnclaveRecord) error) (*EnclaveRecord, error) {
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return self.store.change(ctx, lease, change)
	}
	return store.changeInTx(ctx, lease, func(tx operator.DbTx, record *EnclaveRecord) error {
		if err := change(record); err != nil {
			return err
		}
		ref := record.Ref
		if record.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			// also where the seller had lost the room already, which leaves no other trace of the person's word
			if _, err := tx.Exec(ctx, `
				UPDATE compute_enclave SET stop_asked = true
				WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3 AND NOT stop_asked
			`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			UPDATE compute_enclave SET balance_restart = false
			WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3 AND balance_restart
		`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		return err
	})
}

// Only the lease holder can change state or act on the provider. A competing
// stop can still withdraw eligibility. Take the same anchor lock as withRecord
// before examining the exact incarnation, even when its delete is in flight.
// Never advance the lease fence or turn a failed stop into a successful one.
func (self *EnclaveStore) withdrawBalanceRestart(ctx context.Context, ref EnclaveIncarnation, providerTimeout time.Duration) error {
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	// Only this transaction waits up to one provider operation for the
	// anchor. The caller's own deadline still applies.
	return db.Tx(ctx, func(tx operator.DbTx) error {
		if _, err := enclaveFenceQuery(ctx, tx, `SELECT lease_fence FROM compute_enclave
			WHERE enclave_id = $1 AND incarnation = 1 AND network_id = $2 FOR UPDATE`, ref.EnclaveId, ref.NetworkId); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			UPDATE compute_enclave SET balance_restart = false
			WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3
				AND state IN ($4, $5) AND balance_restart AND balance_stop_time IS NOT NULL
				AND removed_time IS NULL
		`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, int16(enclaveStopping), int16(enclaveStopped))
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone, operator.DbLockTimeout(providerTimeout))
}

// The newest incarnation of ref's enclave up to ref whose end can be a keeper's cause: past ref itself where that is a
// keeper's start which failed before it ran, since a start that came to nothing is made again on what it was made for
// (§11.10). Only a seller's loss ends a room that ran as failed. Nil for none. A person's own start is never passed over.
func enclaveKeeperCause(ctx context.Context, db operator.DbQuerier, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	return enclaveRecordQuery(ctx, db, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
		WHERE enclave_id = $1 AND incarnation <= $2 AND network_id = $3
			AND NOT (keeper_start AND state = $4 AND state_cause <> $5 AND vm_gone AND removed_time IS NULL)
		ORDER BY incarnation DESC LIMIT 1`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId,
		int16(enclaveFailed), int16(EnclaveCauseProviderLost))
}

// Whether a keeper's start after ref rests on a loss its seller confirmed, or on a balance's stop that may resume
// (enclaveKeeperCause). Neither for any other end.
func (self *EnclaveStore) keeperCause(ctx context.Context, ref EnclaveIncarnation) (lost bool, balance bool, err error) {
	db, err := self.env.Db()
	if err != nil {
		return false, false, err
	}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		lost, balance = false, false
		cause, err := enclaveKeeperCause(ctx, conn, ref)
		if err != nil || cause == nil {
			return err
		}
		switch cause.State {
		case enclaveFailed:
			lost = cause.StateCause == EnclaveCauseProviderLost
		case enclaveStopped:
			_, balance, err = readEnclaveBalanceStop(ctx, conn, cause.Ref)
		}
		return err
	}, operator.DbRetryNone)
	return lost, balance, err
}

// Read the exact predecessor under the admission or lifecycle fence, and past a keeper's start that failed the end it was
// made for, which its anchor's lock holds still. Another successful acceptance does not carry authority across a
// subsequent stop.
func (self *EnclaveStore) checkKeeperPredecessor(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation) error {
	if !ref.valid() || ref.Incarnation < 2 {
		return ErrEnclaveConflict
	}
	previous, err := enclaveRecordQuery(ctx, tx, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
		WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3 FOR UPDATE`,
		ref.EnclaveId, int64(ref.Incarnation-1), ref.NetworkId)
	if err != nil {
		return err
	}
	if previous == nil {
		return ErrEnclaveConflict
	}
	_, err = self.checkKeeperEnd(ctx, tx, previous.Ref)
	return err
}

// The incarnation whose end lets a keeper start the one after ref, with that end's own check.
func (self *EnclaveStore) checkKeeperEnd(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	cause, err := enclaveKeeperCause(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	return cause, self.checkKeeperCause(ctx, tx, cause)
}

// Both new starts and pending replays must still have the same terminal
// evidence. A provider loss has its own policy, independent of the wallet.
func (self *EnclaveStore) checkKeeperCause(ctx context.Context, tx operator.DbTx, previous *EnclaveRecord) error {
	if previous == nil || !previous.VmGone || !previous.RemovedTime.IsZero() {
		return ErrEnclaveConflict
	}
	if previous.State == enclaveFailed && previous.StateCause == EnclaveCauseProviderLost {
		return nil
	}
	if previous.State != enclaveStopped || previous.StateCause != EnclaveCauseNone {
		return ErrEnclaveConflict
	}
	ref := previous.Ref
	deadline, eligible, err := readEnclaveBalanceStop(ctx, tx, ref)
	if err != nil {
		return err
	}
	if deadline.IsZero() || !eligible {
		return ErrEnclaveConflict
	}
	if self.balanceSettings == nil {
		return ErrEnclaveInvalid
	}
	balance, err := model.ComputeAccountBalanceInTx(self.env, ctx, tx, self.balanceSettings, ref.NetworkId)
	if err != nil {
		return err
	}
	if balance.Account == nil || !balance.Account.State.CanPay() || balance.BalanceNanoUsd <= 0 {
		return ErrEnclaveConflict
	}
	return nil
}

// Enter stopping once. Provider cleanup can be retried by another broker.
// A person or run that got there first can never acquire the balance bit.
func (self *EnclaveOrchestrator) stopAtBalance(ctx context.Context, ref EnclaveIncarnation) error {
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return ErrEnclaveInvalid
	}
	_, err := self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		row, err := store.changeInTx(ctx, lease, func(tx operator.DbTx, record *EnclaveRecord) error {
			if record.State != enclaveRunning || record.VmGone || !record.RemovedTime.IsZero() {
				return nil
			}
			now := self.clock.Now().UTC()
			updated, err := tx.Exec(ctx, `
				UPDATE compute_enclave SET balance_restart = true
				WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3
					AND balance_stop_time <= $4 AND balance_stop_time >= state_time
			`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, now.Truncate(time.Microsecond))
			if err != nil || updated.RowsAffected == 0 {
				return err
			}
			return self.move(record, enclaveStopping, EnclaveCauseNone)
		})
		if err != nil || row.State != enclaveStopping {
			return row, err
		}
		if self.installation != nil && !self.installation.balanceStopAllowed(ctx) {
			return row, ErrEnclaveProvider
		}
		return self.cleanup(ctx, lease, row)
	})
	return err
}

// Drain a bounded page of funded deadlines and of every room still stopping. Keep
// trying other rooms if one provider is unavailable. A pending delete
// continues to require positive confirmation from the provider.
func (self *EnclaveOrchestrator) ReconcileBalanceStops(ctx context.Context) error {
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return ErrEnclaveInvalid
	}
	// Advance through a stable key order even if every provider in the
	// first page fails. A new pass also sees earlier keys that became due.
	from := self.balanceCursor.Load()
	refs, err := store.dueBalanceStops(ctx, self.clock.Now(), self.settings.SweepMaxCount, from)
	if err != nil {
		return err
	}
	var cursor *EnclaveIncarnation
	defer func() { self.balanceCursor.CompareAndSwap(from, cursor) }()
	for _, ref := range refs {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if self.installation != nil && !self.installation.balanceStopAllowed(ctx) {
			return errors.Join(err, ErrEnclaveProvider)
		}
		err = errors.Join(err, self.stopAtBalance(ctx, ref))
		cursor = &ref
	}
	if len(refs) < self.settings.SweepMaxCount {
		cursor = nil
	}
	return err
}

// Read only candidate keys. Recheck every committed fact under the lease.
func (self *EnclaveStore) dueBalanceStops(ctx context.Context, now time.Time, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error) {
	var from EnclaveIncarnation
	if after != nil {
		from = *after
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var refs []EnclaveIncarnation
	err = db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `
			SELECT network_id, enclave_id, incarnation FROM compute_enclave
			WHERE (state = $2 OR state = $1 AND balance_stop_time <= $3) AND removed_time IS NULL
               AND (enclave_id, incarnation) > ($4, $5)
			ORDER BY enclave_id, incarnation LIMIT $6
		`, int16(enclaveRunning), int16(enclaveStopping), now.UTC().Truncate(time.Microsecond), from.EnclaveId, int64(from.Incarnation), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref EnclaveIncarnation
			var incarnation int64
			if err := rows.Scan(&ref.NetworkId, &ref.EnclaveId, &incarnation); err != nil {
				return err
			}
			ref.Incarnation = uint64(incarnation)
			if !ref.valid() {
				return ErrEnclaveInvalid
			}
			refs = append(refs, ref)
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	return refs, err
}

// A stale gate result cannot authorize provider dispatch after a wait.
func (self *enclaveBrokerInstallation) balanceStopAllowed(ctx context.Context) bool {
	engine := self.engine
	return ctx.Err() == nil && engine != nil && !engine.isDraining() &&
		engine.deps.EnclaveRecoveryHeld != nil && !engine.deps.EnclaveRecoveryHeld(ctx)
}

// The rooms of an installed broker, which can destroy one while paid admission is closed. Nil in a process without a
// live quarantine decision, which acquires no such authority.
func (self *ComputeEngine) enclaveRooms() *EnclaveOrchestrator {
	broker := self.deps.enclaves
	if broker == nil || broker.rooms == nil || broker.rooms.installation == nil || self.deps.EnclaveRecoveryHeld == nil {
		return nil
	}
	return broker.rooms
}

// The balance's stops and an operator's hold's (enclave_hold.go) take turns
// of their own, so neither waits for the other's provider calls.
func (self *ComputeEngine) startEnclaveStops() {
	rooms := self.enclaveRooms()
	if rooms == nil {
		return
	}
	self.startEnclaveLoop(rooms, rooms.settings.BalanceStopInterval, rooms.ReconcileBalanceStops)
	self.startEnclaveLoop(rooms, rooms.settings.BalanceStopInterval, rooms.ReconcileHoldStops)
}

// Every pass an installed broker runs beside its requests.
func (self *ComputeEngine) startEnclaveLoops() {
	rooms := self.enclaveRooms()
	if rooms == nil {
		return
	}
	self.startEnclaveStops()
	self.startEnclaveLoop(rooms, rooms.settings.ReviewInterval, rooms.ReviewRooms)
	self.startEnclaveLoop(rooms, rooms.settings.RoomListInterval, func(ctx context.Context) error {
		_, err := rooms.ReconcileRoomList(ctx)
		return err
	})
	self.startEnclaveLoop(rooms, rooms.settings.SweepInterval, func(ctx context.Context) error {
		_, err := rooms.SweepRemoved(ctx)
		return err
	})
	if mcp := self.deps.enclaves.mcp; mcp != nil {
		self.startEnclaveLoop(rooms, rooms.settings.ReviewInterval, func(ctx context.Context) error {
			_, err := mcp.IdleSweep(ctx)
			return err
		})
	}
}

// Runs one pass every interval while the installation may act, until the engine drains.
func (self *ComputeEngine) startEnclaveLoop(rooms *EnclaveOrchestrator, interval time.Duration, pass func(context.Context) error) {
	go func() {
		for self.ctx.Err() == nil && !self.isDraining() {
			if rooms.installation.balanceStopAllowed(self.ctx) {
				if err := pass(self.ctx); err != nil && self.ctx.Err() == nil {
					self.log.V(1).Info("[compute] an enclave needs another review")
				}
			}
			select {
			case <-self.ctx.Done():
				return
			case <-self.draining:
				return
			case <-self.clock.After(interval):
			}
		}
	}()
}

// FirstHold has its own ledger transaction. Do not hold a lifecycle row
// while asking the ledger for a hold. Dispatch checks again after it returns.
func (self *EnclaveOrchestrator) checkKeeperHold(ctx context.Context, lease *enclaveLease) error {
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return ErrEnclaveInvalid
	}
	_, err := store.withRecord(ctx, lease, func(tx operator.DbTx, current *EnclaveRecord) error {
		if current.State != enclaveRequested {
			return ErrEnclaveConflict
		}
		if err := store.checkKeeperPredecessor(ctx, tx, current.Ref); err != nil {
			return err
		}
		return lease.check(ctx)
	})
	return err
}
