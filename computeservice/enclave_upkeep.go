// The rooms under way, looked after by the block that holds the provider's credentials (DESIGN-COMPUTE §11.6). Each pass
// asks every one of them through Reconcile: a start past its state's timeout fails and is taken away, a room the provider
// lost is marked lost, and a destruction left unfinished goes on. Then the removed rows past their 90 days go. Every step
// takes the enclave's lease, so several blocks may run it at once.
package computeservice

import (
	"context"
	"errors"

	operator "github.com/urnetwork/operator-core"
)

// One page of incarnations a broker still owes work: every one that isn't removed and either has a state in progress or a
// room that isn't confirmed gone. In key order after the one given.
func (self *EnclaveStore) unsettledIncarnations(ctx context.Context, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error) {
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
		refs = nil
		rows, err := conn.Query(ctx, `
			SELECT network_id, enclave_id, incarnation FROM compute_enclave
			WHERE removed_time IS NULL AND (state NOT IN ($1, $2) OR NOT vm_gone) AND (enclave_id, incarnation) > ($3, $4)
			ORDER BY enclave_id, incarnation LIMIT $5
		`, int16(enclaveStopped), int16(enclaveFailed), from.EnclaveId, int64(from.Incarnation), limit)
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
			if incarnation <= 0 || !ref.valid() {
				return ErrEnclaveInvalid
			}
			refs = append(refs, ref)
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	return refs, err
}

// One page of the rooms under way, from the last pass's end, then the expired rows. One room that fails, or that another
// block holds, never keeps the next from its turn.
func (self *EnclaveOrchestrator) Upkeep(ctx context.Context) error {
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return ErrEnclaveInvalid
	}
	from := self.upkeepCursor.Load()
	refs, err := store.unsettledIncarnations(ctx, self.settings.SweepMaxCount, from)
	if err != nil {
		return err
	}
	var cursor *EnclaveIncarnation
	defer func() { self.upkeepCursor.CompareAndSwap(from, cursor) }()
	for _, ref := range refs {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if _, reconcileErr := self.Reconcile(ctx, ref); reconcileErr != nil && !errors.Is(reconcileErr, ErrEnclaveLease) {
			err = errors.Join(err, reconcileErr)
		}
		cursor = &ref
	}
	if len(refs) < self.settings.SweepMaxCount {
		cursor = nil
	}
	_, sweepErr := self.SweepRemoved(ctx)
	return errors.Join(err, sweepErr)
}

// Runs Upkeep each UpkeepInterval under the same conditions as the balance's stops.
func (self *ComputeEngine) startEnclaveUpkeep() {
	broker := self.deps.enclaves
	if broker == nil || broker.rooms == nil || broker.rooms.installation == nil || self.deps.EnclaveRecoveryHeld == nil {
		return
	}
	rooms := broker.rooms
	go func() {
		for self.ctx.Err() == nil && !self.isDraining() {
			if rooms.installation.balanceStopAllowed(self.ctx) {
				if err := rooms.Upkeep(self.ctx); err != nil && self.ctx.Err() == nil {
					self.log.V(1).Info("[compute] an enclave needs another look")
				}
			}
			select {
			case <-self.ctx.Done():
				return
			case <-self.draining:
				return
			case <-self.clock.After(rooms.settings.UpkeepInterval):
			}
		}
	}()
}
