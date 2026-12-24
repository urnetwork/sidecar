// The rooms under way, looked after by the block that holds the provider's credentials (DESIGN-COMPUTE §11.6). Each pass
// asks every one of them through Reconcile: a start past its state's timeout fails and is taken away, a room the provider
// lost is marked lost, and a destruction left unfinished goes on. A deleted network's enclaves are removed, running and
// stopped ones alike (§9.9's closed: "enclaves removed"), whether or not a meter ran. Then the removed rows past their 90
// days go. Every step takes the enclave's lease, so several blocks may run it at once.
package computeservice

import (
	"context"
	"errors"
	"sync/atomic"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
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
		var err error
		refs, err = enclaveIncarnationQuery(ctx, conn, `
			SELECT network_id, enclave_id, incarnation FROM compute_enclave
			WHERE removed_time IS NULL AND (state NOT IN ($1, $2) OR NOT vm_gone) AND (enclave_id, incarnation) > ($3, $4)
			ORDER BY enclave_id, incarnation LIMIT $5
		`, int16(enclaveStopped), int16(enclaveFailed), from.EnclaveId, int64(from.Incarnation), limit)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	return refs, err
}

// One page of a deleted network's enclaves that nobody asked to remove, each by its latest incarnation, in key order after
// the one given. A deleted network's account is closed and never opens again, so this names no living one's.
func (self *EnclaveStore) closedIncarnations(ctx context.Context, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error) {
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
		var err error
		refs, err = enclaveIncarnationQuery(ctx, conn, `
			SELECT room.network_id, room.enclave_id, room.incarnation
			FROM compute_enclave AS room JOIN compute_account AS account ON account.network_id = room.network_id
			WHERE account.state = $1 AND room.removed_time IS NULL AND room.state <> $2 AND room.enclave_id > $3
				AND NOT EXISTS (
					SELECT 1 FROM compute_enclave AS later
					WHERE later.enclave_id = room.enclave_id AND later.incarnation > room.incarnation
				)
			ORDER BY room.enclave_id LIMIT $4
		`, int16(model.ComputeAccountStateClosed), int16(enclaveDeleting), from.EnclaveId, limit)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	return refs, err
}

// The incarnations sql answers, each as its network, enclave and number.
func enclaveIncarnationQuery(ctx context.Context, db operator.DbQuerier, sql string, args ...any) ([]EnclaveIncarnation, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := []EnclaveIncarnation{}
	for rows.Next() {
		var ref EnclaveIncarnation
		var incarnation int64
		if err := rows.Scan(&ref.NetworkId, &ref.EnclaveId, &incarnation); err != nil {
			return nil, err
		}
		ref.Incarnation = uint64(incarnation)
		if incarnation <= 0 || !ref.valid() {
			return nil, ErrEnclaveInvalid
		}
		refs = append(refs, ref)
	}
	return refs, rows.Err()
}

// One page of deleted networks' enclaves and one of the rooms under way, each from the last pass's end, then the expired
// rows. One room that fails, or that another block holds, never keeps the next from its turn.
func (self *EnclaveOrchestrator) Upkeep(ctx context.Context) error {
	store, ok := self.store.(*EnclaveStore)
	if !ok {
		return ErrEnclaveInvalid
	}
	closedErr := self.upkeepPage(ctx, self.closedCursor, store.closedIncarnations, self.Delete)
	unsettledErr := self.upkeepPage(ctx, self.upkeepCursor, store.unsettledIncarnations, self.Reconcile)
	if ctx.Err() != nil {
		return errors.Join(closedErr, unsettledErr)
	}
	_, sweepErr := self.SweepRemoved(ctx)
	return errors.Join(closedErr, unsettledErr, sweepErr)
}

// Runs act over the page that list gives from cursor, and moves cursor to its end, or back to the start after the last
// page.
func (self *EnclaveOrchestrator) upkeepPage(
	ctx context.Context,
	cursor *atomic.Pointer[EnclaveIncarnation],
	list func(ctx context.Context, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error),
	act func(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error),
) error {
	from := cursor.Load()
	refs, err := list(ctx, self.settings.SweepMaxCount, from)
	if err != nil {
		return err
	}
	var next *EnclaveIncarnation
	defer func() { cursor.CompareAndSwap(from, next) }()
	for _, ref := range refs {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if _, actErr := act(ctx, ref); actErr != nil && !errors.Is(actErr, ErrEnclaveLease) {
			err = errors.Join(err, actErr)
		}
		next = &ref
	}
	if len(refs) < self.settings.SweepMaxCount {
		next = nil
	}
	return err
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
