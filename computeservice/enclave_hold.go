// An operator's hold on a network's compute stops its computers (DESIGN-COMPUTE §17.2, §11.11; owner decision 1456).
// The hold is committed by api, which reaches no provider, so the block that holds the provider's credentials looks for
// the rooms a standing hold still has under way, each BalanceStopInterval, and runs on each the very Stop a person runs:
// the same order, the machine destroyed with its scratch disk, and the name, tags, grants and everything synced kept. No
// keeper starts such a room again, since the Stop withdraws what a balance stop leaves; when the hold ends the person
// starts it.
//
// The network's own search and mail computer, its indexer enclave, goes on, and starting that one again isn't refused
// (abuse_hold.go), so a held network loses no mail.
package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The rooms a hold still has to stop, and whether a network's hold stands.
type enclaveHoldDirectory interface {
	// One page of the incarnations under way, never an indexer's, whose network an operator holds, in key order after
	// the one given; of one network where network names it.
	heldIncarnations(ctx context.Context, network *sidecar.Id, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error)
	holdStands(ctx context.Context, network sidecar.Id) (bool, error)
}

// See enclaveHoldDirectory. An incarnation already stopping isn't among them: ReconcileBalanceStops finishes it, as any other's.
func (self *EnclaveStore) heldIncarnations(ctx context.Context, network *sidecar.Id, limit int, after *EnclaveIncarnation) ([]EnclaveIncarnation, error) {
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
			FROM compute_enclave AS room JOIN compute_abuse_hold AS hold ON hold.network_id = room.network_id
			WHERE hold.resume_time IS NULL AND room.role <> $1 AND room.removed_time IS NULL
				AND room.state BETWEEN $2 AND $3 AND ($4::uuid IS NULL OR room.network_id = $4)
				AND (room.enclave_id, room.incarnation) > ($5, $6)
			ORDER BY room.enclave_id, room.incarnation LIMIT $7
		`, int16(protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER), int16(enclaveRequested), int16(enclaveRunning), network,
			from.EnclaveId, int64(from.Incarnation), limit)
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

// See enclaveHoldDirectory. The committed row, never its projection.
func (self *EnclaveStore) holdStands(ctx context.Context, network sidecar.Id) (bool, error) {
	hold, err := model.ComputeAbuseHoldGet(self.env, ctx, network)
	return hold != nil && hold.Held(), err
}

// Stops one page of held networks' rooms, going on past one that fails, as ReconcileBalanceStops does. The hold is read
// again before each, since a page takes as long as its provider and the hold may have ended meanwhile.
func (self *EnclaveOrchestrator) ReconcileHoldStops(ctx context.Context) error {
	store, ok := self.store.(enclaveHoldDirectory)
	if !ok {
		return ErrEnclaveInvalid
	}
	from := self.holdCursor.Load()
	refs, err := store.heldIncarnations(ctx, nil, self.settings.SweepMaxCount, from)
	if err != nil {
		return err
	}
	var cursor *EnclaveIncarnation
	defer func() { self.holdCursor.CompareAndSwap(from, cursor) }()
	for _, ref := range refs {
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if self.installation != nil && !self.installation.balanceStopAllowed(ctx) {
			return errors.Join(err, ErrEnclaveProvider)
		}
		held, holdErr := store.holdStands(ctx, ref.NetworkId)
		if held {
			_, holdErr = self.Stop(ctx, ref)
		}
		err = errors.Join(err, holdErr)
		cursor = &ref
	}
	if len(refs) < self.settings.SweepMaxCount {
		cursor = nil
	}
	return err
}

// How api waits for the compute block to begin a hold's stops.
type EnclaveHoldWaitSettings struct {
	// The longest wait, several of the block's BalanceStopInterval.
	Timeout time.Duration
	// Between two looks.
	PollInterval time.Duration
}

// The defaults, the only place one is set.
func DefaultEnclaveHoldWaitSettings() *EnclaveHoldWaitSettings {
	return &EnclaveHoldWaitSettings{Timeout: 10 * time.Second, PollInterval: 250 * time.Millisecond}
}

// The hold's listener where api runs the operator's act (controller.RegisterComputeAbuseHoldListener). It stops nothing
// itself: it waits until no room of the network is under way, so the operator reads that the stops have begun, or that
// they haven't, which is alarmed. The compute block goes on stopping them either way while the hold stands.
type EnclaveHoldWait struct {
	settings *EnclaveHoldWaitSettings
}

// nil settings take the defaults.
func NewEnclaveHoldWait(settings *EnclaveHoldWaitSettings) *EnclaveHoldWait {
	if settings == nil {
		settings = DefaultEnclaveHoldWaitSettings()
	}
	return &EnclaveHoldWait{settings: settings}
}

// A held network's computers haven't begun to stop within the wait.
var ErrEnclaveHoldWait = errors.New("compute: a held network's computers are still running")

// See controller.ComputeAbuseHoldListener.
func (self *EnclaveHoldWait) Held(env operator.Env, ctx context.Context, networkId operator.Id) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	return self.wait(ctx, clock, NewEnclaveStore(env), networkId)
}

func (self *EnclaveHoldWait) wait(ctx context.Context, clock sidecar.Clock, rooms enclaveHoldDirectory, network sidecar.Id) error {
	deadline := clock.Now().Add(self.settings.Timeout)
	for {
		refs, err := rooms.heldIncarnations(ctx, &network, 1, nil)
		if err != nil || len(refs) == 0 {
			return err
		}
		if !clock.Now().Before(deadline) {
			return ErrEnclaveHoldWait
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-clock.After(self.settings.PollInterval):
		}
	}
}
