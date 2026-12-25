// The provider's list of rooms against the incarnations that own them (DESIGN-COMPUTE.md §10.5, §11.6). A create whose
// answer was lost may or may not have made a room, and its incarnation can't say which: no room id reached it. So its
// enclave neither starts again nor goes away, since either could leave a second room running, until the list settles
// it. A listed room that no incarnation owns is an operator's to look at: somebody else may have made it with the
// account's key, so nothing here deletes it.

package computeservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The kind of a provider's room that no incarnation owns, which pages.
const ComputeAlarmEnclaveRoomUnknown = "enclave_room_unknown"

// A provider that lists every room of the account. An adapter without it settles no lost create.
type enclaveRoomLister interface {
	ListVms(ctx context.Context) ([]*ComputeVm, error)
}

// What the store knows of a list.
type enclaveRoomListing struct {
	// The listed rooms that no incarnation owns.
	unknown []string
	// A running incarnation's room is not listed, so the list may be another account's or be cut short.
	incomplete bool
	// The incarnations that ended by lostBefore with a create nobody heard the answer of.
	lost []EnclaveIncarnation
}

// The store's side. The orchestrator rechecks each incarnation under its lease.
type enclaveRoomListStore interface {
	matchRooms(ctx context.Context, roomIds []string, lostBefore time.Time, limit int) (*enclaveRoomListing, error)
}

// Since when each unowned room was seen, so a create whose answer is still on its way pages nobody. A broker that
// restarts counts again. Safe for concurrent use.
type enclaveUnknownRooms struct {
	lock  sync.Mutex
	since map[string]time.Time
}

// Takes the unowned rooms of one list and answers those seen for wait or longer, in order.
func (self *enclaveUnknownRooms) standing(roomIds []string, now time.Time, wait time.Duration) []string {
	self.lock.Lock()
	defer self.lock.Unlock()
	since := map[string]time.Time{}
	standing := []string{}
	for _, roomId := range roomIds {
		at, seen := self.since[roomId]
		if !seen {
			at = now
		}
		since[roomId] = at
		if !now.Before(at.Add(wait)) {
			standing = append(standing, roomId)
		}
	}
	self.since = since
	slices.Sort(standing)
	return standing
}

// Compares the provider's rooms with the incarnations' and answers the rooms that nobody has owned for LostRoomWait,
// which page. With no unowned room listed, every create lost at least that long ago made none: its incarnation's room
// is gone, so its enclave starts again or goes away as after any other failure. The list is read before the store, so
// a room recorded in between is owned.
func (self *EnclaveOrchestrator) ReconcileRoomList(ctx context.Context) ([]string, error) {
	lister, lists := self.provider.(enclaveRoomLister)
	store, matches := self.store.(enclaveRoomListStore)
	if !lists || !matches || self.unknownRooms == nil {
		return nil, ErrEnclaveInvalid
	}
	if !self.installation.reachable(ctx) {
		return nil, ErrEnclaveProvider
	}
	callCtx, cancel := context.WithTimeout(ctx, self.settings.ProviderTimeout)
	defer cancel()
	vms, err := lister.ListVms(callCtx)
	if err != nil {
		return nil, errors.Join(ErrEnclaveProvider, err)
	}
	roomIds := []string{}
	for _, vm := range vms {
		if vm != nil && vm.State != ComputeVmDeleted && vm.State != ComputeVmLost {
			roomIds = append(roomIds, vm.VmId)
		}
	}
	now := self.clock.Now()
	listing, err := store.matchRooms(ctx, roomIds, now.Add(-self.settings.LostRoomWait), self.settings.SweepMaxCount)
	if err != nil {
		return nil, err
	}
	standing := self.unknownRooms.standing(listing.unknown, now, self.settings.LostRoomWait)
	if 0 < len(standing) && self.installation != nil && self.installation.engine != nil {
		self.installation.engine.alarm(ComputeAlarmEnclaveRoomUnknown, "%d rooms at the enclave provider belong to no enclave: %s",
			len(standing), strings.Join(standing, " "))
	}
	if 0 < len(listing.unknown) || listing.incomplete {
		// any of them may be a lost create's
		return standing, nil
	}
	for _, ref := range listing.lost {
		if ctx.Err() != nil {
			return standing, errors.Join(err, ctx.Err())
		}
		_, settleErr := self.settleLostRoom(ctx, ref)
		if errors.Is(settleErr, ErrEnclaveLease) {
			// a request owns the enclave now, and the next list settles this
			continue
		}
		err = errors.Join(err, settleErr)
	}
	return standing, err
}

// Records that an ended incarnation's lost create made no room, and finishes the incarnation's end.
func (self *EnclaveOrchestrator) settleLostRoom(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	return self.own(ctx, ref, func(ctx context.Context, lease *enclaveLease) (*EnclaveRecord, error) {
		record, err := self.store.change(ctx, lease, func(record *EnclaveRecord) error {
			switch record.State {
			case enclaveFailed, enclaveStopping, enclaveDeleting:
				if record.VmId == "" {
					record.VmGone = true
				}
			}
			return nil
		})
		if err != nil {
			return record, err
		}
		return self.cleanup(ctx, lease, record)
	})
}

// Matches one list in one read, which sees each incarnation's room and state together.
func (self *EnclaveStore) matchRooms(ctx context.Context, roomIds []string, lostBefore time.Time, limit int) (*enclaveRoomListing, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	provider, _ := ComputeProviderCodeOf(ComputeProviderIdCathedral)
	listing := &enclaveRoomListing{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		*listing = enclaveRoomListing{}
		unknown, err := tx.Query(ctx, `
			SELECT listed.id FROM unnest($1::text[]) AS listed (id)
			WHERE NOT EXISTS (
				SELECT 1 FROM compute_enclave AS room WHERE room.provider = $2 AND room.provider_vm_id = listed.id
			)
		`, roomIds, int16(provider))
		if err != nil {
			return err
		}
		defer unknown.Close()
		for unknown.Next() {
			var roomId string
			if err := unknown.Scan(&roomId); err != nil {
				return err
			}
			listing.unknown = append(listing.unknown, roomId)
		}
		if err := unknown.Err(); err != nil {
			return err
		}
		unknown.Close()

		unlisted, err := tx.Query(ctx, `
			SELECT 1 FROM compute_enclave
			WHERE provider = $1 AND state = $2 AND NOT vm_gone AND removed_time IS NULL AND NOT provider_vm_id = ANY($3::text[])
			LIMIT 1
		`, int16(provider), int16(enclaveRunning), roomIds)
		if err != nil {
			return err
		}
		listing.incomplete = unlisted.Next()
		unlisted.Close()
		if err := unlisted.Err(); err != nil {
			return err
		}

		lost, err := tx.Query(ctx, `
			SELECT network_id, enclave_id, incarnation FROM compute_enclave
			WHERE provider = $1 AND provider_vm_id IS NULL AND NOT vm_gone AND removed_time IS NULL
				AND state IN ($2, $3, $4) AND state_time <= $5
			ORDER BY state_time, enclave_id, incarnation LIMIT $6
		`, int16(provider), int16(enclaveFailed), int16(enclaveStopping), int16(enclaveDeleting), lostBefore.UTC(), limit)
		if err != nil {
			return err
		}
		defer lost.Close()
		for lost.Next() {
			var ref EnclaveIncarnation
			var incarnation int64
			if err := lost.Scan(&ref.NetworkId, &ref.EnclaveId, &incarnation); err != nil {
				return err
			}
			ref.Incarnation = uint64(incarnation)
			if !ref.valid() {
				return ErrEnclaveInvalid
			}
			listing.lost = append(listing.lost, ref)
		}
		return lost.Err()
	}, operator.DbReadOnly, operator.DbIsolationRepeatableRead, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return listing, nil
}
