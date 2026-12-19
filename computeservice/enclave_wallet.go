// Hosted wallet effects (§9.9 and §48.13). Only the broker has provider
// access. The ledger worker commits an earlier deadline under the network
// fence, and a keeper's own device checks its authority after a wake.
package computeservice

import (
	"context"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// EnclaveWallet supplies rates and handles committed balance transitions.
// Its primary comes from each caller, including payment and worker processes.
type EnclaveWallet struct {
	settings *model.ComputeLedgerSettings
}

// Construct the wallet with the ledger's indexer grace period.
func NewEnclaveWallet(settings *model.ComputeLedgerSettings) *EnclaveWallet {
	if settings == nil {
		settings = model.DefaultComputeLedgerSettings()
	}
	return &EnclaveWallet{settings: settings}
}

// One running room and the last month allotted to it, if any. A spent or
// ended month supplies no room for further work.
type enclaveWalletRoom struct {
	ref          EnclaveIncarnation
	role         protocol.EnclaveRole
	hourly       int64
	monthUntil   time.Time
	lastMonthEnd time.Time
}

// The indexer keeps its own grace after suspension and after its funded
// month. No ordinary room may run through a suspension without a month.
func (self *enclaveWalletRoom) coveredUntil(now time.Time, suspended *time.Time, grace time.Duration) time.Time {
	if self.role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return self.monthUntil
	}
	start := now
	if suspended != nil {
		start = *suspended
	}
	if self.lastMonthEnd.After(start) && !self.lastMonthEnd.After(now) {
		start = self.lastMonthEnd
	}
	if self.monthUntil.After(start) {
		start = self.monthUntil
	}
	return start.Add(grace)
}

// Use a single primary snapshot for the room and its network's month.
// Neither the broker projection nor a device can declare a month funded.
func enclaveWalletRooms(ctx context.Context, tx operator.DbTx, networkId operator.Id, now time.Time) ([]enclaveWalletRoom, *time.Time, error) {
	rows, err := tx.Query(ctx, `
		SELECT e.enclave_id, e.incarnation, e.role, e.price_per_hour_nano_usd,
			CASE WHEN a.state = $3 THEN a.state_time END,
			CASE WHEN r.end_time IS NULL AND r.amount_nano_usd > r.drawn_nano_usd + coalesce(r.returned_nano_usd, 0)
				AND $4 < r.period_end THEN r.period_end END,
			least(r.period_end, r.end_time)
		FROM compute_enclave e
		LEFT JOIN compute_account a ON a.network_id = e.network_id
		LEFT JOIN LATERAL (
			SELECT period_end, end_time, amount_nano_usd, drawn_nano_usd, returned_nano_usd
			FROM compute_reserve
			WHERE network_id = e.network_id AND enclave_id = e.enclave_id AND kind = $5 AND period_start <= $4
			ORDER BY period_start DESC, reserve_id DESC LIMIT 1
		) r ON true
		WHERE e.network_id = $1 AND e.state = $2 AND e.removed_time IS NULL AND NOT e.vm_gone
		ORDER BY e.enclave_id, e.incarnation
	`, networkId, int16(enclaveRunning), int16(model.ComputeAccountStateSuspended), now.UTC(), int16(model.ComputeReserveKindEnclaveMonth))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var rooms []enclaveWalletRoom
	var suspended *time.Time
	for rows.Next() {
		var room enclaveWalletRoom
		var incarnation int64
		var role int16
		var until, lastEnd *time.Time
		if err := rows.Scan(&room.ref.EnclaveId, &incarnation, &role, &room.hourly, &suspended, &until, &lastEnd); err != nil {
			return nil, nil, err
		}
		room.ref.NetworkId = networkId
		room.ref.Incarnation = uint64(incarnation)
		room.role = protocol.EnclaveRole(role)
		if !room.ref.valid() || room.hourly <= 0 || (room.role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && room.role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER) {
			return nil, nil, ErrEnclaveInvalid
		}
		if until != nil {
			room.monthUntil = until.UTC()
		}
		if lastEnd != nil {
			room.lastMonthEnd = lastEnd.UTC()
		}
		rooms = append(rooms, room)
	}
	return rooms, suspended, rows.Err()
}

// Rates supplies the burn floor, room ids at risk and full remaining
// indexer days. A protected month still contributes its actual running rate.
func (self *EnclaveWallet) Rates(env operator.Env, ctx context.Context, networkId operator.Id) (*controller.ComputeEnclaveRateSet, error) {
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	set := &controller.ComputeEnclaveRateSet{}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		rooms, suspended, err := enclaveWalletRooms(ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		for _, room := range rooms {
			if room.hourly > math.MaxInt64-set.HourlyNanoUsd {
				return ErrEnclaveInvalid
			}
			set.HourlyNanoUsd += room.hourly
			until := room.coveredUntil(now, suspended, self.settings.IndexerGraceTime)
			if room.role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
				days := int64(max(0, until.Sub(now)/(24*time.Hour)))
				if set.IndexerDaysLeft == nil || days < *set.IndexerDaysLeft {
					set.IndexerDaysLeft = &days
				}
			}
			if !until.After(now) {
				set.StoppableEnclaveIds = append(set.StoppableEnclaveIds, room.ref.EnclaveId)
			}
		}
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return set, nil
}

// Suspended rechecks the committed account and reserve under the fence
// held by funding, month renewal and booking. Never destroy a provider
// room or open another transaction while holding the network fence.
func (self *EnclaveWallet) Suspended(env operator.Env, ctx context.Context, networkId operator.Id) error {
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	db, err := env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		account, err := model.ComputeAccountInTx(env, ctx, tx, networkId)
		if err != nil || account == nil || account.State != model.ComputeAccountStateSuspended {
			return err
		}
		now := clock.Now()
		rooms, suspended, err := enclaveWalletRooms(ctx, tx, networkId, now)
		if err != nil {
			return err
		}
		for _, room := range rooms {
			if room.coveredUntil(now, suspended, self.settings.IndexerGraceTime).After(now) {
				continue
			}
			if err := scheduleEnclaveBalanceStop(ctx, tx, room.ref, now, false); err != nil {
				return err
			}
		}
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
}

// ReviewSuspension also runs on later sweeps. A failed attempt, an expired
// month or the end of indexer grace needs no fresh account state change.
func (self *EnclaveWallet) ReviewSuspension(env operator.Env, ctx context.Context, networkId operator.Id) error {
	return self.Suspended(env, ctx, networkId)
}

// ResumeHintsDevices tells the account transition to delegate its single
// compute wake here. No restart credential travels with the wake.
func (self *EnclaveWallet) ResumeHintsDevices() bool {
	return true
}

// Resumed wakes the existing member devices after a top-up. Their keepers
// must independently verify the signed stop, standing authority, placement
// and balance. A wake never starts the VM from the server.
func (self *EnclaveWallet) Resumed(env operator.Env, ctx context.Context, networkId operator.Id) error {
	account, err := model.ComputeAccountGet(env, ctx, networkId)
	if err != nil || account == nil || !account.State.CanPay() {
		return err
	}
	if notifier := controller.ComputeRegisteredNotifier(); notifier != nil {
		return notifier.HintDevices(env, ctx, networkId)
	}
	return nil
}
