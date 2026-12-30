// The broker's compute-4 rows (DESIGN-COMPUTE §11.6, §14.6). The first incarnation holds the enclave's
// durable lease fence. Every incarnation has its own provider room id and transition sequence, so an
// old owner cannot overwrite the result of a newer owner or delete a new room.
package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// The network and the exact incarnation an operation acts on.
type EnclaveIncarnation struct {
	NetworkId   sidecar.Id
	EnclaveId   sidecar.Id
	Incarnation uint64
}

// A claim already verified against the network's approval state. A replay of the effect key reads the
// incarnation it accepted. An approval use cannot authorize a different effect.
type EnclaveAuthorization struct {
	ApprovalId sidecar.Id
	Use        int32
	EffectKey  [sha256.Size]byte
}

// The broker's durable view. It carries no bootstrap bytes, per-VM token, evidence or sealed bundle.
type EnclaveRecord struct {
	Ref                 EnclaveIncarnation
	SponsorSidecarId    sidecar.Id
	ShapeId             string
	Provider            ComputeProviderId
	VmId                string
	VmGone              bool
	Role                protocol.EnclaveRole
	Egress              sidecar.EnclaveEgressMode
	PricePerHourNanoUsd int64
	BootstrapSha256     [sha256.Size]byte
	Authorization       *EnclaveAuthorization
	State               protocol.EnclaveState
	StateCause          EnclaveTransitionCause
	StateTime           time.Time
	CreatedTime         time.Time
	// The time the device last observed a running incarnation, or zero if it has never run.
	LastSeenTime time.Time
	CatalogOut   bool
	RemovedTime  time.Time
	// The chip of the host the policy named at the start, which a keeper's next start is held to (§11.7). Empty where
	// none was named.
	ChipId string
	// A keeper asked for it by itself.
	KeeperStart bool

	stateSequence int64
	tryCount      int
	// a review's alone: this is the enclave's last incarnation, and its network's account is closed
	accountClosed bool
	// a launch's alone, written with its row: what its charges name, read by EnclaveChargeRows
	charge *EnclaveChargeTerms
}

// The committed billing window and the price pinned when this incarnation was requested.
// RunningFrom is zero until readiness commits. A nonzero RunningFrom with a zero
// RunningUntil is an open window. A closed window can have zero duration.
type EnclaveRunWindow struct {
	Ref                 EnclaveIncarnation
	SponsorSidecarId    sidecar.Id
	ShapeId             string
	Provider            ComputeProviderId
	CreatedTime         time.Time
	PricePerHourNanoUsd int64
	State               protocol.EnclaveState
	RunningFrom         time.Time
	RunningUntil        time.Time
}

// The Postgres store over the broker's granted Env. Safe for concurrent use.
type EnclaveStore struct {
	env operator.Env
	// The actual first-hold ledger determines whether a stopped room
	// may resume. A store with no such ledger grants no keeper start.
	balanceSettings *model.ComputeLedgerSettings
}

// Constructs the store over the same Env as the rest of the broker.
func NewEnclaveStore(env operator.Env) *EnclaveStore {
	return &EnclaveStore{env: env}
}

const enclaveRecordColumns = `enclave_id, incarnation, network_id, sponsor_sidecar_id, shape, provider,
	provider_vm_id, vm_gone, role, egress_mode, price_per_hour_nano_usd, bootstrap_sha256, approval_id, approval_use,
	effect_key, state, state_cause, state_time, create_time, last_seen_time, catalog_out, removed_time,
	state_sequence, try_count, chip_id, keeper_start`

// Reads one row, with nil for an absent row. A malformed row gives no authority to act.
func enclaveRecordQuery(ctx context.Context, db operator.DbQuerier, sql string, args ...any) (*EnclaveRecord, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	record := &EnclaveRecord{}
	var incarnation int64
	var provider, role, state, cause int16
	var vmId, chipId *string
	var egress string
	var bootstrapSha256, effectKey []byte
	var approvalId *sidecar.Id
	var approvalUse *int32
	var seenTime, removedTime *time.Time
	err = rows.Scan(&record.Ref.EnclaveId, &incarnation, &record.Ref.NetworkId, &record.SponsorSidecarId,
		&record.ShapeId, &provider, &vmId, &record.VmGone, &role, &egress, &record.PricePerHourNanoUsd,
		&bootstrapSha256, &approvalId, &approvalUse, &effectKey, &state, &cause, &record.StateTime,
		&record.CreatedTime, &seenTime, &record.CatalogOut, &removedTime, &record.stateSequence, &record.tryCount, &chipId, &record.KeeperStart)
	if err != nil {
		return nil, err
	}
	if chipId != nil {
		record.ChipId = *chipId
	}
	providerId, known := ComputeProviderIdOf(ComputeProviderCode(provider))
	if !known || providerId != ComputeProviderIdCathedral || incarnation <= 0 || len(bootstrapSha256) != sha256.Size {
		return nil, ErrEnclaveInvalid
	}
	record.Ref.Incarnation = uint64(incarnation)
	record.Provider = providerId
	record.Role = protocol.EnclaveRole(role)
	record.Egress = sidecar.EnclaveEgressMode(egress)
	record.State = protocol.EnclaveState(state)
	record.StateCause = EnclaveTransitionCause(cause)
	record.StateTime = record.StateTime.UTC()
	record.CreatedTime = record.CreatedTime.UTC()
	record.BootstrapSha256 = [sha256.Size]byte(bootstrapSha256)
	if vmId != nil {
		if _, err := computeCathedralRoomPath(*vmId); err != nil {
			return nil, ErrEnclaveInvalid
		}
		record.VmId = *vmId
	}
	if seenTime != nil {
		record.LastSeenTime = seenTime.UTC()
	}
	if removedTime != nil {
		record.RemovedTime = removedTime.UTC()
	}
	if approvalId != nil {
		if approvalUse == nil || len(effectKey) != sha256.Size {
			return nil, ErrEnclaveInvalid
		}
		record.Authorization = &EnclaveAuthorization{ApprovalId: *approvalId, Use: *approvalUse, EffectKey: [sha256.Size]byte(effectKey)}
	}
	return record, rows.Err()
}

// Whether a stop of this room by the device that asked for it says that its start failed: while that device verifies the
// room, and for a keeper's start until it runs, since no app offers a person to stop a room before that. Such a start is
// made again (§11.10), and its stop is no person's word. One that has failed by then stays as it is.
func (self *EnclaveRecord) stopFailsStart() bool {
	return self.State == enclaveAttesting ||
		self.KeeperStart && self.LastSeenTime.IsZero() &&
			(enclaveRequested <= self.State && self.State <= enclaveJoining || self.State == enclaveFailed)
}

// Reads the identified incarnation in its own network.
func (self *EnclaveStore) Read(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	if !ref.valid() {
		return nil, ErrEnclaveInvalid
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var record *EnclaveRecord
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		record, err = enclaveRecordQuery(ctx, conn, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
			WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err == nil && record == nil {
		err = ErrEnclaveNotFound
	}
	return record, err
}

// Reads the committed window for BAL in one statement snapshot of the incarnation and its journal.
// An absent or swept incarnation gives ErrEnclaveNotFound. An inconsistent journal gives ErrEnclaveInvalid.
func (self *EnclaveStore) ReadRunWindow(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRunWindow, error) {
	if !ref.valid() {
		return nil, ErrEnclaveInvalid
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var window *EnclaveRunWindow
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		window, err = enclaveRunWindowQuery(ctx, conn, ref)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return window, nil
}

// A state journal entry or its incarnation's head, in their shared database representation.
type enclaveRunWindowState struct {
	sequence int64
	state    int16
	cause    int16
	at       time.Time
}

// Replays the bounded state sequence. State times can tie, including when the clock steps back.
func enclaveRunWindowQuery(ctx context.Context, db operator.DbQuerier, ref EnclaveIncarnation) (*EnclaveRunWindow, error) {
	// An incarnation visits each lifecycle state at most once. The extra row lets the read refuse an
	// oversized journal rather than accepting its prefix.
	rows, err := db.Query(ctx, `
		SELECT enclave.sponsor_sidecar_id, enclave.shape, enclave.provider, enclave.create_time,
			enclave.price_per_hour_nano_usd, enclave.state_sequence, enclave.state, enclave.state_cause, enclave.state_time,
			COALESCE(event.state_sequence, 0), COALESCE(event.state, 0::smallint),
			COALESCE(event.cause, 0::smallint), COALESCE(event.state_time, enclave.create_time)
		FROM compute_enclave AS enclave
		LEFT JOIN LATERAL (
			SELECT state_sequence, state, cause, state_time FROM compute_enclave_event
			WHERE enclave_id = enclave.enclave_id AND incarnation = enclave.incarnation
			ORDER BY state_sequence LIMIT $4
		) AS event ON true
		WHERE enclave.enclave_id = $1 AND enclave.incarnation = $2 AND enclave.network_id = $3
		ORDER BY event.state_sequence
	`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, int(enclaveFailed)+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	window := &EnclaveRunWindow{Ref: ref}
	var provider int16
	var head, previous enclaveRunWindowState
	for rows.Next() {
		var event enclaveRunWindowState
		if err := rows.Scan(&window.SponsorSidecarId, &window.ShapeId, &provider, &window.CreatedTime,
			&window.PricePerHourNanoUsd, &head.sequence, &head.state, &head.cause, &head.at,
			&event.sequence, &event.state, &event.cause, &event.at); err != nil {
			return nil, err
		}
		state := protocol.EnclaveState(event.state)
		before := protocol.EnclaveState(previous.state)
		cause := EnclaveTransitionCause(event.cause)
		if event.sequence != previous.sequence+1 || head.sequence < event.sequence || event.at.IsZero() {
			return nil, ErrEnclaveInvalid
		}
		if previous.sequence == 0 {
			if state != enclaveRequested || cause != EnclaveCauseNone || !event.at.Equal(window.CreatedTime) {
				return nil, ErrEnclaveInvalid
			}
		} else if !enclaveTransitionAllowed(before, state, cause) || event.at.Before(previous.at) {
			return nil, ErrEnclaveInvalid
		}

		switch state {
		case enclaveRunning:
			window.RunningFrom = event.at.UTC()
		case enclaveFailed, enclaveStopped, enclaveDeleted:
			if !window.RunningFrom.IsZero() && window.RunningUntil.IsZero() {
				window.RunningUntil = event.at.UTC()
			}
		}
		previous = event
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if previous.sequence == 0 {
		return nil, ErrEnclaveNotFound
	}
	if head.sequence != previous.sequence || head.state != previous.state || head.cause != previous.cause ||
		!head.at.Equal(previous.at) {
		return nil, ErrEnclaveInvalid
	}
	window.Provider, _ = ComputeProviderIdOf(ComputeProviderCode(provider))
	if window.Provider != ComputeProviderIdCathedral || window.SponsorSidecarId == (sidecar.Id{}) ||
		window.ShapeId == "" || window.PricePerHourNanoUsd <= 0 {
		return nil, ErrEnclaveInvalid
	}
	window.CreatedTime = window.CreatedTime.UTC()
	window.State = protocol.EnclaveState(head.state)
	return window, nil
}

// Checks and records a requested incarnation under the network's transaction fence. An exact
// replay returns the existing row, including its original hold time.
func (self *EnclaveStore) accept(ctx context.Context, requested *EnclaveRecord, start bool, limits enclaveLaunchLimits) (*EnclaveRecord, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	ref := requested.Ref
	var record *EnclaveRecord
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		if err := model.ComputeFenceInTx(self.env, ctx, tx, ref.NetworkId); err != nil {
			return err
		}
		var existing *EnclaveRecord
		var err error
		if authorization := requested.Authorization; authorization != nil {
			existing, err = enclaveRecordQuery(ctx, tx, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
				WHERE network_id = $1 AND effect_key = $2`, ref.NetworkId, authorization.EffectKey[:])
		} else {
			existing, err = enclaveRecordQuery(ctx, tx, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
				WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3`,
				ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		}
		if err != nil {
			return err
		}
		if existing != nil {
			if !enclaveLaunchMatches(existing, requested) {
				return ErrEnclaveConflict
			}
			// A completed answer is only a read. A pending answer can still
			// acquire its first hold and dispatch a new room.
			if limits.keeperRestart && existing.State == enclaveRequested {
				if err := self.checkKeeperPredecessor(ctx, tx, ref); err != nil {
					return err
				}
			}
			record = existing
			return nil
		}

		if start {
			latest, err := enclaveRecordQuery(ctx, tx, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
				WHERE enclave_id = $1 AND network_id = $2 ORDER BY incarnation DESC LIMIT 1 FOR UPDATE`, ref.EnclaveId, ref.NetworkId)
			if err != nil {
				return err
			}
			if latest == nil {
				return ErrEnclaveNotFound
			}
			if err := enclaveCheckStart(requested, latest, limits.tryMaxCount); err != nil {
				if errors.Is(err, ErrEnclaveLimit) && limits.keeperRestart && requested.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
					// the approval's tries are used up, which ends the keeper's part as its own limit does
					return ErrEnclaveKeeperLimit
				}
				return err
			}
			// The device checked placement and standing authority before dispatch.
			// Compare the current cause again under the same fence as admission.
			if limits.keeperRestart {
				cause, err := self.checkKeeperEnd(ctx, tx, latest.Ref)
				if err != nil {
					return err
				}
				if requested.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
					if err := enclaveCheckIndexerKeeper(ctx, tx, ref, cause.Ref.Incarnation, requested.CreatedTime, limits); err != nil {
						return err
					}
				}
			}
		}
		if requested.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			if err := enclaveCheckOneIndexer(ctx, tx, ref); err != nil {
				return err
			}
		}
		if err := enclaveCheckLimits(ctx, tx, requested, limits); err != nil {
			return err
		}
		if err := enclaveCheckDevices(ctx, tx, requested, limits); err != nil {
			return err
		}
		provider, _ := ComputeProviderCodeOf(requested.Provider)
		var approvalId *sidecar.Id
		var approvalUse *int32
		var effectKey []byte
		if authorization := requested.Authorization; authorization != nil {
			approvalId, approvalUse, effectKey = &authorization.ApprovalId, &authorization.Use, authorization.EffectKey[:]
		}
		var chargeMemberId *sidecar.Id
		var catalogVersion, priceRead, chargeCost *int64
		if charge := requested.charge; charge != nil {
			chargeMemberId, catalogVersion, priceRead, chargeCost = &charge.MemberId, &charge.CatalogVersion, &charge.PriceRead, &charge.CostPerHourNanoUsd
		}
		requested.KeeperStart = limits.keeperRestart
		var chipId *string
		if requested.ChipId != "" {
			chipId = &requested.ChipId
		}
		inserted, err := tx.Exec(ctx, `
			INSERT INTO compute_enclave (enclave_id, incarnation, network_id, sponsor_sidecar_id, shape, provider,
				role, label, egress_mode, price_per_hour_nano_usd, bootstrap_sha256, approval_id, approval_use,
				effect_key, state, state_time, create_time, try_count, month_off,
				charge_member_id, charge_catalog_version, charge_price_read, charge_cost_per_hour_nano_usd, keeper_start, chip_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $17, coalesce($18::boolean, (
				SELECT month_off FROM compute_enclave WHERE enclave_id = $1 AND network_id = $3 ORDER BY incarnation DESC LIMIT 1
			), false), $19, $20, $21, $22, $23, $24)
			ON CONFLICT DO NOTHING
		`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, requested.SponsorSidecarId, requested.ShapeId,
			int16(provider), int16(requested.Role), string(sidecar.ComputeLabelNone), string(requested.Egress),
			requested.PricePerHourNanoUsd, requested.BootstrapSha256[:], approvalId, approvalUse, effectKey,
			int16(enclaveRequested), requested.CreatedTime, requested.tryCount, limits.monthOff,
			chargeMemberId, catalogVersion, priceRead, chargeCost, requested.KeeperStart, chipId)
		if err != nil {
			return err
		}
		if inserted.RowsAffected != 1 {
			return ErrEnclaveConflict
		}
		if limits.keeperRestart && requested.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			// with the row, so a start that nobody could be told of isn't made
			err := controller.ComputeIndexerRestartedInTx(self.env, ctx, tx, &controller.ComputeIndexerRestart{
				NetworkId: ref.NetworkId, EnclaveId: ref.EnclaveId, Incarnation: int64(ref.Incarnation),
				SidecarId: requested.SponsorSidecarId, Time: requested.CreatedTime,
			})
			if err != nil {
				return err
			}
		}
		if err := enclaveInsertEvent(ctx, tx, requested); err != nil {
			return err
		}
		record = requested
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return record, nil
}

// Compares the durable identity of a launch. A replay never replaces the originally authorized
// bootstrap, device, shape, price or approval.
func enclaveLaunchMatches(existing, requested *EnclaveRecord) bool {
	if existing.Ref != requested.Ref || existing.SponsorSidecarId != requested.SponsorSidecarId ||
		existing.ShapeId != requested.ShapeId || existing.Provider != requested.Provider ||
		existing.Role != requested.Role || existing.Egress != requested.Egress ||
		existing.PricePerHourNanoUsd != requested.PricePerHourNanoUsd ||
		existing.BootstrapSha256 != requested.BootstrapSha256 {
		return false
	}
	if requested.Authorization == nil {
		return existing.Authorization == nil
	}
	return existing.Authorization != nil && *existing.Authorization == *requested.Authorization
}

// Advances the first incarnation's fence while checking ownership of the current Redis lease. A delayed
// acquire cannot advance it after another replica has acquired the Redis key.
func (self *EnclaveStore) claimFence(ctx context.Context, lease *enclaveLease) error {
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	var fence int64
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		rows, err := tx.Query(ctx, `UPDATE compute_enclave SET lease_fence = lease_fence + 1
			WHERE enclave_id = $1 AND incarnation = 1 AND network_id = $2 AND removed_time IS NULL
			RETURNING lease_fence`, lease.ref.EnclaveId, lease.ref.NetworkId)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrEnclaveNotFound
		}
		if err := rows.Scan(&fence); err != nil {
			return err
		}
		if err := lease.check(ctx); err != nil {
			return err
		}
		return rows.Err()
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	if err == nil {
		lease.fence = fence
	}
	return err
}

// Reads the exact removed incarnation and its retained anchor together.
func (self *EnclaveStore) readRetainedFence(ctx context.Context, ref EnclaveIncarnation) (int64, error) {
	db, err := self.env.Db()
	if err != nil {
		return 0, err
	}
	var fence int64
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		fence, err = enclaveRetainedFenceQuery(ctx, conn, ref)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	return fence, err
}

func enclaveRetainedFenceQuery(ctx context.Context, db operator.DbQuerier, ref EnclaveIncarnation) (int64, error) {
	return enclaveFenceQuery(ctx, db, `
		SELECT anchor.lease_fence
		FROM compute_enclave AS target JOIN compute_enclave AS anchor
			ON anchor.enclave_id = target.enclave_id AND anchor.incarnation = 1
			AND anchor.network_id = target.network_id
		WHERE target.enclave_id = $1 AND target.incarnation = $2 AND target.network_id = $3
			AND target.removed_time IS NOT NULL AND anchor.removed_time IS NOT NULL
			AND NOT EXISTS (
				SELECT 1 FROM compute_enclave AS live
				WHERE live.enclave_id = target.enclave_id AND live.removed_time IS NULL
			)
	`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
}

// Claims a removed incarnation's verified closed window under the anchor lock. The caller
// uses the returned window after this transaction ends.
func (self *EnclaveStore) claimAccountingFence(ctx context.Context, lease *enclaveAccountingLease) (EnclaveRunWindow, error) {
	db, err := self.env.Db()
	if err != nil {
		return EnclaveRunWindow{}, err
	}
	ref := lease.ref
	var fence int64
	var window *EnclaveRunWindow
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		var err error
		fence, err = enclaveAdvanceRemovedFence(ctx, tx, ref)
		if err != nil {
			return err
		}
		if _, err := enclaveRetainedFenceQuery(ctx, tx, ref); err != nil {
			return err
		}
		window, err = enclaveRunWindowQuery(ctx, tx, ref)
		if err != nil {
			return err
		}
		switch window.State {
		case enclaveStopped, enclaveFailed, enclaveDeleted:
		default:
			return ErrEnclaveConflict
		}
		if window.RunningFrom.IsZero() || window.RunningUntil.IsZero() {
			return ErrEnclaveConflict
		}
		return lease.check(ctx)
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	if err != nil {
		return EnclaveRunWindow{}, err
	}
	lease.fence = fence
	return *window, nil
}

func enclaveAdvanceRemovedFence(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation) (int64, error) {
	return enclaveFenceQuery(ctx, tx, `
		UPDATE compute_enclave SET lease_fence = lease_fence + 1
		WHERE enclave_id = $1 AND incarnation = 1 AND network_id = $2 AND removed_time IS NOT NULL
		RETURNING lease_fence
	`, ref.EnclaveId, ref.NetworkId)
}

func enclaveFenceQuery(ctx context.Context, db operator.DbQuerier, sql string, args ...any) (int64, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, ErrEnclaveNotFound
	}
	var fence int64
	if err := rows.Scan(&fence); err != nil {
		return 0, err
	}
	rows.Close()
	return fence, rows.Err()
}

// Holds the fence row while the callback runs. The transaction cannot retry an external dispatch.
// The callback uses the supplied transaction for every write.
func (self *EnclaveStore) withRecord(ctx context.Context, lease *enclaveLease, run func(operator.DbTx, *EnclaveRecord) error) (*EnclaveRecord, error) {
	return self.withLockedRecord(ctx, lease, nil, run)
}

// A keeper can require immediate acquisition of the complete lock set
// before the ordinary fence and lease checks run in the same transaction.
func (self *EnclaveStore) withLockedRecord(ctx context.Context, lease *enclaveLease, lock func(operator.DbTx) error, run func(operator.DbTx, *EnclaveRecord) error) (*EnclaveRecord, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	ref := lease.ref
	var record *EnclaveRecord
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		if lock != nil {
			if err := lock(tx); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT lease_fence FROM compute_enclave
			WHERE enclave_id = $1 AND incarnation = 1 AND network_id = $2 FOR UPDATE`, ref.EnclaveId, ref.NetworkId)
		if err != nil {
			return err
		}
		var fence int64
		if rows.Next() {
			err = rows.Scan(&fence)
		}
		rows.Close()
		if err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if fence <= 0 || fence != lease.fence {
			return ErrEnclaveLease
		}
		record, err = enclaveRecordQuery(ctx, tx, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
			WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3 FOR UPDATE`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		if err != nil {
			return err
		}
		if record == nil {
			return ErrEnclaveNotFound
		}
		if err := lease.check(ctx); err != nil {
			return err
		}
		return run(tx, record)
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return record, nil
}

// Moves only a running row's time forward, under its row lock and without the enclave's lease. A row in another state,
// or one heard from later, stays as it is.
func (self *EnclaveStore) seen(ctx context.Context, ref EnclaveIncarnation, at time.Time) error {
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := tx.Exec(ctx, `UPDATE compute_enclave SET last_seen_time = $1
			WHERE enclave_id = $2 AND incarnation = $3 AND network_id = $4 AND state = $5
			AND (last_seen_time IS NULL OR last_seen_time < $1)`,
			at, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, int16(enclaveRunning))
		return err
	})
}

// Updates one fenced incarnation. A state change appends its event in the same transaction.
func (self *EnclaveStore) change(ctx context.Context, lease *enclaveLease, change func(*EnclaveRecord) error) (*EnclaveRecord, error) {
	return self.changeInTx(ctx, lease, func(_ operator.DbTx, row *EnclaveRecord) error {
		return change(row)
	})
}

// The operational deadline and the transition it causes share this transaction.
func (self *EnclaveStore) changeInTx(ctx context.Context, lease *enclaveLease, change func(operator.DbTx, *EnclaveRecord) error) (*EnclaveRecord, error) {
	return self.changeLockedInTx(ctx, lease, nil, change)
}

// Take any required policy lock before changing the leased lifecycle row.
func (self *EnclaveStore) changeLockedInTx(ctx context.Context, lease *enclaveLease, lock func(operator.DbTx) error, change func(operator.DbTx, *EnclaveRecord) error) (*EnclaveRecord, error) {
	return self.withLockedRecord(ctx, lease, lock, func(tx operator.DbTx, record *EnclaveRecord) error {
		before := *record
		if err := change(tx, record); err != nil {
			return err
		}
		if before == *record {
			return nil
		}
		ref := record.Ref
		var vmId *string
		if record.VmId != "" {
			vmId = &record.VmId
		}
		var seenTime *time.Time
		if !record.LastSeenTime.IsZero() {
			seenTime = &record.LastSeenTime
		}
		if before.State != record.State {
			if record.State == enclaveDeleting || record.State == enclaveDeleted {
				newer, err := tx.Query(ctx, `SELECT 1 FROM compute_enclave
					WHERE enclave_id = $1 AND network_id = $2 AND incarnation > $3 LIMIT 1`,
					ref.EnclaveId, ref.NetworkId, int64(ref.Incarnation))
				if err != nil {
					return err
				}
				hasNewer := newer.Next()
				newer.Close()
				if err := newer.Err(); err != nil {
					return err
				}
				if hasNewer {
					return ErrEnclaveConflict
				}
			}
			record.stateSequence++
			if err := enclaveInsertEvent(ctx, tx, record); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE compute_enclave SET provider_vm_id = $1, vm_gone = $2,
			state = $3, state_cause = $4, state_time = $5, state_sequence = $6, last_seen_time = $7, catalog_out = $8
			WHERE enclave_id = $9 AND incarnation = $10 AND network_id = $11`, vmId, record.VmGone, int16(record.State),
			int16(record.StateCause), record.StateTime, record.stateSequence, seenTime, record.CatalogOut,
			ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		if err != nil {
			return err
		}
		if before.RemovedTime.IsZero() && !record.RemovedTime.IsZero() {
			_, err = tx.Exec(ctx, `UPDATE compute_enclave SET removed_time = $1 WHERE enclave_id = $2 AND network_id = $3`,
				record.RemovedTime, ref.EnclaveId, ref.NetworkId)
		}
		return err
	})
}

type enclaveSweepCandidate struct {
	ref         EnclaveIncarnation
	removedTime time.Time
}

// Discovers one page of removed candidates in retention order in a read-only snapshot.
func (self *EnclaveStore) expiredIncarnations(ctx context.Context, before time.Time, limit int, after *enclaveSweepCandidate) ([]enclaveSweepCandidate, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	sql := `
		SELECT candidate.network_id, candidate.enclave_id, candidate.incarnation, candidate.removed_time
		FROM compute_enclave AS candidate JOIN compute_enclave AS anchor
			ON anchor.enclave_id = candidate.enclave_id AND anchor.incarnation = 1
			AND anchor.network_id = candidate.network_id
		WHERE candidate.removed_time <= $1 AND anchor.removed_time <= $1
		AND NOT EXISTS (
			SELECT 1 FROM compute_enclave AS live
			WHERE live.enclave_id = candidate.enclave_id AND live.removed_time IS NULL
		) AND (candidate.incarnation > 1 OR NOT EXISTS (
			SELECT 1 FROM compute_enclave AS other
			WHERE other.enclave_id = candidate.enclave_id AND other.incarnation > 1
		))
	`
	args := []any{before, limit}
	if after != nil {
		sql += ` AND (candidate.removed_time, candidate.enclave_id, candidate.incarnation) > ($3, $4, $5)`
		args = append(args, after.removedTime, after.ref.EnclaveId, int64(after.ref.Incarnation))
	}
	sql += ` ORDER BY candidate.removed_time, candidate.enclave_id, candidate.incarnation LIMIT $2`
	var candidates []enclaveSweepCandidate
	err = db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var candidate enclaveSweepCandidate
			var incarnation int64
			if err := rows.Scan(&candidate.ref.NetworkId, &candidate.ref.EnclaveId, &incarnation, &candidate.removedTime); err != nil {
				return err
			}
			candidate.ref.Incarnation = uint64(incarnation)
			if !candidate.ref.valid() || candidate.removedTime.IsZero() {
				return ErrEnclaveInvalid
			}
			candidates = append(candidates, candidate)
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return nil, err
	}
	return candidates, nil
}

// Rechecks the candidate and its anchor after acquiring the enclave's lease. Deleting a child
// leaves the anchor fence advanced. The anchor can be deleted once its last child is gone.
func (self *EnclaveStore) sweep(ctx context.Context, ref EnclaveIncarnation, lease *enclaveRedisLease, before time.Time) (bool, error) {
	db, err := self.env.Db()
	if err != nil {
		return false, err
	}
	var deleted bool
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := enclaveFenceQuery(ctx, tx, `
			SELECT lease_fence FROM compute_enclave
			WHERE enclave_id = $1 AND incarnation = 1 AND network_id = $2 AND removed_time <= $3
			FOR UPDATE SKIP LOCKED
		`, ref.EnclaveId, ref.NetworkId, before)
		if errors.Is(err, ErrEnclaveNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := lease.check(ctx); err != nil {
			return err
		}
		result, err := tx.Exec(ctx, `
			WITH expired AS (
				SELECT enclave_id, incarnation FROM compute_enclave AS candidate
				WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3 AND removed_time <= $4
				AND NOT EXISTS (
					SELECT 1 FROM compute_enclave AS live
					WHERE live.enclave_id = candidate.enclave_id AND live.removed_time IS NULL
				) AND (candidate.incarnation > 1 OR NOT EXISTS (
					SELECT 1 FROM compute_enclave AS other
					WHERE other.enclave_id = candidate.enclave_id AND other.incarnation > 1
				))
				FOR UPDATE SKIP LOCKED
			)
			DELETE FROM compute_enclave USING expired
			WHERE compute_enclave.enclave_id = expired.enclave_id AND compute_enclave.incarnation = expired.incarnation
		`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId, before)
		if err != nil || result.RowsAffected == 0 {
			return err
		}
		if ref.Incarnation > 1 {
			if _, err := enclaveAdvanceRemovedFence(ctx, tx, ref); err != nil {
				return err
			}
		}
		if err := lease.check(ctx); err != nil {
			return err
		}
		deleted = true
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	return deleted && err == nil, err
}

// Appends a committed transition using the incarnation's sequence under its fence.
func enclaveInsertEvent(ctx context.Context, tx operator.DbTx, record *EnclaveRecord) error {
	_, err := tx.Exec(ctx, `INSERT INTO compute_enclave_event
		(enclave_id, incarnation, state_sequence, state, cause, state_time)
		VALUES ($1, $2, $3, $4, $5, $6)`, record.Ref.EnclaveId, int64(record.Ref.Incarnation),
		record.stateSequence, int16(record.State), int16(record.StateCause), record.StateTime)
	return err
}

// The latest incarnation in one network. Use the primary so a read
// immediately following a stop or replacement sees its committed row.
func (self *EnclaveStore) latestEnclave(ctx context.Context, network, id sidecar.Id) (*EnclaveRecord, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var row *EnclaveRecord
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		row, err = enclaveRecordQuery(ctx, conn, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
 WHERE network_id=$1 AND enclave_id=$2 ORDER BY incarnation DESC LIMIT 1`, network, id)
		return err
	}, operator.DbRetryNone)
	if err == nil && row == nil {
		return nil, ErrEnclaveNotFound
	}
	return row, err
}

// Only the opaque ids cross this cursor. Authorization and current row
// retrieval occur after releasing the connection.
func (self *EnclaveStore) enclaveIds(ctx context.Context, network sidecar.Id) ([]sidecar.Id, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var ids []sidecar.Id
	err = db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `SELECT DISTINCT enclave_id FROM compute_enclave WHERE network_id=$1 ORDER BY enclave_id`, network)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id sidecar.Id
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, operator.DbRetryNone)
	return ids, err
}
