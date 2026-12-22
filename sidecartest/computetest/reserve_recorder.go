// computetest.ComputeReserveRecorder (INTEGRATION.md 10.8 item 17; TIER-9 to TIER-11, TIER-23 to TIER-29): every move of
// the credit the ledger sets aside, in the order it happened, on a test's own database. The product keeps one row a
// reserve, which says what it holds now; a case also has to say that nothing moved between two hours, that a renewal
// made one month and not two, and that a return happened once, which only the moves say.
//
//	Moves   each committed insert and update of compute_reserve, a change of its renewal alone among them, the row before
//	        and after, from a trigger on the table: it sees whoever writes, api's block, taskworker's jobs and the
//	        test's own calls alike
//	Draws   each booking's draw of an enclave's month beside the charge that drew it (controller's
//	        SetComputeReserveDrawRecorder), which is one a process: a test installs one recorder at a time. A booking
//	        calls it inside its transaction, so one that rolled back leaves a draw with no move
//	Arm     fails the next writes of compute_reserve, their transactions rolled back whole: a reserve and the balance it
//	        comes from move together or not at all. Acted counts them; the count outlives the rollback, since it is a
//	        sequence's
//
// Install it on a private test database alone: it adds two tables, a sequence and a trigger there.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

var (
	// A recorder with no Env, or a count it cannot arm.
	ErrComputeReserveRecorderArgs = errors.New("computetest: the reserve recorder cannot take that")
	// What the armed fault's message holds: a write of compute_reserve fails with it as a database error.
	ErrComputeReserveRecorderFault = errors.New("computetest reserve recorder fault")
)

// One committed write of compute_reserve.
type ComputeReserveMove struct {
	// Rising in the order the writes ran; writes of one transaction share TransactionId.
	MoveId        int64
	TransactionId int64
	Time          time.Time
	// The row before, nil where the write made it, and after.
	Before *model.ComputeReserve
	After  *model.ComputeReserve
}

// How the reserve's amount moved: what a new one set aside, a recompute's growth, or, negative, its shrinking.
func (self *ComputeReserveMove) AmountNanoUsd() int64 {
	if self.Before == nil {
		return self.After.AmountNanoUsd
	}
	return self.After.AmountNanoUsd - self.Before.AmountNanoUsd
}

// What charges drew in this write.
func (self *ComputeReserveMove) DrawnNanoUsd() int64 {
	if self.Before == nil {
		return self.After.DrawnNanoUsd
	}
	return self.After.DrawnNanoUsd - self.Before.DrawnNanoUsd
}

// What this write returned to the balance.
func (self *ComputeReserveMove) ReturnedNanoUsd() int64 {
	returned := func(reserve *model.ComputeReserve) int64 {
		if reserve == nil || reserve.ReturnedNanoUsd == nil {
			return 0
		}
		return *reserve.ReturnedNanoUsd
	}
	return returned(self.After) - returned(self.Before)
}

// Whether this write ended the reserve.
func (self *ComputeReserveMove) Ended() bool {
	return self.After.EndTime != nil && (self.Before == nil || self.Before.EndTime == nil)
}

// One booking's draw of an enclave's month.
type ComputeReserveDraw struct {
	ReserveId     operator.Id
	NetworkId     operator.Id
	EnclaveId     operator.Id
	ChargeId      operator.Id
	Kind          model.ComputeChargeKind
	AmountNanoUsd int64
}

// See the file header.
type ComputeReserveRecorder struct {
	env operator.Env

	stateLock sync.Mutex
	draws     []*ComputeReserveDraw
}

const computeReserveRecorderColumns = `reserve_id, kind, enclave_id, period_start, network_id, period_end, amount_nano_usd,
	target_nano_usd, held_bytes, drawn_nano_usd, returned_nano_usd, end_time, source, renew`

// Installed on env's database, which holds MG-C1, until Close.
func NewComputeReserveRecorder(env operator.Env, ctx context.Context) (*ComputeReserveRecorder, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: no Env", ErrComputeReserveRecorderArgs)
	}
	self := &ComputeReserveRecorder{env: env}
	err := self.exec(ctx,
		// the row's columns twice: as it was, all null for a new one, and as it is
		`CREATE TABLE computetest_reserve_move (
			move_id bigserial PRIMARY KEY,
			transaction_id bigint NOT NULL,
			move_time timestamptz NOT NULL,
			before compute_reserve,
			after compute_reserve NOT NULL
		)`,
		`CREATE TABLE computetest_reserve_fault (fault_count bigint NOT NULL, prior_count bigint NOT NULL)`,
		`INSERT INTO computetest_reserve_fault VALUES (0, 0)`,
		// a sequence, so a fault's count stands when its transaction rolls back
		`CREATE SEQUENCE computetest_reserve_fault_acted MINVALUE 0 START 0`,
		`SELECT setval('computetest_reserve_fault_acted', 0, true)`,
		`CREATE FUNCTION computetest_reserve_moved() RETURNS trigger LANGUAGE plpgsql AS $$
		DECLARE
			armed_count bigint;
		BEGIN
			SELECT fault_count INTO armed_count FROM computetest_reserve_fault;
			IF 0 < armed_count AND nextval('computetest_reserve_fault_acted') <= armed_count THEN
				RAISE EXCEPTION '`+ErrComputeReserveRecorderFault.Error()+`';
			END IF;
			INSERT INTO computetest_reserve_move (transaction_id, move_time, before, after)
			VALUES (txid_current(), now(), CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE OLD END, NEW);
			RETURN NEW;
		END
		$$`,
		`CREATE TRIGGER computetest_reserve_moved BEFORE INSERT OR UPDATE ON compute_reserve
		FOR EACH ROW EXECUTE FUNCTION computetest_reserve_moved()`,
	)
	if err != nil {
		return nil, err
	}
	controller.SetComputeReserveDrawRecorder(self.recordDraw)
	return self, nil
}

// Stops recording: what was recorded stays readable.
func (self *ComputeReserveRecorder) Close(ctx context.Context) error {
	controller.SetComputeReserveDrawRecorder(nil)
	return self.exec(ctx, `DROP TRIGGER computetest_reserve_moved ON compute_reserve`)
}

// Runs statements in one transaction.
func (self *ComputeReserveRecorder) exec(ctx context.Context, statements ...string) error {
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		for _, statement := range statements {
			if _, err := tx.Exec(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}, operator.DbReadWrite)
}

func (self *ComputeReserveRecorder) recordDraw(reserve *model.ComputeReserve, charge *model.ComputeCharge, drawNanoUsd int64) {
	draw := &ComputeReserveDraw{ReserveId: reserve.ReserveId, NetworkId: reserve.NetworkId, ChargeId: charge.ChargeId, Kind: charge.Kind, AmountNanoUsd: drawNanoUsd}
	if reserve.EnclaveId != nil {
		draw.EnclaveId = *reserve.EnclaveId
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.draws = append(self.draws, draw)
}

// The draws of networkId's months, oldest first, copies.
func (self *ComputeReserveRecorder) Draws(networkId operator.Id) []*ComputeReserveDraw {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	draws := []*ComputeReserveDraw{}
	for _, draw := range self.draws {
		if draw.NetworkId == networkId {
			copied := *draw
			draws = append(draws, &copied)
		}
	}
	return slices.Clip(draws)
}

// Fails the next count writes of compute_reserve; 0 fails none. Acted keeps counting from what acted before.
func (self *ComputeReserveRecorder) Arm(ctx context.Context, count int) error {
	if count < 0 {
		return fmt.Errorf("%w: %d writes", ErrComputeReserveRecorderArgs, count)
	}
	return self.exec(ctx,
		`UPDATE computetest_reserve_fault SET prior_count = prior_count + least(fault_count, (SELECT last_value FROM computetest_reserve_fault_acted))`,
		`SELECT setval('computetest_reserve_fault_acted', 0, true)`,
		fmt.Sprintf(`UPDATE computetest_reserve_fault SET fault_count = %d`, count),
	)
}

// How many writes the fault failed.
func (self *ComputeReserveRecorder) Acted(ctx context.Context) (int64, error) {
	acted := int64(0)
	err := self.query(ctx, `
		SELECT prior_count + least(fault_count, (SELECT last_value FROM computetest_reserve_fault_acted))
		FROM computetest_reserve_fault
	`, func(rows operator.DbRows) error {
		return rows.Scan(&acted)
	})
	return acted, err
}

// The moves of networkId's reserves of kind, oldest first.
func (self *ComputeReserveRecorder) Moves(ctx context.Context, networkId operator.Id, kind model.ComputeReserveKind) ([]*ComputeReserveMove, error) {
	moves := []*ComputeReserveMove{}
	read := func(side string, into func(moveId int64, transactionId int64, moveTime time.Time, reserve *model.ComputeReserve)) error {
		return self.query(ctx, `
			SELECT m.move_id, m.transaction_id, m.move_time, r.*
			FROM computetest_reserve_move m,
				LATERAL (SELECT `+computeReserveRecorderColumns+` FROM (SELECT (m.`+side+`).*) reserve_row) r
			WHERE (m.after).network_id = $1 AND (m.after).kind = $2 AND (m.`+side+`).reserve_id IS NOT NULL
			ORDER BY m.move_id
		`, func(rows operator.DbRows) error {
			var moveId, transactionId int64
			var moveTime time.Time
			var reserveKind, source int16
			reserve := &model.ComputeReserve{}
			err := rows.Scan(&moveId, &transactionId, &moveTime, &reserve.ReserveId, &reserveKind, &reserve.EnclaveId, &reserve.PeriodStart,
				&reserve.NetworkId, &reserve.PeriodEnd, &reserve.AmountNanoUsd, &reserve.TargetNanoUsd, &reserve.HeldBytes,
				&reserve.DrawnNanoUsd, &reserve.ReturnedNanoUsd, &reserve.EndTime, &source, &reserve.Renew)
			if err != nil {
				return err
			}
			reserve.Kind = model.ComputeReserveKind(reserveKind)
			reserve.Source = model.ComputeReserveSource(source)
			into(moveId, transactionId, moveTime.UTC(), reserve)
			return nil
		}, networkId, int16(kind))
	}
	err := read("after", func(moveId int64, transactionId int64, moveTime time.Time, reserve *model.ComputeReserve) {
		moves = append(moves, &ComputeReserveMove{MoveId: moveId, TransactionId: transactionId, Time: moveTime, After: reserve})
	})
	if err != nil {
		return nil, err
	}
	err = read("before", func(moveId int64, _ int64, _ time.Time, reserve *model.ComputeReserve) {
		// a write between the two reads is past the moves read
		if index := slices.IndexFunc(moves, func(move *ComputeReserveMove) bool { return move.MoveId == moveId }); 0 <= index {
			moves[index].Before = reserve
		}
	})
	return moves, err
}

func (self *ComputeReserveRecorder) query(ctx context.Context, sql string, read func(rows operator.DbRows) error, args ...any) error {
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	return db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := read(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}, operator.DbReadWrite, operator.DbRetryNone)
}
