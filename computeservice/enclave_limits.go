// The Cathedral broker's §11.13 limits, read in the transaction that accepts a new incarnation.
// The account's allowance is already computed by BAL. Historical caps use committed UTC dates.
package computeservice

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Carry the admission limits and restart policy into the launch transaction.
type enclaveLaunchLimits struct {
	keeperRestart bool
	tier          *sidecar.EnclaveTierLimit
	accountMax    int
	tryMaxCount   int
	// The signed start's choice of no month. Nil, a restart nobody signed, keeps the last incarnation's.
	monthOff *bool
}

// One of §11.13's limits, which a new incarnation would pass.
type enclaveLimitReachedError struct {
	// Which, one of sidecar's EnclaveLimitReason words.
	reason string
	// How long until the day it counts ends; zero for the enclaves at once, which end when one of them does.
	retryAfter time.Duration
}

// The limit alone, one of a closed set.
func (self *enclaveLimitReachedError) Error() string {
	return fmt.Sprintf("%v: %s", ErrEnclaveLimit, self.reason)
}

// Every one is ErrEnclaveLimit.
func (self *enclaveLimitReachedError) Unwrap() error {
	return ErrEnclaveLimit
}

// A start is an explicit request for the next incarnation of a stopped or failed enclave.
func enclaveCheckStart(requested *EnclaveRecord, latest *EnclaveRecord, tryMaxCount int) error {
	if requested.Ref.Incarnation != latest.Ref.Incarnation+1 || requested.Role != latest.Role ||
		!latest.RemovedTime.IsZero() || latest.State != enclaveStopped && latest.State != enclaveFailed ||
		!latest.VmGone {
		return ErrEnclaveConflict
	}
	if requested.Authorization != nil {
		return nil
	}
	if requested.ShapeId != latest.ShapeId || requested.Provider != latest.Provider || requested.Egress != latest.Egress ||
		latest.State == enclaveFailed && requested.PricePerHourNanoUsd != latest.PricePerHourNanoUsd {
		return ErrEnclaveInvalid
	}
	if latest.State == enclaveFailed {
		if tryMaxCount <= latest.tryCount {
			return ErrEnclaveLimit
		}
		requested.tryCount = latest.tryCount + 1
	}
	return nil
}

// The limit that one more incarnation would pass, an *enclaveLimitReachedError, or nil. A day's limit comes first:
// ending another enclave doesn't lift it.
func enclaveLimitReached(tier *sidecar.EnclaveTierLimit, activeMax, active, starts, failed int64, untilNextDay time.Duration) error {
	switch {
	case int64(tier.IncarnationMaxCountPerDay) <= starts:
		return &enclaveLimitReachedError{reason: sidecar.EnclaveLimitReasonStarts, retryAfter: untilNextDay}
	case int64(tier.FailedTryMaxCountPerDay) <= failed:
		return &enclaveLimitReachedError{reason: sidecar.EnclaveLimitReasonFailedStarts, retryAfter: untilNextDay}
	case activeMax <= active:
		return &enclaveLimitReachedError{reason: sidecar.EnclaveLimitReasonEnclaves}
	}
	return nil
}

// Reads the three limits against one network's serialized admission. A room awaiting removal
// still occupies its place until its provider confirms it is gone. A failed try is one that
// never ran, which URnetwork pays for: a room that ran and was lost later counts against no one.
func enclaveCheckLimits(ctx context.Context, tx operator.DbTx, requested *EnclaveRecord, limits enclaveLaunchLimits) error {
	day := model.ComputeUtcDay(requested.CreatedTime)
	until := day.AddDate(0, 0, 1)
	rows, err := tx.Query(ctx, `
		SELECT
			(SELECT count(*) FROM compute_enclave
			 WHERE network_id = $1 AND (
				state BETWEEN $2 AND $3 OR state IN ($4, $5)
				OR state = $6 AND NOT vm_gone
			 )),
			(SELECT count(*) FROM compute_enclave
			 WHERE enclave_id = $7 AND network_id = $1 AND create_time >= $8 AND create_time < $9),
			(SELECT count(*) FROM compute_enclave_event AS event JOIN compute_enclave AS enclave
			 USING (enclave_id, incarnation)
			 WHERE enclave.network_id = $1 AND event.state = $6 AND event.state_time >= $8 AND event.state_time < $9
				AND NOT EXISTS (
					SELECT 1 FROM compute_enclave_event AS ran
					WHERE ran.enclave_id = event.enclave_id AND ran.incarnation = event.incarnation AND ran.state = $3
				))
	`, requested.Ref.NetworkId, int16(enclaveRequested), int16(enclaveRunning), int16(enclaveStopping),
		int16(enclaveDeleting), int16(enclaveFailed), requested.Ref.EnclaveId, day, until)
	if err != nil {
		return err
	}
	defer rows.Close()
	var active, starts, failed int64
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return ErrEnclaveInvalid
	}
	if err := rows.Scan(&active, &starts, &failed); err != nil {
		return err
	}
	activeMax := limits.tier.EnclaveMaxCount
	if limits.accountMax > 0 {
		activeMax = min(activeMax, limits.accountMax)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return enclaveLimitReached(limits.tier, int64(activeMax), active, starts, failed, until.Sub(requested.CreatedTime))
}
