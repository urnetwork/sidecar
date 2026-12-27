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
	// See EnclaveOrchestratorSettings.
	indexerKeeperStartMaxCount int
	indexerKeeperStartWindow   time.Duration
	// The network's connected devices and when they were read, nil for no check.
	devices     *ComputeDeviceRoom
	devicesTime time.Time
}

// How many devices a network may connect and has connected now. Each of its enclaves is one of them (owner decision 1515).
type ComputeDeviceRoom struct {
	// Negative for no limit.
	Limit     int64
	Connected int64
	// A plan with more devices is sold to this network.
	Upgrade bool
}

// Reads a network's devices, leaving out the clients and sidecars in without. Nil where they aren't known.
type ComputeDeviceRoomRead func(ctx context.Context, networkId sidecar.Id, without []sidecar.Id) (*ComputeDeviceRoom, error)

// A start refused since the network has no place for one more device.
type EnclaveDeviceLimitError struct {
	Limit int64
	// The connected devices and the enclaves on their way to be one.
	Used    int64
	Upgrade bool
}

func (self *EnclaveDeviceLimitError) Error() string {
	return "the network's device limit is reached"
}

// The network's devices for the check in the start's transaction. Read before it, since the read takes a connection of its
// own. A count that can't be read refuses nobody.
func (self *EnclaveOrchestrator) devices(ctx context.Context, networkId sidecar.Id) (*ComputeDeviceRoom, time.Time) {
	readTime := self.clock.Now().UTC()
	if self.deviceRoom == nil {
		return nil, readTime
	}
	devices, err := self.deviceRoom(ctx, networkId, nil)
	if err != nil {
		return nil, readTime
	}
	return devices, readTime
}

// How long a client whose machine went away without a goodbye may still count as connected.
const enclaveDeviceLeaveTime = 6 * time.Minute

// Whether there is a place for the requested room beside the connected devices and the network's rooms that aren't one yet.
// A room that began to run after the read is counted by its row. A restart takes the place of the enclave's room before it,
// which may count as connected for a while after it is gone.
func enclaveCheckDevices(ctx context.Context, tx operator.DbTx, requested *EnclaveRecord, limits enclaveLaunchLimits) error {
	devices := limits.devices
	if devices == nil || devices.Limit < 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `
		SELECT
			(SELECT count(*) FROM compute_enclave
			 WHERE network_id = $1 AND enclave_id <> $2 AND (state BETWEEN $3 AND $4 OR state = $5 AND state_time >= $6)),
			EXISTS (SELECT 1 FROM compute_enclave AS enclave JOIN compute_enclave_event AS event USING (enclave_id, incarnation)
			 WHERE enclave.network_id = $1 AND enclave_id = $2 AND incarnation = $7 AND enclave.vm_gone
				AND enclave.state_time > $8 AND event.state IN ($4, $5))
	`, requested.Ref.NetworkId, requested.Ref.EnclaveId, int16(enclaveRequested), int16(enclaveJoining), int16(enclaveRunning),
		limits.devicesTime, int64(requested.Ref.Incarnation)-1, limits.devicesTime.Add(-enclaveDeviceLeaveTime))
	if err != nil {
		return err
	}
	defer rows.Close()
	var starting int64
	var leaving bool
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return ErrEnclaveInvalid
	}
	if err := rows.Scan(&starting, &leaving); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	connected := devices.Connected
	if leaving {
		connected = max(0, connected-1)
	}
	if used := connected + starting; devices.Limit <= used {
		return &EnclaveDeviceLimitError{Limit: devices.Limit, Used: used, Upgrade: devices.Upgrade}
	}
	return nil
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
