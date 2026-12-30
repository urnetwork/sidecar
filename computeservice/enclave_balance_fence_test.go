// A keeper restart can be accepted before its broker obtains the lease.
// Exercise the store's real accept, replay, claim, hold and dispatch code
// with just the rows, clock, lease service and provider in memory.
package computeservice

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// Model the predecessor, wallet and lease fence in a single transaction.
type testKeeperRestartDb struct {
	operator.DbTx
	t              *testing.T
	prior, current EnclaveRecord
	// The incarnation before prior, nil for none that says anything.
	cause                           *EnclaveRecord
	eligible                        bool
	deadline                        *time.Time
	account                         model.ComputeAccountState
	funds                           int64
	fence                           int64
	revokeOnClaim, revokeOnCreating bool
	inserts                         int
}

// Fail a read that bypasses the keeper's transaction.
func (self *testKeeperRestartDb) Db(context.Context, func(operator.DbConn) error, ...operator.DbOption) error {
	self.t.Fatal("a keeper read escaped the transaction")
	return ErrEnclaveInvalid
}

// Expose the same simulated state throughout a write.
func (self *testKeeperRestartDb) Tx(_ context.Context, write func(operator.DbTx) error, _ ...operator.DbOption) error {
	return write(self)
}

// Pair a single result row with the requested projection.
type testKeeperRestartRow struct {
	testEnclaveFenceRows
	scan func([]any)
}

// Copy the selected values into the caller's destinations.
func (self *testKeeperRestartRow) Scan(dest ...any) error {
	self.scan(dest)
	return nil
}

// Copies r into the columns of enclaveRecordColumns.
func testKeeperRecordScan(r *EnclaveRecord) func([]any) {
	return func(d []any) {
		*d[0].(*sidecar.Id), *d[1].(*int64), *d[2].(*sidecar.Id) = r.Ref.EnclaveId, int64(r.Ref.Incarnation), r.Ref.NetworkId
		*d[3].(*sidecar.Id), *d[4].(*string), *d[5].(*int16) = r.SponsorSidecarId, r.ShapeId, int16(ComputeProviderCodeCathedral)
		*d[7].(*bool), *d[8].(*int16), *d[9].(*string) = r.VmGone, int16(r.Role), string(r.Egress)
		*d[10].(*int64), *d[11].(*[]byte) = r.PricePerHourNanoUsd, r.BootstrapSha256[:]
		*d[15].(*int16), *d[16].(*int16) = int16(r.State), int16(r.StateCause)
		*d[17].(*time.Time), *d[18].(*time.Time) = r.StateTime, r.CreatedTime
		*d[22].(*int64), *d[23].(*int) = r.stateSequence, 1
		*d[25].(*bool) = r.KeeperStart
	}
}

// Supply the lifecycle and wallet reads and model revocation at lease claim.
func (self *testKeeperRestartDb) Query(_ context.Context, sql string, args ...any) (operator.DbRows, error) {
	sql = strings.TrimSpace(sql)
	row := func(scan func([]any)) operator.DbRows {
		return &testKeeperRestartRow{testEnclaveFenceRows: testEnclaveFenceRows{pending: true}, scan: scan}
	}
	switch {
	case strings.HasPrefix(sql, "SELECT revision FROM compute_chain_stop WHERE singleton"):
		return &testEnclaveFenceRows{pending: true}, nil
	case strings.HasPrefix(sql, "UPDATE compute_enclave SET lease_fence"):
		self.fence++
		if self.revokeOnClaim {
			self.eligible = false
		}
		return &testEnclaveFenceRows{pending: true, fence: self.fence}, nil
	case strings.HasPrefix(sql, "SELECT lease_fence"):
		return &testEnclaveFenceRows{pending: true, fence: self.fence}, nil
	case strings.HasPrefix(sql, "SELECT "+enclaveRecordColumns):
		previous, end := strings.Contains(sql, "ORDER BY incarnation DESC"), strings.Contains(sql, "incarnation <= $2")
		if end {
			// what enclaveKeeperCause finds: past prior where prior is a keeper's start that failed before it ran
			if args[0] != self.prior.Ref.EnclaveId || args[1] != int64(self.prior.Ref.Incarnation) || args[2] != self.prior.Ref.NetworkId {
				self.t.Fatal("the cause was looked for elsewhere")
			}
			if p := self.prior; p.KeeperStart && p.State == enclaveFailed && p.StateCause != EnclaveCauseProviderLost && p.VmGone && p.RemovedTime.IsZero() {
				if self.cause == nil {
					return &testEnclaveFenceRows{}, nil
				}
				return row(testKeeperRecordScan(self.cause)), nil
			}
			return row(testKeeperRecordScan(&self.prior)), nil
		}
		if !previous {
			if len(args) != 3 || args[0] != self.prior.Ref.EnclaveId || args[2] != self.prior.Ref.NetworkId {
				self.t.Fatal("incarnation query lost its scope")
			}
			previous = args[1] == int64(self.prior.Ref.Incarnation)
			if !previous && args[1] != int64(self.current.Ref.Incarnation) {
				self.t.Fatal("unexpected incarnation")
			}
		}
		r := self.current
		if previous {
			if !strings.Contains(sql, "FOR UPDATE") {
				self.t.Fatal("unlocked predecessor")
			}
			r = self.prior
		} else if self.inserts == 0 {
			return &testEnclaveFenceRows{}, nil
		}
		return row(testKeeperRecordScan(&r)), nil
	case strings.HasPrefix(sql, "SELECT balance_stop_time"):
		stopped := self.prior.Ref
		if self.cause != nil {
			stopped = self.cause.Ref
		}
		if args[0] != stopped.EnclaveId || args[1] != int64(stopped.Incarnation) || args[2] != stopped.NetworkId {
			self.t.Fatal("read eligibility for the wrong incarnation")
		}
		return row(func(d []any) { *d[0].(**time.Time), *d[1].(*bool) = self.deadline, self.eligible }), nil
	case strings.Contains(sql, "FROM compute_account WHERE"):
		return row(func(d []any) {
			*d[0].(*sidecar.Id), *d[1].(*int64), *d[2].(*int16) = self.prior.Ref.NetworkId, self.funds, int16(self.account)
		}), nil
	case strings.Contains(sql, "FROM compute_reserve"), strings.Contains(sql, "FROM compute_op"):
		return &testEnclaveFenceRows{}, nil
	case strings.Contains(sql, "SELECT count(*) FROM compute_enclave"):
		return row(func([]any) {}), nil
	default:
		self.t.Fatal("unexpected keeper query", sql)
		return nil, ErrEnclaveInvalid
	}
}

// Apply the state transitions that can invalidate a pending restart.
func (self *testKeeperRestartDb) Exec(_ context.Context, sql string, args ...any) (operator.DbResult, error) {
	sql = strings.TrimSpace(sql)
	switch {
	case strings.HasPrefix(sql, "SELECT pg_advisory_xact_lock"), strings.HasPrefix(sql, "INSERT INTO compute_enclave_event"):
	case strings.HasPrefix(sql, "SELECT incarnation FROM compute_enclave"):
		// Incarnations 1, 2, and 3.
		return operator.DbResult{RowsAffected: 3}, nil
	case strings.HasPrefix(sql, "INSERT INTO compute_enclave ("):
		self.inserts++
		// nobody signs a keeper's restart, so it keeps the month's choice as the last incarnation has it
		if off, ok := args[17].(*bool); !ok || off != nil {
			self.t.Fatal("a keeper's restart chose the month")
		}
		self.current.StateTime, self.current.CreatedTime = args[15].(time.Time), args[15].(time.Time)
	case strings.HasPrefix(sql, "UPDATE compute_enclave SET provider_vm_id"):
		self.current.VmGone = args[1].(bool)
		self.current.State = protocol.EnclaveState(args[2].(int16))
		self.current.StateCause = EnclaveTransitionCause(args[3].(int16))
		self.current.stateSequence = args[5].(int64)
		if self.revokeOnCreating && self.current.State == enclaveCreating {
			self.eligible = false
		}
	default:
		self.t.Fatal("unexpected keeper write", sql)
	}
	return operator.DbResult{RowsAffected: 1}, nil
}

// Leave one real accepted start awaiting lease acquisition.
func pendingKeeperReplay(t *testing.T) (*EnclaveOrchestrator, *testKeeperRestartDb, *testEnclaveLifecycleProvider, *testEnclaveFirstHold, *EnclaveLaunchRequest) {
	t.Helper()
	rooms, _, provider, holds, clock, request := newTestEnclaveLifecycle(t)
	ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: request.Spec.EnclaveId, Incarnation: 3}
	request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, rooms.settings.Enclave.Formats)
	request.Authorization, request.ApprovedAction, request.ReserveMonth = nil, nil, nil
	request.Egress, request.Kept = sidecar.EnclaveEgressAuto, true
	cut := clock.Now().Add(-time.Minute)
	db := &testKeeperRestartDb{t: t, eligible: true, deadline: &cut, account: model.ComputeAccountStateActive, funds: request.PricePerHourNanoUsd}
	db.current = EnclaveRecord{Ref: ref, SponsorSidecarId: request.SidecarId, ShapeId: request.Shape.ShapeId, Role: request.Role,
		Provider: ComputeProviderIdCathedral, PricePerHourNanoUsd: request.PricePerHourNanoUsd, Egress: request.Egress,
		State: enclaveRequested, stateSequence: 1, BootstrapSha256: sidecar.EnclaveBootstrapSha256(request.Spec.Bootstrap)}
	db.prior = db.current
	db.prior.Ref.Incarnation--
	db.prior.State, db.prior.VmGone = enclaveStopped, true
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: db})
	store.balanceSettings = model.DefaultComputeLedgerSettings()
	rooms.store = store
	offer := &EnclaveBrokerOffer{Kept: true, KeeperMachineAllowed: true, SuspensionRecovered: true, Egress: request.Egress, PricePerHourNanoUsd: request.PricePerHourNanoUsd}
	effect, err := sidecar.EnclaveStartEffectKey(sidecar.EnclaveStartKeeper, request.Spec.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	check := EnclaveBrokerCheck{Route: ComputeRouteEnclaveStart, Current: &db.prior, EffectKey: effect,
		Launch: &protocol.EnclaveCreateRequest{StartAuthority: sidecar.EnclaveStartKeeper, Role: request.Role, Shape: request.Spec.ShapeId, Bootstrap: request.Spec.Bootstrap}}
	offer.KeeperMachineAllowed = false
	if enclaveAuthorizeLaunch(nil, check, offer, request) {
		t.Fatal("missing placement accepted")
	}
	offer.KeeperMachineAllowed = true
	if !enclaveAuthorizeLaunch(nil, check, offer, request) || !request.keeperRestart {
		t.Fatal("missing keeper authority")
	}
	leaseKey := ComputeEnclaveRedisKey(ref.EnclaveId) + ":lease"
	if err := rooms.redis.Set(t.Context(), leaseKey, []byte("other-broker"), rooms.settings.LeaseLifetime); err != nil {
		t.Fatal(err)
	}
	if _, err := rooms.Start(t.Context(), request); !errors.Is(err, ErrEnclaveLease) || db.inserts != 1 || holds.holds != 0 || provider.createCount != 0 {
		t.Fatalf("first acceptance did not leave one pending request: %v", err)
	}
	clock.Advance(rooms.settings.LeaseLifetime)
	return rooms, db, provider, holds, request
}

// Describe the funding change and the exact provider and reservation effects.
type testKeeperReplayCase struct {
	name                     string
	change                   func(*testKeeperRestartDb)
	wantErr                  error
	holds, releases, creates int
}

// A funded predecessor permits one reservation and one create on replay.
func TestEnclaveKeeperReplayFences(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "still funded",
		change:  nil,
		wantErr: nil,
		holds:   1, releases: 0, creates: 1,
	})
}

// Respect a deliberate stop even if the room still has funds.
func TestEnclaveKeeperReplayFencesManualStop(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "manual stop",
		change:  func(db *testKeeperRestartDb) { db.eligible = false },
		wantErr: ErrEnclaveConflict,
		holds:   0, releases: 0, creates: 0,
	})
}

// A wallet restart requires a recorded funding deadline.
func TestEnclaveKeeperReplayFencesNoCutoff(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "no cutoff",
		change:  func(db *testKeeperRestartDb) { db.deadline = nil; db.eligible = false },
		wantErr: ErrEnclaveConflict,
		holds:   0, releases: 0, creates: 0,
	})
}

// Do not replace a room until deletion has been confirmed.
func TestEnclaveKeeperReplayFencesUnconfirmedDelete(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "unconfirmed delete",
		change:  func(db *testKeeperRestartDb) { db.prior.VmGone = false },
		wantErr: ErrEnclaveConflict,
		holds:   0, releases: 0, creates: 0,
	})
}

// A room still stopping cannot authorize a replacement.
func TestEnclaveKeeperReplayFencesNotStopped(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "not stopped",
		change:  func(db *testKeeperRestartDb) { db.prior.State = enclaveStopping },
		wantErr: ErrEnclaveConflict,
		holds:   0, releases: 0, creates: 0,
	})
}

// Require available funds before placing another hold.
func TestEnclaveKeeperReplayFencesUnfunded(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "unfunded",
		change:  func(db *testKeeperRestartDb) { db.funds = 0 },
		wantErr: ErrEnclaveConflict,
		holds:   0, releases: 0, creates: 0,
	})
}

// Account suspension blocks a new reservation.
func TestEnclaveKeeperReplayFencesSuspended(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "suspended",
		change:  func(db *testKeeperRestartDb) { db.account = model.ComputeAccountStateSuspended },
		wantErr: ErrEnclaveConflict,
		holds:   0, releases: 0, creates: 0,
	})
}

// Close an accepted request if the lease claim loses restart authority.
func TestEnclaveKeeperReplayFencesAfterAcceptance(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "after acceptance",
		change:  func(db *testKeeperRestartDb) { db.revokeOnClaim = true },
		wantErr: ErrEnclaveProvider,
		holds:   0, releases: 1, creates: 0,
	})
}

// Release the hold when eligibility changes before creation.
func TestEnclaveKeeperReplayFencesAfterHold(t *testing.T) {
	checkKeeperReplay(t, testKeeperReplayCase{
		name:    "after hold",
		change:  func(db *testKeeperRestartDb) { db.revokeOnCreating = true },
		wantErr: ErrEnclaveProvider,
		holds:   1, releases: 1, creates: 0,
	})
}

// A replay may create a room only while its predecessor and funding still qualify.
func checkKeeperReplay(t *testing.T, tc testKeeperReplayCase) {
	t.Helper()
	t.Log(tc.name)
	rooms, db, provider, holds, request := pendingKeeperReplay(t)
	if tc.change != nil {
		tc.change(db)
	}
	record, err := rooms.Start(t.Context(), request)
	if !errors.Is(err, tc.wantErr) || db.inserts != 1 || holds.holds != tc.holds || holds.releases != tc.releases || provider.createCount != tc.creates {
		t.Fatalf("replay: err %v inserts %d holds %d releases %d creates %d", err, db.inserts, holds.holds, holds.releases, provider.createCount)
	}
	if tc.releases != 0 && (record == nil || !record.VmGone || record.State != enclaveFailed || record.StateCause != EnclaveCauseProvisioningRefused) {
		t.Fatal("revoked dispatch did not close its claim")
	}
}

// A lost provider has an independent restart policy. A refusal or a
// missing confirmation cannot use it to bypass a deliberate stop.
func TestEnclaveKeeperRequiresConfirmedLoss(t *testing.T) {
	store := &EnclaveStore{}
	prior := &EnclaveRecord{State: enclaveFailed, StateCause: EnclaveCauseProviderLost, VmGone: true}
	if err := store.checkKeeperCause(t.Context(), nil, prior); err != nil {
		t.Fatal("confirmed provider loss was confused with a wallet stop")
	}
	for _, row := range []*EnclaveRecord{
		nil,
		{State: enclaveFailed, StateCause: EnclaveCauseProviderLost},
		{State: enclaveFailed, StateCause: EnclaveCauseProvisioningRefused, VmGone: true},
		{State: enclaveFailed, StateCause: EnclaveCauseProviderLost, VmGone: true, RemovedTime: time.Now()},
	} {
		if err := store.checkKeeperCause(t.Context(), nil, row); !errors.Is(err, ErrEnclaveConflict) {
			t.Fatal("invalid predecessor could authorize dispatch")
		}
	}
}

// §11.10: a keeper's start that failed is made again on what it was made for, which has to stand still. A start that a
// person made, or one whose room is not gone, is never passed over.
func TestEnclaveKeeperStartsAgainOnItsFailedStartsCause(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(db *testKeeperRestartDb)
		starts bool
	}{
		{name: "after a loss", starts: true, change: func(db *testKeeperRestartDb) {
			db.cause.State, db.cause.StateCause = enclaveFailed, EnclaveCauseProviderLost
		}},
		{name: "after a balance's stop", starts: true, change: func(*testKeeperRestartDb) {}},
		{name: "after a balance's stop, unfunded", change: func(db *testKeeperRestartDb) { db.funds = 0 }},
		{name: "after a person's stop since", change: func(db *testKeeperRestartDb) { db.eligible = false }},
		{name: "after a person's failed start", change: func(db *testKeeperRestartDb) { db.prior.KeeperStart = false }},
		{name: "while its room is not gone", change: func(db *testKeeperRestartDb) { db.prior.VmGone = false }},
		{name: "once it is removed", change: func(db *testKeeperRestartDb) { db.prior.RemovedTime = db.prior.CreatedTime.Add(time.Second) }},
		{name: "with nothing before it", change: func(db *testKeeperRestartDb) { db.cause = nil }},
	} {
		rooms, db, provider, _, request := pendingKeeperReplay(t)
		cause := db.prior
		cause.Ref.Incarnation--
		db.cause = &cause
		db.prior.State, db.prior.StateCause, db.prior.KeeperStart = enclaveFailed, EnclaveCauseProvisioningRefused, true
		test.change(db)
		_, err := rooms.Start(t.Context(), request)
		if (err == nil) != test.starts || err != nil && !errors.Is(err, ErrEnclaveConflict) || (provider.createCount == 1) != test.starts {
			t.Errorf("%s: %d rooms, %v", test.name, provider.createCount, err)
		}
	}
}

// The route's own check of the same: an offer that says what the failed start rests on lets the keeper follow it.
func TestEnclaveKeeperMayFollow(t *testing.T) {
	for _, test := range []struct {
		state   protocol.EnclaveState
		cause   EnclaveTransitionCause
		lost    bool
		funded  bool
		present bool
		follows bool
	}{
		{state: enclaveFailed, cause: EnclaveCauseProviderLost, follows: true},
		{state: enclaveFailed, cause: EnclaveCauseTimeout},
		{state: enclaveFailed, cause: EnclaveCauseTimeout, lost: true, follows: true},
		{state: enclaveFailed, cause: EnclaveCauseProvisioningRefused, funded: true, follows: true},
		{state: enclaveFailed, cause: EnclaveCauseTimeout, lost: true, present: true},
		{state: enclaveStopped, funded: true, follows: true},
		{state: enclaveStopped, lost: true},
		{state: enclaveRunning, lost: true, funded: true},
	} {
		prev := &EnclaveRecord{State: test.state, StateCause: test.cause, VmGone: !test.present}
		if follows := enclaveKeeperMayFollow(prev, &EnclaveBrokerOffer{LossConfirmed: test.lost, SuspensionRecovered: test.funded}); follows != test.follows {
			t.Errorf("%+v: %t", test, follows)
		}
	}
}
