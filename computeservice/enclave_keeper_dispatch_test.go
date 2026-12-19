// Drive the real accepted-request replay with a controlled lock owner.
// This fixture uses the same wait point with or without an immediate
// acquisition attempt, so the failing inputs can run on both revisions.
package computeservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

type testKeeperDispatchDb struct {
	*testKeeperRestartDb
	active                         bool
	probes, waits                  int
	afterWait                      func()
	busyAgain                      bool
	afterLease                     func()
	walletRead                     bool
	paused                         bool
	unreadable, absent, lostCommit bool
	probeError                     error
}

// Keep all state transitions and the last stop read on the existing
// read-committed, non-retrying transaction.
func (self *testKeeperDispatchDb) Tx(ctx context.Context, action func(operator.DbTx) error, options ...operator.DbOption) error {
	if self.active || !slices.Equal(options, []operator.DbOption{operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone}) {
		self.t.Fatal("nested or retryable keeper transaction")
	}
	self.active = true
	defer func() { self.active = false }()
	if err := action(self); err != nil {
		return err
	}
	if self.lostCommit {
		return operator.ErrDbLockTimeout
	}
	return ctx.Err()
}

func (self *testKeeperDispatchDb) Standing(ctx context.Context) (bool, error) {
	if self.active {
		self.t.Fatal("opened a second stop reader in the transaction")
	}
	return self.paused, ctx.Err()
}

// Release the competing row only after its pending policy change is
// visible. The old blocking predecessor read also reaches this method.
func (self *testKeeperDispatchDb) wait() {
	if self.afterWait != nil {
		self.waits++
		self.afterWait()
		self.afterWait = nil
	}
}

func (self *testKeeperDispatchDb) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	if strings.HasPrefix(strings.TrimSpace(sql), "SELECT incarnation FROM compute_enclave") {
		if len(args) != 4 || args[0] != self.current.Ref.EnclaveId || args[1] != self.current.Ref.NetworkId ||
			args[2] != int64(self.prior.Ref.Incarnation) || args[3] != int64(self.current.Ref.Incarnation) ||
			!strings.Contains(sql, "ORDER BY incarnation FOR UPDATE") {
			self.t.Fatal("dispatch did not lock the exact lifecycle rows")
		}
		if strings.HasSuffix(sql, " NOWAIT") {
			self.probes++
			if self.afterWait != nil || self.busyAgain {
				return operator.DbResult{}, operator.ErrDbLockTimeout
			}
			if self.probeError != nil {
				return operator.DbResult{}, self.probeError
			}
		} else {
			self.wait()
		}
		if self.absent {
			return operator.DbResult{RowsAffected: 2}, nil
		}
	}
	return self.testKeeperRestartDb.Exec(ctx, sql, args...)
}

func (self *testKeeperDispatchDb) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	if self.current.State == enclaveCreating {
		if strings.HasPrefix(sql, "SELECT "+enclaveRecordColumns) && args[1] == int64(self.prior.Ref.Incarnation) && strings.Contains(sql, "FOR UPDATE") {
			self.wait()
		}
		if strings.Contains(sql, "SELECT balance_stop_time") {
			self.walletRead = true
		}
	}
	if strings.HasPrefix(sql, "SELECT revision FROM compute_chain_stop WHERE singleton") {
		if !self.active || !self.walletRead {
			self.t.Fatal("payment check was not last")
		}
		if self.unreadable {
			return nil, operator.ErrDbLockTimeout
		}
		if self.paused {
			return &testEnclaveFenceRows{pending: true, fence: 1}, nil
		}
	}
	return self.testKeeperRestartDb.Query(ctx, sql, args...)
}

// A primary stop can commit while Redis is answering the final lease
// check. The lease itself remains held and current.
type testKeeperDispatchRedis struct {
	sidecar.Redis
	db *testKeeperDispatchDb
}

func (self *testKeeperDispatchRedis) CompareAndSet(ctx context.Context, key string, old, next []byte, ttl time.Duration) (bool, error) {
	held, err := self.Redis.CompareAndSet(ctx, key, old, next, ttl)
	if held && self.db.walletRead && self.db.afterLease != nil {
		self.db.afterLease()
		self.db.afterLease = nil
	}
	return held, err
}

// The competing owner releases its row only after completing the change.
// Channel handoff makes both the old blocking read and the new bounded
// wait reproducible without relying on scheduling or sleeping.
func keeperDispatchOwner(ctx context.Context, change func()) func() {
	entered := make(chan struct{})
	release := make(chan struct{})
	go func() {
		defer close(release)
		select {
		case <-entered:
			change()
		case <-ctx.Done():
		}
	}()
	return func() { close(entered); <-release }
}

func TestEnclaveKeeperDispatchAfterWait(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		wantErr                          error
		probes, waits, creates, releases int
	}{
		{"pause during lock", ErrEnclavePaused, 1, 1, 0, 1},
		{"installation lost", ErrEnclaveProvider, 1, 1, 0, 1},
		{"pause during lease", ErrEnclavePaused, 1, 0, 0, 1},
		{"unreadable stop", ErrEnclavePaused, 1, 0, 0, 1},
		{"granted retry", nil, 2, 1, 1, 0},
		{"second busy", ErrEnclaveProvider, 2, 1, 0, 1},
		{"missing predecessor", ErrEnclaveProvider, 1, 0, 0, 1},
		{"database failure", ErrEnclaveProvider, 1, 0, 0, 1},
		{"lost reply to commit", operator.ErrDbLockTimeout, 1, 0, 1, 0},
		{"cancellation", context.Canceled, 1, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rooms, base, provider, holds, request := pendingKeeperReplay(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			db := &testKeeperDispatchDb{testKeeperRestartDb: base}
			rooms.store.(*EnclaveStore).env = &testEnclaveWindowEnv{db: db}
			rooms.redis = &testKeeperDispatchRedis{Redis: rooms.redis, db: db}
			rooms.chainStop = db
			switch tc.name {
			case "pause during lock":
				db.afterWait = func() { db.paused = true }
			case "installation lost":
				db.afterWait = func() { rooms.installation = &enclaveBrokerInstallation{} }
			case "pause during lease":
				db.afterLease = func() { db.paused = true }
			case "unreadable stop":
				db.unreadable = true
			case "granted retry":
				db.afterWait = func() {}
			case "second busy":
				db.afterWait = func() { db.busyAgain = true }
			case "missing predecessor":
				db.absent = true
			case "database failure":
				db.probeError = errors.New("synthetic database read failure")
			case "lost reply to commit":
				provider.onCreate = func() { db.lostCommit = true }
			case "cancellation":
				db.afterWait = cancel
			default:
				t.Fatal("unconfigured case")
			}
			if db.afterWait != nil {
				db.afterWait = keeperDispatchOwner(ctx, db.afterWait)
			}
			if db.afterLease != nil {
				db.afterLease = keeperDispatchOwner(ctx, db.afterLease)
			}
			row, err := rooms.Start(ctx, request)
			if !errors.Is(err, tc.wantErr) || provider.createCount != tc.creates || holds.holds != 1 || holds.releases != tc.releases {
				t.Fatalf("dispatch result %v, %d creates, %d holds, %d releases", err, provider.createCount, holds.holds, holds.releases)
			}
			if db.probes != tc.probes || db.waits != tc.waits || db.afterWait != nil || db.afterLease != nil {
				t.Fatalf("unexpected lock attempts %d and waits %d", db.probes, db.waits)
			}
			if tc.releases > 0 && (row == nil || !row.VmGone || row.StateCause != EnclaveCauseProvisioningRefused) {
				t.Fatal("the unissued claim was not closed")
			}
		})
	}
}
