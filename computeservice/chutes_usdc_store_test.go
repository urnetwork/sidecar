// Drives the account's store through the synthetic inference route and exercises settlement's billing lookup
// with scripted database rows. No database connection or provider is needed.

package computeservice

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One expected statement in a transaction. A query answers one row or none. An exec reports its affected rows.
type testChutesUsdcStatement struct {
	sqlFragment  string
	args         []any
	row          []any
	rowsAffected int64
	err          error
}

// The source of the fixture's database.
type testChutesUsdcEnv struct {
	operator.Env
	db operator.Db
}

// Grants only the scripted database.
func (self *testChutesUsdcEnv) Db() (operator.Db, error) {
	return self.db, nil
}

// A database that gives the store only the supplied transactions.
type testChutesUsdcDb struct {
	t            *testing.T
	transactions [][]testChutesUsdcStatement
}

// Refuses any use of a connection outside a transaction.
func (self *testChutesUsdcDb) Db(ctx context.Context, run func(operator.DbConn) error, options ...operator.DbOption) error {
	self.t.Fatal("the store opened a connection outside a transaction")
	return nil
}

// Runs the next transaction and checks that the store consumed its expected statements.
func (self *testChutesUsdcDb) Tx(ctx context.Context, run func(operator.DbTx) error, options ...operator.DbOption) error {
	self.t.Helper()
	if len(self.transactions) == 0 {
		self.t.Fatal("unexpected store transaction")
	}
	// A lock waiter is due the last committed exposure.
	if len(options) != 1 || options[0] != operator.DbIsolationReadCommitted {
		self.t.Fatalf("store transaction options: %v", options)
	}
	tx := &testChutesUsdcTx{t: self.t, statements: self.transactions[0]}
	self.transactions = self.transactions[1:]
	err := run(tx)
	if len(tx.statements) != 0 {
		self.t.Errorf("store did not run %q", tx.statements[0].sqlFragment)
	}
	return err
}

// The fixture tests the order and values of the store's reads and writes within one transaction.
type testChutesUsdcTx struct {
	operator.DbTx
	t          *testing.T
	statements []testChutesUsdcStatement
}

// Checks the next expected statement before answering it.
func (self *testChutesUsdcTx) next(sql string, args []any) testChutesUsdcStatement {
	self.t.Helper()
	if len(self.statements) == 0 {
		self.t.Fatalf("unexpected statement %s", sql)
	}
	statement := self.statements[0]
	self.statements = self.statements[1:]
	if !strings.Contains(sql, statement.sqlFragment) || !reflect.DeepEqual(args, statement.args) {
		self.t.Fatalf("statement %s %v does not match %q %v", sql, args, statement.sqlFragment, statement.args)
	}
	return statement
}

// Answers the next scripted row or query failure.
func (self *testChutesUsdcTx) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	statement := self.next(sql, args)
	return &testChutesUsdcRows{row: statement.row}, statement.err
}

// Answers the next scripted write.
func (self *testChutesUsdcTx) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	statement := self.next(sql, args)
	return operator.DbResult{RowsAffected: statement.rowsAffected}, statement.err
}

// The row values in the same types the database scans.
type testChutesUsdcRows struct {
	row   []any
	begun bool
}

// Advances to the single row when the script supplied one.
func (self *testChutesUsdcRows) Next() bool {
	if self.begun || self.row == nil {
		return false
	}
	self.begun = true
	return true
}

// Assigns the scripted values as a database row would.
func (self *testChutesUsdcRows) Scan(dest ...any) error {
	for i, value := range self.row {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}

// The fixture has no iteration failures.
func (self *testChutesUsdcRows) Err() error {
	return nil
}

// There is no database resource to release.
func (self *testChutesUsdcRows) Close() {}

// The store reads the configured account under a lock and receives its own units and current exposure.
func testChutesUsdcLockedAccount(account computeUsdcAccountRef, now time.Time, balanceUnits int64, heldUnits int64, unreflectedUnits int64) testChutesUsdcStatement {
	return testChutesUsdcStatement{
		sqlFragment: "FOR UPDATE",
		args:        []any{int16(ComputeProviderCodeChutes), account.accountId},
		row:         []any{account.unitId, &balanceUnits, &now, heldUnits, unreflectedUnits},
	}
}

// Admission uses the durable account's current exposure. The store holds the next call before the provider sees it,
// then looks up its bill and replaces the hold by the matched usage.
func TestComputeChutesUsdcPostgresUsesLockedExposure(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	account := world.account.account()
	now := world.fixture.clock.Now().UTC()
	provider := int16(ComputeProviderCodeChutes)
	refused := testComputeId("test-usdc-refused")
	admitted := testComputeId("test-usdc-admitted")
	db := &testChutesUsdcDb{t: t, transactions: [][]testChutesUsdcStatement{
		{
			testChutesUsdcLockedAccount(account, now, 20, 9, 4),
			{sqlFragment: "WHERE request_id = $1", args: []any{refused}},
		},
		{
			testChutesUsdcLockedAccount(account, now, 20, 8, 4),
			{sqlFragment: "WHERE request_id = $1", args: []any{admitted}},
			{
				sqlFragment: "INSERT INTO compute_usdc_request", rowsAffected: 1,
				args: []any{admitted, provider, account.accountId, account.unitId, int64(8), int16(1), now},
			},
			{
				sqlFragment: "UPDATE compute_usdc_account", rowsAffected: 1,
				args: []any{provider, account.accountId, account.unitId, int64(8), int64(0)},
			},
		},
		{
			testChutesUsdcLockedAccount(account, now, 20, 16, 4),
			{
				sqlFragment: "SELECT state, held_units, served_units",
				args:        []any{admitted, provider, account.accountId, account.unitId},
				row:         []any{int16(1), int64(8), int64(0), "", ""},
			},
			{sqlFragment: "AND billing_scope = $3", args: []any{provider, account.accountId, "test-billing-rail", "test-provider-request-1"}},
			{
				sqlFragment: "UPDATE compute_usdc_request AS request", rowsAffected: 1,
				args: []any{admitted, int16(2), int64(5), now, "test-billing-rail", "test-provider-request-1"},
			},
			{
				sqlFragment: "UPDATE compute_usdc_account", rowsAffected: 1,
				args: []any{provider, account.accountId, account.unitId, int64(-8), int64(5)},
			},
		},
	}}
	world.account.store = &computeChutesUsdcPostgresStore{env: &testChutesUsdcEnv{db: db}, now: world.fixture.clock.Now}

	world.requireCapacity(world.call(refused, "test-model-27b"), ComputeChutesUsdcCapacityAccount, 0)
	reply := world.call(admitted, "test-model-27b")
	if reply.Code != http.StatusOK || len(world.invokedRequestIds) != 1 ||
		world.requestIdResults[admitted] != computeUsdcReconcileMatched || len(db.transactions) != 0 {
		t.Fatalf("the admitted call returned %d, %v, with %d transactions left", reply.Code, world.requestIdResults, len(db.transactions))
	}
}

// Another request's billing claim refuses settlement. A failed billing lookup makes settlement unavailable.
func TestComputeChutesUsdcPostgresRefusesUnownedBillingId(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	account := world.account.account()
	now := world.fixture.clock.Now()
	charge := computeUsdcRequestCharge{
		key: computeUsdcRequestRef{
			account: account, requestId: testComputeId("test-usdc-request"), railId: "test-scope", providerRequestId: "test-billing-id",
		},
		units: 5,
	}
	usage := &computeUsdcRequestUsage{key: charge.key, state: ComputeUsageFinished, units: charge.units}
	provider := int16(ComputeProviderCodeChutes)
	heldRequest := testChutesUsdcStatement{
		sqlFragment: "SELECT state, held_units, served_units",
		args:        []any{charge.key.requestId, provider, account.accountId, account.unitId},
		row:         []any{int16(1), int64(8), int64(0), "", ""},
	}
	billingArgs := []any{provider, account.accountId, charge.key.railId, charge.key.providerRequestId}
	dbError := errors.New("fixture billing read failed")
	db := &testChutesUsdcDb{t: t, transactions: [][]testChutesUsdcStatement{
		{
			testChutesUsdcLockedAccount(account, now, 20, 8, 5),
			heldRequest,
			{sqlFragment: "AND billing_scope = $3", args: billingArgs, row: []any{testComputeId("test-usdc-other-request")}},
		},
		{
			testChutesUsdcLockedAccount(account, now, 20, 8, 5),
			heldRequest,
			{sqlFragment: "AND billing_scope = $3", args: billingArgs, err: dbError},
		},
	}}
	world.account.store = &computeChutesUsdcPostgresStore{env: &testChutesUsdcEnv{db: db}, now: world.fixture.clock.Now}
	if result, err := world.account.settle(world.fixture.ctx, charge, usage); result != computeUsdcReconcileMismatch || err != nil {
		t.Fatalf("another request's billing claim returned %v, %v", result, err)
	}
	if result, err := world.account.settle(world.fixture.ctx, charge, usage); result != computeUsdcReconcileUnavailable || !errors.Is(err, dbError) {
		t.Fatalf("a failed billing lookup returned %v, %v", result, err)
	}
}

// Settled replays answer from the durable charge while the provider's usage is missing or pending.
func TestComputeChutesUsdcPostgresReplaysCommittedCharge(t *testing.T) {
	world := newTestChutesUsdcTeeWorld(t, nil)
	account := world.account.account()
	now := world.fixture.clock.Now()
	charge := computeUsdcRequestCharge{
		key: computeUsdcRequestRef{
			account: account, requestId: testComputeId("test-usdc-settled"), railId: "test-scope", providerRequestId: "test-billing-id",
		},
		units: 5,
	}
	changedAmount := charge
	changedAmount.units++
	changedScope := charge
	changedScope.key.railId = "test-other-scope"
	cases := []struct {
		name   string
		charge computeUsdcRequestCharge
		usage  *computeUsdcRequestUsage
		want   computeUsdcReconcileResult
	}{
		{name: "same charge with missing usage", charge: charge, want: computeUsdcReconcileMatched},
		{
			name: "same charge with pending usage", charge: charge, want: computeUsdcReconcileMatched,
			usage: &computeUsdcRequestUsage{key: charge.key, state: ComputeUsageInProgress},
		},
		{name: "changed amount with missing usage", charge: changedAmount, want: computeUsdcReconcileMismatch},
		{
			name: "changed scope with pending usage", charge: changedScope, want: computeUsdcReconcileMismatch,
			usage: &computeUsdcRequestUsage{key: changedScope.key, state: ComputeUsageInProgress},
		},
	}
	// No replay reaches a billing lookup or changes exposure.
	db := &testChutesUsdcDb{t: t}
	for range cases {
		db.transactions = append(db.transactions, []testChutesUsdcStatement{
			testChutesUsdcLockedAccount(account, now, 20, 0, 5),
			{
				sqlFragment: "SELECT state, held_units, served_units",
				args:        []any{charge.key.requestId, int16(ComputeProviderCodeChutes), account.accountId, account.unitId},
				row:         []any{int16(2), int64(8), int64(5), charge.key.railId, charge.key.providerRequestId},
			},
		})
	}
	world.account.store = &computeChutesUsdcPostgresStore{env: &testChutesUsdcEnv{db: db}, now: world.fixture.clock.Now}
	for _, test := range cases {
		if result, err := world.account.settle(world.fixture.ctx, test.charge, test.usage); result != test.want || err != nil {
			t.Errorf("%s: got %v, %v, want %v", test.name, result, err, test.want)
		}
	}
}
