package model

// A deleted network's compute rows (compute_network_deletion.go; QD-1621): what the deletion's step sends, in order,
// against a transaction that records it, and the columns a preservation hold copies against the tables' own steps.
// The statements' effect on PostgreSQL runs in server's model, where the network's deletion calls the step
// (model/network_deletion_cleanup_sidecar_test.go).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// One statement the step sent: its text and its args.
type testDeleteNetworkStatement struct {
	sql  string
	args []any
}

// A transaction that records each statement, answers the account's state read from accountState (nil for no row),
// and answers each table's delete with its count in deletedCounts. Nothing else is called.
type testDeleteNetworkTx struct {
	operator.DbTx
	accountState  *ComputeAccountState
	deletedCounts map[string]int64
	statements    []*testDeleteNetworkStatement
}

func (self *testDeleteNetworkTx) Query(ctx context.Context, sql string, args ...any) (operator.DbRows, error) {
	self.statements = append(self.statements, &testDeleteNetworkStatement{sql: sql, args: args})
	rows := &testDeleteNetworkRows{}
	if self.accountState != nil {
		rows.states = []int16{int16(*self.accountState)}
	}
	return rows, nil
}

func (self *testDeleteNetworkTx) Exec(ctx context.Context, sql string, args ...any) (operator.DbResult, error) {
	self.statements = append(self.statements, &testDeleteNetworkStatement{sql: sql, args: args})
	for table, count := range self.deletedCounts {
		if strings.HasPrefix(strings.TrimSpace(sql), "DELETE FROM "+table+" ") {
			return operator.DbResult{RowsAffected: count}, nil
		}
	}
	return operator.DbResult{}, nil
}

// The account state read's rows.
type testDeleteNetworkRows struct {
	states []int16
	index  int
}

func (self *testDeleteNetworkRows) Next() bool {
	self.index += 1
	return self.index <= len(self.states)
}

func (self *testDeleteNetworkRows) Scan(dest ...any) error {
	if len(dest) != 1 {
		return errors.New("the state read scans one column")
	}
	target, ok := dest[0].(*int16)
	if !ok {
		return errors.New("the state scans into an int16")
	}
	*target = self.states[self.index-1]
	return nil
}

func (self *testDeleteNetworkRows) Err() error {
	return nil
}

func (self *testDeleteNetworkRows) Close() {
}

// The tables the step's statements delete from, in order.
func testDeleteNetworkDeletedTables(statements []*testDeleteNetworkStatement) []string {
	tables := []string{}
	for _, statement := range statements {
		fields := strings.Fields(statement.sql)
		if 3 <= len(fields) && fields[0] == "DELETE" && fields[1] == "FROM" {
			tables = append(tables, fields[2])
		}
	}
	return tables
}

// The fence comes first and holds the network's key, then the account's state, every statement naming the network.
func testDeleteNetworkFenceThenRead(t *testing.T, tx *testDeleteNetworkTx, networkId operator.Id) {
	t.Helper()
	if len(tx.statements) < 2 {
		t.Fatalf("%d statements, want the fence and the account's read first", len(tx.statements))
	}
	fence := tx.statements[0]
	if !strings.Contains(fence.sql, "pg_advisory_xact_lock") || len(fence.args) != 1 || fence.args[0] != computeFenceNamespace+networkId.String() {
		t.Fatalf("the first statement %q %v, want the network's fence", fence.sql, fence.args)
	}
	read := tx.statements[1]
	if !strings.Contains(read.sql, "FROM compute_account") || len(read.args) != 1 || read.args[0] != networkId {
		t.Fatalf("the second statement %q %v, want the account's state", read.sql, read.args)
	}
	for _, statement := range tx.statements[1:] {
		if len(statement.args) != 1 || statement.args[0] != networkId {
			t.Errorf("%q takes %v, want the network alone", statement.sql, statement.args)
		}
	}
}

// A deletion that names no network is refused before any statement.
func TestComputeDeleteNetworkRefusesNoNetwork(t *testing.T) {
	tx := &testDeleteNetworkTx{}
	_, err := ComputeDeleteNetworkInTx(nil, context.Background(), tx, operator.Id{})
	if !errors.Is(err, ErrComputeNetworkDeleteArgs) {
		t.Fatalf("err = %v, want ErrComputeNetworkDeleteArgs", err)
	}
	if len(tx.statements) != 0 {
		t.Fatalf("%d statements sent", len(tx.statements))
	}
}

// An account that is not closed refuses the deletion under the fence, with no delete sent: its closure (§9.12) has
// not run, and the deletion may not go around it.
func TestComputeDeleteNetworkRefusesAnAccountNotClosed(t *testing.T) {
	for _, state := range []ComputeAccountState{
		ComputeAccountStateActive,
		ComputeAccountStateLow,
		ComputeAccountStateGrace,
		ComputeAccountStateSuspended,
	} {
		networkId := operator.Id(sidecar.NewId())
		tx := &testDeleteNetworkTx{accountState: &state}
		deletedCounts, err := ComputeDeleteNetworkInTx(nil, context.Background(), tx, networkId)
		if !errors.Is(err, ErrComputeNetworkOpen) || deletedCounts != nil {
			t.Fatalf("%s: %v, %v, want ErrComputeNetworkOpen and nothing deleted", state, deletedCounts, err)
		}
		testDeleteNetworkFenceThenRead(t, tx, networkId)
		if tables := testDeleteNetworkDeletedTables(tx.statements); len(tables) != 0 {
			t.Fatalf("%s: deleted from %v", state, tables)
		}
	}
}

// A closed account's network, and one that never had an account, lose their terms, auto-renew rows, other plans,
// operator's hold, times without anything to spend on and mismatches in that order, each counted, and keep the account, its lifetime totals and its pruned sums.
func TestComputeDeleteNetworkDeletesWhatGoesWithTheNetwork(t *testing.T) {
	closed := ComputeAccountStateClosed
	for _, accountState := range []*ComputeAccountState{&closed, nil} {
		networkId := operator.Id(sidecar.NewId())
		tx := &testDeleteNetworkTx{
			accountState: accountState,
			deletedCounts: map[string]int64{
				"compute_terms":           1,
				"compute_auto_renew":      2,
				"compute_other_plan":      2,
				"compute_abuse_hold":      1,
				"compute_credit_closed":   1,
				"compute_direct_mismatch": 3, "compute_overrun_question": 2,
			},
		}
		deletedCounts, err := ComputeDeleteNetworkInTx(nil, context.Background(), tx, networkId)
		if err != nil {
			t.Fatal(err)
		}
		testDeleteNetworkFenceThenRead(t, tx, networkId)
		tables := testDeleteNetworkDeletedTables(tx.statements)
		want := []string{"compute_terms", "compute_auto_renew", "compute_other_plan", "compute_abuse_hold", "compute_credit_closed", "compute_direct_mismatch", "compute_overrun_question"}
		if !slices.Equal(tables, want) {
			t.Fatalf("deleted from %v, want %v", tables, want)
		}
		for table, count := range tx.deletedCounts {
			if deletedCounts[table] != count {
				t.Errorf("%s: %d counted, want %d", table, deletedCounts[table], count)
			}
		}
		if len(deletedCounts) != len(want) {
			t.Errorf("counted %v", deletedCounts)
		}
	}
}

// The tables the step deletes from are its list, in order, none of them the three the closed account keeps, and a
// hold copies every column of each as its steps make it, but a store plan's reference.
func TestComputeDeleteNetworkTablesHoldEveryColumnButTheStoreRef(t *testing.T) {
	tableColumns := map[string][]string{}
	for _, table := range testComputeLedgerTables(t) {
		tableColumns[table.name] = table.columns
	}
	for _, migration := range ComputeAbuseHoldMigrations() {
		match := testCreateTablePattern.FindStringSubmatch(migration.Sql)
		if match == nil {
			continue
		}
		columns := []string{}
		for _, line := range strings.Split(match[2], "\n") {
			line = strings.TrimSuffix(strings.TrimSpace(line), ",")
			if line == "" || testConstraintPattern.MatchString(line) {
				continue
			}
			columns = append(columns, strings.Fields(line)[0])
		}
		tableColumns[match[1]] = columns
	}
	left := map[string][]string{
		"compute_auto_renew": {"store_ref"},
		"compute_other_plan": {"market_ref"},
	}
	for _, table := range ComputeDeleteNetworkTables() {
		if slices.Contains([]string{"compute_account", "compute_charge_total", "compute_charge_pruned"}, table.Table) {
			t.Errorf("%s is deleted, which the closed account keeps", table.Table)
		}
		columns, ok := tableColumns[table.Table]
		if !ok {
			t.Errorf("no step makes %s", table.Table)
			continue
		}
		if !slices.Contains(table.HoldColumns, "network_id") {
			t.Errorf("%s: the hold's copy keys by network_id, which it leaves out", table.Table)
		}
		for _, column := range table.HoldColumns {
			if !slices.Contains(columns, column) {
				t.Errorf("%s: the hold copies %s, which the table does not have", table.Table, column)
			}
		}
		missed := []string{}
		for _, column := range columns {
			if !slices.Contains(table.HoldColumns, column) {
				missed = append(missed, column)
			}
		}
		if !slices.Equal(missed, left[table.Table]) {
			t.Errorf("%s: the hold leaves out %v, want %v", table.Table, missed, left[table.Table])
		}
	}
}
