package model

// GAMMA's part of MG-C2 (GAMMA-M12-01, QD-1793): registered as built, every column placed in a class, none
// naming a user, network, sidecar or device (compute-7), and each step's id the table or index it makes; and the
// treasury rows' checks, which refuse before any database is asked. The rows' reads and writes run on the private
// stack (server/computet3's compute_gamma_schema_t3_test.go and compute_payout_t3_test.go).

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// What a treasury column may hold. Each column of GAMMA's part is named here with its class, so a column added without
// being placed in one fails until someone says what it holds.
var testComputeGammaColumnClasses = map[string][]string{
	// opaque ids of the treasury's own rows
	"id": {"entry_id", "op_id", "payment_id", "account_id", "unit_id", "request_id", "pause_payment_id", "incident_id"},
	// amounts in nano-USD, gamma units, rao or a prepaid account's own unit
	"amount": {"amount_nano_usd", "price_nano_usd", "credited_nano_usd", "tao_rao", "gamma_units", "balance_units", "held_units", "unreflected_units", "served_units", "held_nano_usd", "served_nano_usd", "unreflected_nano_usd", "balance_nano_usd"},
	// times and UTC days
	"time": {"entry_time", "op_time", "paid_time", "record_time", "credited_time", "reviewed_time", "day", "balance_read_time", "reserve_time", "settle_time", "reflected_time", "hold_time", "pause_time", "set_time", "first_time", "second_time"},
	// identifiers, enums and the chain's numbers
	"code": {"provider", "kind", "method", "venue", "netuid", "block_number", "state", "singleton", "revision", "signer_revision"},
	// URnetwork's accounts and the chain's hashes, public on chain
	"chain": {"hotkey", "service", "coldkey", "extrinsic_hash"},
	// another party's id for the same money: a venue's order or withdrawal, a receipt, a transaction, a review's ticket
	"reference": {"venue_ref", "reference", "review_reference", "billing_scope", "provider_request_id"},
	// an operator's or a job's own words, never a person's content
	"operator": {"recorded_by", "reason", "note", "first_by", "first_key", "second_by"},
}

// What no treasury column may be: a subject a user, network or device could be told apart by (compute-7).
var testComputeGammaSubjectWords = []string{"user", "network", "sidecar", "device", "client", "agent", "member", "enclave", "address"}

// The tables GAMMA's part creates, each with its columns.
func testComputeGammaTables(t *testing.T) []*testComputeTable {
	tables := []*testComputeTable{}
	for _, migration := range ComputeGammaMigrations() {
		if strings.Contains(migration.Sql, "ALTER TABLE") {
			t.Errorf("the step %s alters a table, which GAMMA's part has no need of yet", migration.Id)
		}
		sql := migration.Sql
		if migration.Id == "compute_chain_stop" {
			ddl, seed, found := strings.Cut(sql, ";")
			if !found || strings.TrimSpace(seed) != "INSERT INTO compute_chain_stop (singleton, revision, incident_id, recorded_by, reason, first_by, second_by, signer_revision) VALUES (true, 0, '', '', '', '', '', -1)" {
				t.Fatal("chain stop does not start at revision zero")
			}
			sql = ddl
		}
		match := testCreateTablePattern.FindStringSubmatch(sql)
		if match == nil {
			if !strings.Contains(migration.Sql, "INDEX "+migration.Id+" ON") {
				t.Errorf("the step %s makes no table and not the index its id names", migration.Id)
			}
			continue
		}
		table := &testComputeTable{name: match[1]}
		for _, line := range strings.Split(match[2], "\n") {
			line = strings.TrimSuffix(strings.TrimSpace(line), ",")
			if line == "" || testConstraintPattern.MatchString(line) {
				continue
			}
			table.columns = append(table.columns, strings.Fields(line)[0])
		}
		if migration.Id != table.name {
			t.Errorf("the step %s creates %s", migration.Id, table.name)
		}
		tables = append(tables, table)
	}
	return tables
}

// The part is registered as built, makes the treasury's tables and no deposit table, and each column of them is
// in a class and names no user, network or device.
func TestGammaRowsHoldNoUser(t *testing.T) {
	registered := ComputeMigrationPart(ComputeMigrationGroupC2, ComputeMigrationOwnerGamma)
	built := ComputeGammaMigrations()
	if len(registered) != len(built) {
		t.Fatalf("GAMMA's part registers %d steps of %d", len(registered), len(built))
	}
	for i := range built {
		if registered[i].Id != built[i].Id || registered[i].Sql != built[i].Sql {
			t.Fatalf("GAMMA's step %d registers as %s", i, registered[i].Id)
		}
	}
	tables := testComputeGammaTables(t)
	names := []string{}
	for _, table := range tables {
		names = append(names, table.name)
	}
	if !slices.Equal(names, []string{"compute_provider_ledger", "compute_gamma_op", "compute_payout", "compute_usdc_account", "compute_usdc_request", "compute_direct_usd_account", "compute_direct_usd_request", "compute_chain_stop"}) {
		t.Fatalf("GAMMA's part makes %v", names)
	}
	classed := map[string]string{}
	for class, columns := range testComputeGammaColumnClasses {
		for _, column := range columns {
			classed[column] = class
		}
	}
	for _, table := range tables {
		for _, column := range table.columns {
			if _, ok := classed[column]; !ok {
				t.Errorf("%s.%s is in no class", table.name, column)
			}
			for _, word := range testComputeGammaSubjectWords {
				if strings.Contains(column, word) {
					t.Errorf("%s.%s names a %s", table.name, column, word)
				}
			}
		}
	}
}

// The ledger's checks: a balance read names no day or note; a review names its day and a note of words; an entry is
// written open, names its id, provider and time, and is of a known kind.
func TestComputeProviderLedgerEntriesNameTheirFields(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	day := now.AddDate(0, 0, -1)
	note := "charged 10.00 at cost, billed 10.20 as balance deltas"
	balance := func() *ComputeProviderLedgerEntry {
		return &ComputeProviderLedgerEntry{EntryId: sidecar.NewId(), Provider: 2, Kind: ComputeProviderLedgerBalance, EntryTime: now, AmountNanoUsd: 5}
	}
	review := func() *ComputeProviderLedgerEntry {
		return &ComputeProviderLedgerEntry{EntryId: sidecar.NewId(), Provider: 2, Kind: ComputeProviderLedgerReview, EntryTime: now,
			AmountNanoUsd: -200_000_000, Day: &day, Note: &note}
	}
	for _, entry := range []*ComputeProviderLedgerEntry{balance(), review()} {
		if err := computeProviderLedgerCheck(entry, 1024); err != nil {
			t.Fatalf("%s: %v", entry.Kind, err)
		}
	}
	reference := "case-1"
	blank := " "
	for label, entry := range map[string]*ComputeProviderLedgerEntry{
		"a balance with a day":  func() *ComputeProviderLedgerEntry { entry := balance(); entry.Day = &day; return entry }(),
		"a balance with a note": func() *ComputeProviderLedgerEntry { entry := balance(); entry.Note = &note; return entry }(),
		"a review with no day":  func() *ComputeProviderLedgerEntry { entry := review(); entry.Day = nil; return entry }(),
		"a review with no note": func() *ComputeProviderLedgerEntry { entry := review(); entry.Note = nil; return entry }(),
		"a review's blank note": func() *ComputeProviderLedgerEntry { entry := review(); entry.Note = &blank; return entry }(),
		"a review written shut": func() *ComputeProviderLedgerEntry {
			entry := review()
			entry.ReviewReference = &reference
			return entry
		}(),
		"no provider":     func() *ComputeProviderLedgerEntry { entry := balance(); entry.Provider = 0; return entry }(),
		"no id":           func() *ComputeProviderLedgerEntry { entry := balance(); entry.EntryId = operator.Id{}; return entry }(),
		"no time":         func() *ComputeProviderLedgerEntry { entry := balance(); entry.EntryTime = time.Time{}; return entry }(),
		"an unknown kind": func() *ComputeProviderLedgerEntry { entry := balance(); entry.Kind = 9; return entry }(),
		"a note past the bound": func() *ComputeProviderLedgerEntry {
			long := strings.Repeat("n", 1025)
			entry := review()
			entry.Note = &long
			return entry
		}(),
		"a note with a newline": func() *ComputeProviderLedgerEntry {
			lines := "a\nb"
			entry := review()
			entry.Note = &lines
			return entry
		}(),
	} {
		if err := computeProviderLedgerCheck(entry, 1024); !errors.Is(err, ErrComputeTreasuryArgs) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if ComputeProviderLedgerBalance.String() != "balance" || ComputeProviderLedgerReview.String() != "review" {
		t.Error("the kinds' words")
	}
}

// A top-up's steps each name their own fields and no other step's: a buy its venue, reference, TAO, USD and price; a
// withdrawal its venue, reference, TAO and the coldkey; a mint, a cap and a spend the subnet, the hotkey, the gamma and
// their finalized block and extrinsic, a mint its TAO and coldkey, a spend its service.
func TestComputeGammaOpStepsNameTheirFields(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	key := func(b byte) []byte { return []byte(strings.Repeat(string(rune(b)), 32)) }
	amount := func(value int64) *int64 { return &value }
	netuid := int32(53)
	venue := ComputeGammaVenuePrime
	order := "order-1"
	paymentId := sidecar.NewId()
	step := func(kind ComputeGammaOpKind) *ComputeGammaOp {
		op := &ComputeGammaOp{OpId: sidecar.NewId(), PaymentId: paymentId, Provider: 2, Kind: kind, OpTime: now}
		switch kind {
		case ComputeGammaOpBuy:
			op.Venue, op.VenueRef, op.TaoRao, op.AmountNanoUsd, op.PriceNanoUsd = &venue, &order, amount(5_000_000_000), amount(1_000_000_000_000), amount(200_000_000_000)
		case ComputeGammaOpWithdrawal:
			op.Venue, op.VenueRef, op.TaoRao, op.Coldkey = &venue, &order, amount(5_000_000_000), key('c')
		case ComputeGammaOpMint:
			op.Netuid, op.Hotkey, op.Coldkey, op.TaoRao, op.GammaUnits = &netuid, key('k'), key('c'), amount(5_000_000_000), amount(999_000_000_000)
			op.BlockNumber, op.ExtrinsicHash = amount(100), key('x')
		case ComputeGammaOpCap:
			op.Netuid, op.Hotkey, op.Coldkey, op.GammaUnits = &netuid, key('k'), key('c'), amount(0)
			op.BlockNumber, op.ExtrinsicHash = amount(101), key('y')
		case ComputeGammaOpSpend:
			op.Netuid, op.Hotkey, op.Service, op.GammaUnits = &netuid, key('k'), key('s'), amount(999_000_000_000)
			op.BlockNumber, op.ExtrinsicHash = amount(102), key('z')
		}
		return op
	}
	for _, kind := range []ComputeGammaOpKind{ComputeGammaOpBuy, ComputeGammaOpWithdrawal, ComputeGammaOpMint, ComputeGammaOpCap, ComputeGammaOpSpend} {
		if err := computeGammaOpCheck(step(kind), 1024); err != nil {
			t.Fatalf("a %s: %v", kind, err)
		}
	}
	// a withdrawal may name the chain's transfer once read
	withdrawal := step(ComputeGammaOpWithdrawal)
	withdrawal.BlockNumber, withdrawal.ExtrinsicHash = amount(99), key('w')
	if err := computeGammaOpCheck(withdrawal, 1024); err != nil {
		t.Fatalf("a withdrawal read on chain: %v", err)
	}
	for label, op := range map[string]*ComputeGammaOp{
		"a buy with no price": func() *ComputeGammaOp { op := step(ComputeGammaOpBuy); op.PriceNanoUsd = nil; return op }(),
		"a buy on chain": func() *ComputeGammaOp {
			op := step(ComputeGammaOpBuy)
			op.BlockNumber, op.ExtrinsicHash = amount(1), key('x')
			return op
		}(),
		"a buy with no venue": func() *ComputeGammaOp { op := step(ComputeGammaOpBuy); op.Venue = nil; return op }(),
		"a buy at another venue": func() *ComputeGammaOp {
			other := ComputeGammaVenue(2)
			op := step(ComputeGammaOpBuy)
			op.Venue = &other
			return op
		}(),
		"a withdrawal to no one": func() *ComputeGammaOp { op := step(ComputeGammaOpWithdrawal); op.Coldkey = nil; return op }(),
		"a mint with a venue": func() *ComputeGammaOp {
			op := step(ComputeGammaOpMint)
			op.Venue, op.VenueRef = &venue, &order
			return op
		}(),
		"a mint not final": func() *ComputeGammaOp {
			op := step(ComputeGammaOpMint)
			op.BlockNumber, op.ExtrinsicHash = nil, nil
			return op
		}(),
		"a mint with no TAO":        func() *ComputeGammaOp { op := step(ComputeGammaOpMint); op.TaoRao = nil; return op }(),
		"a spend with no service":   func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.Service = nil; return op }(),
		"a spend of nothing":        func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.GammaUnits = amount(0); return op }(),
		"a spend with a coldkey":    func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.Coldkey = key('c'); return op }(),
		"a cap with TAO":            func() *ComputeGammaOp { op := step(ComputeGammaOpCap); op.TaoRao = amount(1); return op }(),
		"a short hotkey":            func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.Hotkey = key('k')[:31]; return op }(),
		"a block with no extrinsic": func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.ExtrinsicHash = nil; return op }(),
		"subnet 0": func() *ComputeGammaOp {
			zero := int32(0)
			op := step(ComputeGammaOpSpend)
			op.Netuid = &zero
			return op
		}(),
		"a negative amount": func() *ComputeGammaOp { op := step(ComputeGammaOpWithdrawal); op.TaoRao = amount(-1); return op }(),
		"no payment":        func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.PaymentId = operator.Id{}; return op }(),
		"an unknown step":   func() *ComputeGammaOp { op := step(ComputeGammaOpSpend); op.Kind = 9; return op }(),
	} {
		if err := computeGammaOpCheck(op, 1024); !errors.Is(err, ErrComputeTreasuryArgs) {
			t.Errorf("%s: %v", label, err)
		}
	}
}
