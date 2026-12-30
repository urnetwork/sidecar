// The signer's durable state (DESIGN-COMPUTE §21.5, §14.4, compute-10; SRCH-M13-03, SRCH-M13-04): MG-S1's tables in
// searchsigner's own database, reached through the host's operator.Db and nothing else (searchSignerStore). Every
// write that a count or a cap depends on is one transaction:
//
//	issue      under one advisory lock across the signer's hosts, at read committed so each statement sees the last
//	           holder's commit: a nonce already issued answers so; else the day's issued count and value and the
//	           value not yet final are held to the daily cap, the search engine's own and max_unsettled, and the
//	           nonce's row and the day's issued counts, whole and by engine, go in together
//	block      one finalized block: the outcomes of the nonces it used, the open rows whose window its time passed
//	           lapsed, and the cursor moved to it, conditional on the cursor standing at its parent, so a block read
//	           twice changes nothing and two passes never both move it
//	answer     the broker's answer to one final authorization, conditional on none before it: the row's answer and
//	           the day's settled, attributed and unattributed counts by the authorization's minute
//	screen     one list's rows replaced whole by a good fetch, with its fetch time (lists.go; SRCH-M13-05)
//
// The float's reads of search_signer_nonce are float.go's (SRCH-M13-06), and write nothing. Values are the asset's units (USDC's 6 decimals), which fit a bigint for any day the caps allow. A day is a UTC
// date, passed as text and cast, as the ledger passes its days. Safe for concurrent use.

package searchsigner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// What became of an issued nonce at the finality cursor, as search_signer_nonce.outcome holds it. Identifiers.
type searchSignerOutcome int16

const (
	searchSignerOutcomeOpen      searchSignerOutcome = 0
	searchSignerOutcomeSettled   searchSignerOutcome = 1
	searchSignerOutcomeLapsed    searchSignerOutcome = 2
	searchSignerOutcomeOutOfBand searchSignerOutcome = 3
)

// The broker's answer to a final authorization as search_signer_nonce.answer holds it. Identifiers.
type searchSignerAnswer int16

const (
	searchSignerAnswerNone         searchSignerAnswer = 0
	searchSignerAnswerAttributed   searchSignerAnswer = 1
	searchSignerAnswerUnattributed searchSignerAnswer = 2
	searchSignerAnswerReleased     searchSignerAnswer = 3
)

// The cursor table's names. Identifiers.
const (
	searchSignerCursorFinalized = "finalized"
	searchSignerCursorStop      = "stop"
)

// The advisory lock every issue takes, across the signer's hosts: an identifier, "searchsigner issue".
const searchSignerIssueLockKey int64 = 0x7373_6973_7375_6531

// A UTC date's text, as Postgres casts it.
const searchSignerDayLayout = "2006-01-02"

// A UTC day, the unit search_signer_day counts by: a fact of the calendar, not a tunable.
const searchSignerUtcDay = 24 * time.Hour

// The UTC day starting at dayS.
func searchSignerUnixDay(dayS int64) time.Time {
	return time.Unix(dayS, 0).UTC()
}

// One issued nonce's row.
type searchSignerNonce struct {
	nonce []byte
	value uint64
	// The search engine it pays, and whether the policy names the addresses that engine is paid at.
	engine      string
	payeeNamed  bool
	minute      time.Time
	validAfter  time.Time
	validBefore time.Time
	outcome     searchSignerOutcome
	// The block it went final in; zero while open.
	finalBlock uint64
	answer     searchSignerAnswer
}

// A nonce to issue.
type searchSignerIssue struct {
	nonce       []byte
	value       uint64
	engine      string
	payeeNamed  bool
	minute      time.Time
	validAfter  time.Time
	validBefore time.Time
}

// The caps an issue is held to.
type searchSignerCaps struct {
	dayMaxCount int64
	dayMaxValue uint64
	// The issue's own search engine's.
	engineDayMaxValue uint64
	maxUnsettledValue uint64
}

// What an issue came to.
type searchSignerIssueRefusal int

const (
	searchSignerIssued searchSignerIssueRefusal = iota
	// The nonce's row stood already: issued before, under whichever ticket.
	searchSignerIssueAlready
	searchSignerIssueDayCap
	searchSignerIssueEngineDayCap
	searchSignerIssueUnsettledCap
)

// An issue's answer: its refusal or none, and the value not yet final once it went in.
type searchSignerIssueAnswer struct {
	refusal        searchSignerIssueRefusal
	unsettledValue uint64
}

// A UTC day's totals, in the asset's units.
type searchSignerDayTotals struct {
	issuedCount       uint64
	issuedValue       uint64
	settledCount      uint64
	settledValue      uint64
	attributedCount   uint64
	attributedValue   uint64
	unattributedCount uint64
	unattributedValue uint64
}

// A position on Base: a block and, for a stop, why.
type searchSignerPosition struct {
	blockNumber uint64
	blockHash   [32]byte
	blockTime   time.Time
	// A stop's reason; zero for the cursor.
	reason searchSignerStopReason
}

// One nonce a finalized block used, and what it came to.
type searchSignerUsed struct {
	nonce   []byte
	outcome searchSignerOutcome
}

// One finalized block's effect.
type searchSignerBlockApply struct {
	number     uint64
	hash       [32]byte
	parentHash [32]byte
	time       time.Time
	used       []*searchSignerUsed
	// The cursor stands nowhere yet: this block starts it.
	first bool
	// The time the cursor row is written at.
	now time.Time
}

// What a block applied.
type searchSignerBlockApplied struct {
	// Whether it applied: false where the cursor no longer stood at its parent.
	moved       bool
	settled     int
	outOfBand   int
	lapsedCount int
	// What went final, by search engine and kind.
	engines map[searchSignerEngineFinal]int
}

// One search engine's authorizations of one final kind.
type searchSignerEngineFinal struct {
	engine string
	kind   string
}

// Notes count of engine's authorizations final as kind.
func (self *searchSignerBlockApplied) final(engine string, kind string, count int) {
	if self.engines == nil {
		self.engines = map[searchSignerEngineFinal]int{}
	}
	self.engines[searchSignerEngineFinal{engine: engine, kind: kind}] += count
}

// How a final authorization's answer is chosen from its outcome, in the answer's transaction.
type searchSignerAnswerChoice func(outcome searchSignerOutcome) searchSignerAnswer

// What an answer did.
type searchSignerAnswered struct {
	// Whether it applied: false where the row stood answered already, or was not final.
	applied bool
	answer  searchSignerAnswer
	outcome searchSignerOutcome
	value   uint64
	minute  time.Time
}

// The signer's durable state. See the file header.
type searchSignerStore interface {
	nonce(ctx context.Context, nonce []byte) (*searchSignerNonce, error)
	issue(ctx context.Context, issue *searchSignerIssue, caps *searchSignerCaps) (*searchSignerIssueAnswer, error)
	unsettledValue(ctx context.Context) (uint64, error)
	day(ctx context.Context, day time.Time) (*searchSignerDayTotals, error)

	position(ctx context.Context, name string) (*searchSignerPosition, error)
	applyBlock(ctx context.Context, block *searchSignerBlockApply) (*searchSignerBlockApplied, error)
	// Writes stop, unless one of its block or a later one stands.
	recordStop(ctx context.Context, stop *searchSignerPosition, now time.Time) error
	clearStop(ctx context.Context) error
	// Keeps what the payer held at now, in the asset's units, in place of what it held before.
	recordFloat(ctx context.Context, payer sidecar.WebSearchAddress, balance uint64, now time.Time) error
	// Read the operator revision and independent watcher stop together on the isolated primary.
	// A newer decision over the broker link advances only the operator revision.
	operatorRevision(ctx context.Context, revision *int64) (int64, bool, error)
	facilitators(ctx context.Context) ([]sidecar.WebSearchAddress, error)
	addFacilitator(ctx context.Context, address sidecar.WebSearchAddress, now time.Time) error

	unanswered(ctx context.Context, limit int) ([]*searchSignerNonce, error)
	answer(ctx context.Context, nonce []byte, choose searchSignerAnswerChoice) (*searchSignerAnswered, error)

	prune(ctx context.Context, nonceBefore time.Time, dayBefore time.Time, limit int) (int64, error)

	// The screen's lists (lists.go; SRCH-M13-05): every list's rows; one list's replaced whole; the rows of lists no
	// longer read deleted.
	screenLists(ctx context.Context) ([]*searchSignerScreenList, error)
	replaceScreen(ctx context.Context, source string, addresses []sidecar.WebSearchAddress, fetchTime time.Time) error
	keepScreenSources(ctx context.Context, sources []string) error

	// The float's read (float.go; SRCH-M13-06): the authorizations whose minutes fall in [from, to), each window
	// ending within reach of its minute.
	minuteTotals(ctx context.Context, from time.Time, to time.Time, reach time.Duration) (*searchSignerMinuteTotals, error)
}

// A value past what a bigint holds: refused before it reaches the database.
var errSearchSignerValue = errors.New("searchsigner: a value past a bigint")

// value as a bigint.
func searchSignerInt64(value uint64) (int64, error) {
	if math.MaxInt64 < value {
		return 0, errSearchSignerValue
	}
	return int64(value), nil
}

// A bigint read back, refused where negative, which no check lets in.
func searchSignerUint64(value int64) (uint64, error) {
	if value < 0 {
		return 0, fmt.Errorf("searchsigner: a negative value %d", value)
	}
	return uint64(value), nil
}

// The UTC date day falls in, as text.
func searchSignerDayText(day time.Time) string {
	return day.UTC().Format(searchSignerDayLayout)
}

// The answer a day's counts take for an outcome and an answer: settled and attributed, settled and unattributed, or
// nothing (a lapse, or a release).
func (self searchSignerAnswer) dayCounts(outcome searchSignerOutcome) (attributed bool, unattributed bool) {
	settled := outcome == searchSignerOutcomeSettled || outcome == searchSignerOutcomeOutOfBand
	return settled && self == searchSignerAnswerAttributed, settled && self == searchSignerAnswerUnattributed
}

// MG-S1 over the signer's own database.
type pgSearchSignerStore struct {
	db operator.Db
}

// See searchSignerStore.
func (self *pgSearchSignerStore) nonce(ctx context.Context, nonce []byte) (*searchSignerNonce, error) {
	var row *searchSignerNonce
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `
			SELECT nonce, value, engine, address_named, minute_time, valid_after, valid_before, outcome, COALESCE(final_block, 0), answer
			FROM search_signer_nonce
			WHERE nonce = $1
		`, nonce)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			if row, err = scanSearchSignerNonce(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return row, nil
}

// One nonce row from rows in the order nonce, value, engine, address_named, minute_time, valid_after, valid_before,
// outcome, final_block, answer.
func scanSearchSignerNonce(rows operator.DbRows) (*searchSignerNonce, error) {
	var nonce []byte
	var value, outcome, finalBlock, answer int64
	var engine string
	var payeeNamed bool
	var minute, validAfter, validBefore time.Time
	if err := rows.Scan(&nonce, &value, &engine, &payeeNamed, &minute, &validAfter, &validBefore, &outcome, &finalBlock, &answer); err != nil {
		return nil, err
	}
	row := &searchSignerNonce{
		nonce:       nonce,
		engine:      engine,
		payeeNamed:  payeeNamed,
		minute:      minute.UTC(),
		validAfter:  validAfter.UTC(),
		validBefore: validBefore.UTC(),
		outcome:     searchSignerOutcome(outcome),
		answer:      searchSignerAnswer(answer),
	}
	var err error
	if row.value, err = searchSignerUint64(value); err != nil {
		return nil, err
	}
	if row.finalBlock, err = searchSignerUint64(finalBlock); err != nil {
		return nil, err
	}
	return row, nil
}

// Reads one row of int64 columns into values, false where sql selects none.
func searchSignerQueryInts(ctx context.Context, querier operator.DbQuerier, sql string, args []any, values ...*int64) (bool, error) {
	rows, err := querier.Query(ctx, sql, args...)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := false
	if rows.Next() {
		found = true
		targets := make([]any, len(values))
		for i, value := range values {
			targets[i] = value
		}
		if err := rows.Scan(targets...); err != nil {
			return false, err
		}
	}
	return found, rows.Err()
}

// See searchSignerStore.
func (self *pgSearchSignerStore) issue(ctx context.Context, issue *searchSignerIssue, caps *searchSignerCaps) (*searchSignerIssueAnswer, error) {
	value, err := searchSignerInt64(issue.value)
	if err != nil {
		return nil, err
	}
	var answer *searchSignerIssueAnswer
	err = self.db.Tx(ctx, func(tx operator.DbTx) error {
		answer = &searchSignerIssueAnswer{}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, searchSignerIssueLockKey); err != nil {
			return err
		}
		var stood int64
		found, err := searchSignerQueryInts(ctx, tx, `SELECT 1 FROM search_signer_nonce WHERE nonce = $1`, []any{issue.nonce}, &stood)
		if err != nil {
			return err
		}
		if found {
			answer.refusal = searchSignerIssueAlready
			return nil
		}
		var issuedCount, issuedValue int64
		if _, err := searchSignerQueryInts(ctx, tx, `
			SELECT issued_count, issued_value FROM search_signer_day WHERE day = $1::date
		`, []any{searchSignerDayText(issue.minute)}, &issuedCount, &issuedValue); err != nil {
			return err
		}
		if caps.dayMaxCount < issuedCount+1 || caps.dayMaxValue < uint64(issuedValue)+issue.value {
			answer.refusal = searchSignerIssueDayCap
			return nil
		}
		var engineValue int64
		if _, err := searchSignerQueryInts(ctx, tx, `
			SELECT issued_value FROM search_signer_engine_day WHERE day = $1::date AND engine = $2
		`, []any{searchSignerDayText(issue.minute), issue.engine}, &engineValue); err != nil {
			return err
		}
		if caps.engineDayMaxValue < uint64(engineValue)+issue.value {
			answer.refusal = searchSignerIssueEngineDayCap
			return nil
		}
		var openValue int64
		if _, err := searchSignerQueryInts(ctx, tx, `
			SELECT COALESCE(SUM(value), 0)::bigint FROM search_signer_nonce WHERE outcome = 0
		`, nil, &openValue); err != nil {
			return err
		}
		if caps.maxUnsettledValue < uint64(openValue)+issue.value {
			answer.refusal = searchSignerIssueUnsettledCap
			answer.unsettledValue = uint64(openValue)
			return nil
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO search_signer_nonce (nonce, value, engine, address_named, minute_time, valid_after, valid_before)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, issue.nonce, value, issue.engine, issue.payeeNamed, issue.minute.UTC(), issue.validAfter.UTC(), issue.validBefore.UTC()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO search_signer_day (day, issued_count, issued_value)
			VALUES ($1::date, 1, $2)
			ON CONFLICT (day) DO UPDATE SET
				issued_count = search_signer_day.issued_count + 1,
				issued_value = search_signer_day.issued_value + EXCLUDED.issued_value
		`, searchSignerDayText(issue.minute), value); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO search_signer_engine_day (day, engine, issued_count, issued_value)
			VALUES ($1::date, $2, 1, $3)
			ON CONFLICT (day, engine) DO UPDATE SET
				issued_count = search_signer_engine_day.issued_count + 1,
				issued_value = search_signer_engine_day.issued_value + EXCLUDED.issued_value
		`, searchSignerDayText(issue.minute), issue.engine, value); err != nil {
			return err
		}
		answer.unsettledValue = uint64(openValue) + issue.value
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// See searchSignerStore.
func (self *pgSearchSignerStore) unsettledValue(ctx context.Context) (uint64, error) {
	var openValue int64
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := searchSignerQueryInts(ctx, conn, `
			SELECT COALESCE(SUM(value), 0)::bigint FROM search_signer_nonce WHERE outcome = 0
		`, nil, &openValue)
		return err
	})
	if err != nil {
		return 0, err
	}
	return searchSignerUint64(openValue)
}

// See searchSignerStore.
func (self *pgSearchSignerStore) day(ctx context.Context, day time.Time) (*searchSignerDayTotals, error) {
	values := make([]int64, 8)
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := searchSignerQueryInts(ctx, conn, `
			SELECT issued_count, issued_value, settled_count, settled_value, attributed_count, attributed_value,
				unattributed_count, unattributed_value
			FROM search_signer_day
			WHERE day = $1::date
		`, []any{searchSignerDayText(day)}, &values[0], &values[1], &values[2], &values[3], &values[4], &values[5], &values[6], &values[7])
		return err
	})
	if err != nil {
		return nil, err
	}
	unsigned := make([]uint64, len(values))
	for i, value := range values {
		if unsigned[i], err = searchSignerUint64(value); err != nil {
			return nil, err
		}
	}
	return &searchSignerDayTotals{
		issuedCount: unsigned[0], issuedValue: unsigned[1], settledCount: unsigned[2], settledValue: unsigned[3],
		attributedCount: unsigned[4], attributedValue: unsigned[5], unattributedCount: unsigned[6], unattributedValue: unsigned[7],
	}, nil
}

// See searchSignerStore.
func (self *pgSearchSignerStore) position(ctx context.Context, name string) (*searchSignerPosition, error) {
	var position *searchSignerPosition
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `
			SELECT block_number, block_hash, block_time, COALESCE(reason, 0)
			FROM search_signer_cursor
			WHERE name = $1
		`, name)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			var number, reason int64
			var hash []byte
			var blockTime time.Time
			if err := rows.Scan(&number, &hash, &blockTime, &reason); err != nil {
				return err
			}
			if len(hash) != 32 || number < 0 {
				return fmt.Errorf("searchsigner: the cursor %s does not read", name)
			}
			position = &searchSignerPosition{blockNumber: uint64(number), blockTime: blockTime.UTC(), reason: searchSignerStopReason(reason)}
			copy(position.blockHash[:], hash)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return position, nil
}

// An error for a block that no longer follows the cursor: another pass moved it.
var errSearchSignerCursorMoved = errors.New("searchsigner: the cursor moved")

// Notes one of engine's authorizations a block used, with what it came to.
func (self *searchSignerBlockApplied) used(engine string, outcome searchSignerOutcome) {
	switch outcome {
	case searchSignerOutcomeSettled:
		self.settled += 1
		self.final(engine, searchSignerFinalSettled, 1)
	case searchSignerOutcomeOutOfBand:
		self.outOfBand += 1
		self.final(engine, searchSignerFinalOutOfBand, 1)
	}
}

// Notes one of engine's authorizations a block's time lapsed.
func (self *searchSignerBlockApplied) lapsed(engine string) {
	self.lapsedCount += 1
	self.final(engine, searchSignerFinalLapsed, 1)
}

// The search engine of each row sql changed, one an entry.
func searchSignerFinalEngines(ctx context.Context, tx operator.DbTx, sql string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	engines := []string{}
	for rows.Next() {
		var engine string
		if err := rows.Scan(&engine); err != nil {
			return nil, err
		}
		engines = append(engines, engine)
	}
	return engines, rows.Err()
}

// See searchSignerStore.
func (self *pgSearchSignerStore) applyBlock(ctx context.Context, block *searchSignerBlockApply) (*searchSignerBlockApplied, error) {
	number, err := searchSignerInt64(block.number)
	if err != nil {
		return nil, err
	}
	var applied *searchSignerBlockApplied
	err = self.db.Tx(ctx, func(tx operator.DbTx) error {
		applied = &searchSignerBlockApplied{}
		if block.first {
			result, err := tx.Exec(ctx, `
				INSERT INTO search_signer_cursor (name, block_number, block_hash, block_time, update_time)
				VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (name) DO NOTHING
			`, searchSignerCursorFinalized, number, block.hash[:], block.time.UTC(), block.now.UTC())
			if err != nil {
				return err
			}
			if result.RowsAffected != 1 {
				return errSearchSignerCursorMoved
			}
		} else {
			result, err := tx.Exec(ctx, `
				UPDATE search_signer_cursor
				SET block_number = $2, block_hash = $3, block_time = $4, update_time = $5
				WHERE name = $1 AND block_number = $2 - 1 AND block_hash = $6
			`, searchSignerCursorFinalized, number, block.hash[:], block.time.UTC(), block.now.UTC(), block.parentHash[:])
			if err != nil {
				return err
			}
			if result.RowsAffected != 1 {
				return errSearchSignerCursorMoved
			}
		}
		for _, used := range block.used {
			engines, err := searchSignerFinalEngines(ctx, tx, `
				UPDATE search_signer_nonce SET outcome = $2, final_block = $3
				WHERE nonce = $1 AND outcome = 0
				RETURNING engine
			`, used.nonce, int16(used.outcome), number)
			if err != nil {
				return err
			}
			for _, engine := range engines {
				applied.used(engine, used.outcome)
			}
		}
		engines, err := searchSignerFinalEngines(ctx, tx, `
			UPDATE search_signer_nonce SET outcome = $1, final_block = $2
			WHERE outcome = 0 AND valid_before <= $3
			RETURNING engine
		`, int16(searchSignerOutcomeLapsed), number, block.time.UTC())
		if err != nil {
			return err
		}
		for _, engine := range engines {
			applied.lapsed(engine)
		}
		applied.moved = true
		return nil
	})
	if errors.Is(err, errSearchSignerCursorMoved) {
		return &searchSignerBlockApplied{}, nil
	}
	if err != nil {
		return nil, err
	}
	return applied, nil
}

// See searchSignerStore: the stop of the latest block stands, so an incident after the first is never hidden behind it,
// and the same one read again at a lower block changes nothing.
func (self *pgSearchSignerStore) recordStop(ctx context.Context, stop *searchSignerPosition, now time.Time) error {
	number, err := searchSignerInt64(stop.blockNumber)
	if err != nil {
		return err
	}
	return self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := conn.Exec(ctx, `
			INSERT INTO search_signer_cursor (name, block_number, block_hash, block_time, reason, update_time)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (name) DO UPDATE SET
				block_number = EXCLUDED.block_number, block_hash = EXCLUDED.block_hash, block_time = EXCLUDED.block_time,
				reason = EXCLUDED.reason, update_time = EXCLUDED.update_time
			WHERE search_signer_cursor.block_number < EXCLUDED.block_number
		`, searchSignerCursorStop, number, stop.blockHash[:], stop.blockTime.UTC(), int16(stop.reason), now.UTC())
		return err
	}, operator.DbReadWrite)
}

// See searchSignerStore.
func (self *pgSearchSignerStore) clearStop(ctx context.Context) error {
	return self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := conn.Exec(ctx, `DELETE FROM search_signer_cursor WHERE name = $1`, searchSignerCursorStop)
		return err
	}, operator.DbReadWrite)
}

// See searchSignerStore. A balance no bigint holds is kept as the most one holds.
func (self *pgSearchSignerStore) recordFloat(ctx context.Context, payer sidecar.WebSearchAddress, balance uint64, now time.Time) error {
	return self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := conn.Exec(ctx, `
			INSERT INTO search_signer_float (singleton, payer, balance, read_time) VALUES (true, $1, $2, $3)
			ON CONFLICT (singleton) DO UPDATE SET payer = EXCLUDED.payer, balance = EXCLUDED.balance, read_time = EXCLUDED.read_time
		`, payer[:], int64(min(balance, math.MaxInt64)), now.UTC())
		return err
	}, operator.DbReadWrite)
}

// See searchSignerStore.
func (self *pgSearchSignerStore) facilitators(ctx context.Context) ([]sidecar.WebSearchAddress, error) {
	addresses := []sidecar.WebSearchAddress{}
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		addresses = addresses[:0]
		rows, err := conn.Query(ctx, `SELECT address FROM search_signer_facilitator ORDER BY address`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			address, err := sidecar.WebSearchAddressOf(raw)
			if err != nil {
				return err
			}
			addresses = append(addresses, address)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return addresses, nil
}

// See searchSignerStore.
func (self *pgSearchSignerStore) addFacilitator(ctx context.Context, address sidecar.WebSearchAddress, now time.Time) error {
	return self.db.Db(ctx, func(conn operator.DbConn) error {
		_, err := conn.Exec(ctx, `
			INSERT INTO search_signer_facilitator (address, add_time) VALUES ($1, $2)
			ON CONFLICT (address) DO NOTHING
		`, address[:], now.UTC())
		return err
	}, operator.DbReadWrite)
}

// See searchSignerStore.
func (self *pgSearchSignerStore) unanswered(ctx context.Context, limit int) ([]*searchSignerNonce, error) {
	rowsOut := []*searchSignerNonce{}
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		rowsOut = rowsOut[:0]
		rows, err := conn.Query(ctx, `
			SELECT nonce, value, engine, address_named, minute_time, valid_after, valid_before, outcome, COALESCE(final_block, 0), answer
			FROM search_signer_nonce
			WHERE outcome <> 0 AND answer = 0
			ORDER BY final_block, nonce
			LIMIT $1
		`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			row, err := scanSearchSignerNonce(rows)
			if err != nil {
				return err
			}
			rowsOut = append(rowsOut, row)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return rowsOut, nil
}

// See searchSignerStore.
func (self *pgSearchSignerStore) answer(ctx context.Context, nonce []byte, choose searchSignerAnswerChoice) (*searchSignerAnswered, error) {
	var answered *searchSignerAnswered
	err := self.db.Tx(ctx, func(tx operator.DbTx) error {
		answered = &searchSignerAnswered{}
		rows, err := tx.Query(ctx, `
			SELECT nonce, value, engine, address_named, minute_time, valid_after, valid_before, outcome, COALESCE(final_block, 0), answer
			FROM search_signer_nonce
			WHERE nonce = $1
			FOR UPDATE
		`, nonce)
		if err != nil {
			return err
		}
		var row *searchSignerNonce
		if rows.Next() {
			row, err = scanSearchSignerNonce(rows)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return err
		}
		if row == nil || row.outcome == searchSignerOutcomeOpen || row.answer != searchSignerAnswerNone {
			if row != nil {
				answered.answer, answered.outcome, answered.value, answered.minute = row.answer, row.outcome, row.value, row.minute
			}
			return nil
		}
		answer := choose(row.outcome)
		if _, err := tx.Exec(ctx, `UPDATE search_signer_nonce SET answer = $2 WHERE nonce = $1`, nonce, int16(answer)); err != nil {
			return err
		}
		attributed, unattributed := answer.dayCounts(row.outcome)
		if attributed || unattributed {
			value, err := searchSignerInt64(row.value)
			if err != nil {
				return err
			}
			attributedCount, attributedValue, unattributedCount, unattributedValue := int64(0), int64(0), int64(0), int64(0)
			if attributed {
				attributedCount, attributedValue = 1, value
			} else {
				unattributedCount, unattributedValue = 1, value
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO search_signer_day (day, settled_count, settled_value, attributed_count, attributed_value,
					unattributed_count, unattributed_value)
				VALUES ($1::date, 1, $2, $3, $4, $5, $6)
				ON CONFLICT (day) DO UPDATE SET
					settled_count = search_signer_day.settled_count + 1,
					settled_value = search_signer_day.settled_value + EXCLUDED.settled_value,
					attributed_count = search_signer_day.attributed_count + EXCLUDED.attributed_count,
					attributed_value = search_signer_day.attributed_value + EXCLUDED.attributed_value,
					unattributed_count = search_signer_day.unattributed_count + EXCLUDED.unattributed_count,
					unattributed_value = search_signer_day.unattributed_value + EXCLUDED.unattributed_value
			`, searchSignerDayText(row.minute), value, attributedCount, attributedValue, unattributedCount, unattributedValue); err != nil {
				return err
			}
		}
		answered = &searchSignerAnswered{applied: true, answer: answer, outcome: row.outcome, value: row.value, minute: row.minute}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return answered, nil
}

// See searchSignerStore: answered rows a day past their window, then day rows past their seven years, at most limit
// of each.
func (self *pgSearchSignerStore) prune(ctx context.Context, nonceBefore time.Time, dayBefore time.Time, limit int) (int64, error) {
	var deleted int64
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		deleted = 0
		result, err := conn.Exec(ctx, `
			DELETE FROM search_signer_nonce
			WHERE nonce IN (
				SELECT nonce FROM search_signer_nonce
				WHERE valid_before < $1 AND outcome <> 0 AND answer <> 0
				ORDER BY valid_before
				LIMIT $2
			)
		`, nonceBefore.UTC(), limit)
		if err != nil {
			return err
		}
		deleted += result.RowsAffected
		result, err = conn.Exec(ctx, `
			DELETE FROM search_signer_day
			WHERE day IN (SELECT day FROM search_signer_day WHERE day < $1::date ORDER BY day LIMIT $2)
		`, searchSignerDayText(dayBefore), limit)
		if err != nil {
			return err
		}
		deleted += result.RowsAffected
		result, err = conn.Exec(ctx, `
			DELETE FROM search_signer_engine_day
			WHERE (day, engine) IN (SELECT day, engine FROM search_signer_engine_day WHERE day < $1::date ORDER BY day, engine LIMIT $2)
		`, searchSignerDayText(dayBefore), limit)
		if err != nil {
			return err
		}
		deleted += result.RowsAffected
		return nil
	}, operator.DbReadWrite)
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// Keep just the latest operator decision. The conditional update takes the same lock across every signer host.
// An old message returns the newer revision. An absent row never grants permission to sign.
func (self *pgSearchSignerStore) operatorRevision(ctx context.Context, revision *int64) (int64, bool, error) {
	var current, automatic int64
	err := self.db.Tx(ctx, func(tx operator.DbTx) error {
		if revision != nil {
			if _, err := tx.Exec(ctx, `UPDATE search_signer_operator_stop SET revision=$1,
                reason=CASE WHEN $1::bigint % 2 = 1 THEN 'operator' ELSE '' END
                WHERE singleton AND revision < $1`, *revision); err != nil {
				return err
			}
		}
		ok, err := searchSignerQueryInts(ctx, tx, `
			SELECT revision,
				CASE WHEN EXISTS (SELECT 1 FROM search_signer_cursor WHERE name = $1) THEN 1 ELSE 0 END
			FROM search_signer_operator_stop
			WHERE singleton
		`, []any{searchSignerCursorStop}, &current, &automatic)
		if err != nil {
			return err
		}
		if !ok || current < 0 {
			return errors.New("search signer operator decision is missing")
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	return current, automatic != 0, err
}
