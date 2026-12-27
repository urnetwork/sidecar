package searchsigner

// What an operator does to the signer from outside its process (server's `sidecarctl searchsigner`): makes its keys'
// file, and reads its state, clears a stop of its watcher and keeps the facilitators' addresses in its database.
//
// Every host of the signer reads the one database, so each change reaches them all. A facilitator's address counts from
// the next sign and the next settlement. A stop is also held in the memory of each running process, so once it is
// cleared here the signer's block is restarted on each host; until then nothing is signed.
//
// The watcher's stop also stops every payment of the platform (§14.10), which only two distinct operators can lift, each
// with their own keys. So one person clears the watcher's here only while the platform's stands: what it does then is
// let the two lift the platform's for good, since the broker raises it again for as long as the watcher's stands.

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// New keys of the signer: what the policy's search line must say of them, and their file.
type SearchSignerNewKeys struct {
	// The address that pays, which holds the USDC.
	Payer sidecar.WebSearchAddress
	// The public half of the key devices seal payees to, in the policy's lowercase hex.
	SignerPublicKeyHex string
	// searchsigner-keys.yml: both private keys. Whoever holds it can spend what the payer holds.
	File []byte
}

// Draws the payer key and the key devices seal payees to, and reads their file back as the signer reads it.
func NewSearchSignerKeys() (*SearchSignerNewKeys, error) {
	payerKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("searchsigner: no payer key was drawn: %w", err)
	}
	signerKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("searchsigner: no signer key was drawn: %w", err)
	}
	signerBytes, err := signerKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("searchsigner: the signer key does not encode: %w", err)
	}
	keys := &SearchSignerNewKeys{
		Payer:              sidecar.WebSearchAddressOfKey(payerKey.PubKey()),
		SignerPublicKeyHex: hex.EncodeToString(signerKey.PublicKey().Bytes()),
		File:               fmt.Appendf(nil, "payer_key: %q\nsigner_key: %q\n", hex.EncodeToString(payerKey.Serialize()), hex.EncodeToString(signerBytes)),
	}
	readPayer, readSigner, err := readSearchSignerKeys(func(name string) ([]byte, error) { return bytes.Clone(keys.File), nil }, DefaultSearchSignerSettings())
	if err != nil {
		return nil, err
	}
	if !readPayer.PubKey().IsEqual(payerKey.PubKey()) || !bytes.Equal(readSigner.PublicKey().Bytes(), signerKey.PublicKey().Bytes()) {
		return nil, errors.New("searchsigner: the new keys' file does not read back as written")
	}
	return keys, nil
}

// The signer's state in its database.
type SearchSignerOperatorState struct {
	// The platform's stop of its chains, which `sidecarctl compute chains` sets.
	ChainsStopped bool
	// The stop the signer's own watcher raised, as its alarm's name, and the block it saw; empty where none stands.
	WatcherStop string
	StopBlock   uint64
	// The finalized block settlement has read to and its time; zero before the first.
	FinalizedBlock     uint64
	FinalizedBlockTime time.Time
	// The payer's address and what it held at the last refill pass, in the asset's units; FloatTime zero before the
	// first.
	Payer        sidecar.WebSearchAddress
	FloatBalance uint64
	FloatTime    time.Time
	// The value signed and not yet final, in the asset's units.
	OpenValue uint64
	// Today's signed value by search engine, in the asset's units.
	TodayValues map[string]uint64
	// The addresses that settle for an engine that makes an address for each search.
	Facilitators []sidecar.WebSearchAddress
	// Each sanctions list this build screens payees by, with its last good fetch, zero where it has none; and whether
	// one of them is too old or missing, when nothing is signed.
	Lists      []*SearchSignerListState
	ListsStale bool
}

// One sanctions list's state.
type SearchSignerListState struct {
	Name      string
	FetchTime time.Time
}

// The operator's hand on the signer's database.
type SearchSignerOperator struct {
	db    operator.Db
	store *pgSearchSignerStore
	clock sidecar.Clock
}

// Over db, the signer's own; clock nil: real time.
func NewSearchSignerOperator(db operator.Db, clock sidecar.Clock) *SearchSignerOperator {
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return &SearchSignerOperator{db: db, store: &pgSearchSignerStore{db: db}, clock: clock}
}

// The signer's state.
func (self *SearchSignerOperator) State(ctx context.Context) (*SearchSignerOperatorState, error) {
	state := &SearchSignerOperatorState{TodayValues: map[string]uint64{}}
	revision, _, err := self.store.operatorRevision(ctx, nil)
	if err != nil {
		return nil, err
	}
	state.ChainsStopped = revision%2 != 0
	stop, err := self.store.position(ctx, searchSignerCursorStop)
	if err != nil {
		return nil, err
	}
	if stop != nil {
		state.WatcherStop, state.StopBlock = stop.reason.alarmKind(), stop.blockNumber
	}
	cursor, err := self.store.position(ctx, searchSignerCursorFinalized)
	if err != nil {
		return nil, err
	}
	if cursor != nil {
		state.FinalizedBlock, state.FinalizedBlockTime = cursor.blockNumber, cursor.blockTime
	}
	if state.OpenValue, err = self.store.unsettledValue(ctx); err != nil {
		return nil, err
	}
	if state.Facilitators, err = self.store.facilitators(ctx); err != nil {
		return nil, err
	}
	if err := self.readFloat(ctx, state); err != nil {
		return nil, err
	}
	if err := self.readLists(ctx, state); err != nil {
		return nil, err
	}
	for _, engine := range sidecar.WebSearchEngines {
		var value int64
		err := self.db.Db(ctx, func(conn operator.DbConn) error {
			_, err := searchSignerQueryInts(ctx, conn, `
				SELECT issued_value FROM search_signer_engine_day WHERE day = $1::date AND engine = $2
			`, []any{searchSignerDayText(self.clock.Now()), engine}, &value)
			return err
		})
		if err != nil {
			return nil, err
		}
		state.TodayValues[engine] = uint64(value)
	}
	return state, nil
}

// Fills state's float from its row, where there is one.
func (self *SearchSignerOperator) readFloat(ctx context.Context, state *SearchSignerOperatorState) error {
	return self.db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `SELECT payer, balance, read_time FROM search_signer_float`)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			var payer []byte
			var balance int64
			if err := rows.Scan(&payer, &balance, &state.FloatTime); err != nil {
				return err
			}
			if state.Payer, err = sidecar.WebSearchAddressOf(payer); err != nil {
				return err
			}
			state.FloatBalance = uint64(balance)
		}
		return rows.Err()
	})
}

// Fills state's lists, as this build's defaults name and age them.
func (self *SearchSignerOperator) readLists(ctx context.Context, state *SearchSignerOperatorState) error {
	stored, err := self.store.screenLists(ctx)
	if err != nil {
		return err
	}
	settings := DefaultSearchSignerSettings()
	now := self.clock.Now()
	for _, source := range settings.ListSources {
		list := &SearchSignerListState{Name: source.Name}
		for _, held := range stored {
			if held.source == source.Name {
				list.FetchTime = held.fetchTime
			}
		}
		if list.FetchTime.IsZero() || settings.ListsStopAfter <= now.Sub(list.FetchTime) {
			state.ListsStale = true
		}
		state.Lists = append(state.Lists, list)
	}
	return nil
}

// Clears the watcher's stop that State answered as stop at block, and no other: false, with nothing changed, where
// another stands or none does, where the platform's stop doesn't stand (see the file header), or where settlement hasn't
// read to the stop's block yet, since the signer would stop at it again.
func (self *SearchSignerOperator) ClearWatcherStop(ctx context.Context, stop string, block uint64) (bool, error) {
	reason := searchSignerStopNone
	for _, known := range []searchSignerStopReason{searchSignerStopForeignTransfer, searchSignerStopUnknownNonce} {
		if known.alarmKind() == stop {
			reason = known
		}
	}
	number, err := searchSignerInt64(block)
	if err != nil {
		return false, err
	}
	cleared := false
	err = self.db.Db(ctx, func(conn operator.DbConn) error {
		result, err := conn.Exec(ctx, `
			DELETE FROM search_signer_cursor
			WHERE name = $1 AND reason = $2 AND block_number = $3
				AND EXISTS (SELECT 1 FROM search_signer_operator_stop WHERE revision % 2 = 1)
				AND EXISTS (SELECT 1 FROM search_signer_cursor AS finalized WHERE finalized.name = $4 AND $3 <= finalized.block_number)
		`, searchSignerCursorStop, int16(reason), number, searchSignerCursorFinalized)
		if err != nil {
			return err
		}
		cleared = 0 < result.RowsAffected
		return nil
	}, operator.DbReadWrite)
	return cleared, err
}

// Records a facilitator's address (SearchSigner.AddFacilitator).
func (self *SearchSignerOperator) AddFacilitator(ctx context.Context, address sidecar.WebSearchAddress) error {
	return self.store.addFacilitator(ctx, address, self.clock.Now())
}

// Forgets a facilitator's address, false where none was recorded. What it settled stays settled.
func (self *SearchSignerOperator) RemoveFacilitator(ctx context.Context, address sidecar.WebSearchAddress) (bool, error) {
	removed := false
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		result, err := conn.Exec(ctx, `DELETE FROM search_signer_facilitator WHERE address = $1`, address[:])
		if err != nil {
			return err
		}
		removed = 0 < result.RowsAffected
		return nil
	}, operator.DbReadWrite)
	return removed, err
}
