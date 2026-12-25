//go:build !sidecar_http && !ios_extension

// The hosted store's log as a device reads it beside its own (§11.13; decision 1347): while its store is merged into the
// hosted store, or waits for that, everything it does is still judged by its own log, and this one says only what became
// of the merge (storage_merge_home.go) and what may be entered.
//
//	read    from its Genesis where the hosted store still keeps the first entry, else from the newest base, as a gate
//	        starts; then on from where it had read to. Held to what the device saw of it before. It opens no config, so it
//	        needs no repo's key
//	keys    a base's rows name the signers' keys by their hashes, and api answers those. This device's own is always at
//	        hand, so no answer that is missing hides an entry that it signed itself
//	trust   a server's word is never enough. The device trusts the log where a device that it's paired with itself, by a
//	        pairing that still stands in its own log, signed the Genesis, or signed this device's designation, whose pin
//	        is a place in that very log. Else the person compares the number, as for any join (storage_join.go)

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The hosted store has no log of the network, so nothing can have been given over to it.
var errStorageMergeNoLog = errors.New("storage: the hosted store has no log of the network")

// The hosted store's log, verified as far as it was read.
type storageMergeLog struct {
	readLock sync.Mutex
	log      *ConfigLog
}

// The rows a page of a log carries, for a log that opens no config.
type storageMergeRows struct {
	ConfigNoRowsSource
	rows map[[sha256.Size]byte][]byte
}

func newStorageMergeRows(rows [][]byte) *storageMergeRows {
	source := &storageMergeRows{rows: make(map[[sha256.Size]byte][]byte, len(rows))}
	for _, row := range rows {
		source.rows[sha256.Sum256(row)] = row
	}
	return source
}

// See ConfigRowsSource.
func (self *storageMergeRows) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	if len(rowsSha256) == sha256.Size {
		if rows, ok := self.rows[[sha256.Size]byte(rowsSha256)]; ok {
			return rows, nil
		}
	}
	return nil, ErrConfigRowsUnavailable
}

// settings with a store for the keys that the log's rows name, which source answers where it can, and ownKey in it.
func storageMergeLogSettings(settings *ConfigLogSettings, source ConfigProjectionReader, ownKey []byte) *ConfigLogSettings {
	copied := *settings
	if copied.SigningKeys == nil {
		fetcher, _ := source.(SigningKeyFetcher)
		copied.SigningKeys = newConfigSigningKeyStoreOn(nil, nil, fetcher)
	}
	if 0 < len(ownKey) {
		copied.SigningKeys.Keep(ownKey)
	}
	return &copied
}

// The log's state at its tip as source serves it now. seen is where this device saw the log before, nil for nowhere: a
// log that ends below it, or has another entry there, is an error. errStorageMergeNoLog where there is none.
func (self *storageMergeLog) read(ctx context.Context, settings *ConfigLogSettings, networkId Id, pageCount int, source ConfigProjectionReader, seen *bridge.AuthPin) (*ConfigState, error) {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	if self.log != nil {
		err := self.readOn(ctx, pageCount, source)
		if !errors.Is(err, ErrConfigEntryAhead) {
			if err != nil {
				return nil, err
			}
			return storageMergeLogState(self.log)
		}
		// the hosted store no longer keeps the entry after the last one read here
		seen = self.log.Pin()
	}
	log, err := readStorageMergeLog(ctx, settings, networkId, pageCount, source, seen)
	if storageLogNotAtHosted(err) {
		return nil, errStorageMergeNoLog
	}
	if err != nil {
		return nil, err
	}
	self.log = log
	return storageMergeLogState(log)
}

// Reads on from the last entry read.
func (self *storageMergeLog) readOn(ctx context.Context, pageCount int, source ConfigProjectionReader) error {
	for range max(1, pageCount) {
		page, err := source.ReadConfigProjection(ctx, self.log.Pin().GetVersion())
		if err != nil {
			return err
		}
		before := self.log.Pin().GetVersion()
		if _, err := self.log.ApplyRun(page.Entries, newStorageMergeRows(page.Rows)); err != nil {
			return err
		}
		if !page.More {
			return nil
		}
		if self.log.Pin().GetVersion() <= before {
			return fmt.Errorf("%w: the log's reads stall after position %d", ErrSidecarApiReply, before)
		}
	}
	// the next read goes on from here
	return fmt.Errorf("%w: the log is longer than one read takes", ErrSidecarApiReply)
}

// The state a log stands at. One that stopped at a fork, or holds, says nothing past it.
func storageMergeLogState(log *ConfigLog) (*ConfigState, error) {
	if fork := log.Fork(); fork != nil {
		return nil, fork
	}
	return log.State(), nil
}

// The whole log as source keeps it, verified, at or past seen.
func readStorageMergeLog(ctx context.Context, settings *ConfigLogSettings, networkId Id, pageCount int, source ConfigProjectionReader, seen *bridge.AuthPin) (*ConfigLog, error) {
	retained := &ConfigRetained{}
	var rows [][]byte
	after, more := uint64(0), true
	for page := 0; more; page++ {
		if max(1, pageCount) <= page {
			return nil, fmt.Errorf("%w: the log is longer than one read takes", ErrSidecarApiReply)
		}
		read, err := source.ReadConfigProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		if retained.SignedGenesis == nil {
			retained.SignedGenesis = read.SignedGenesis
		}
		retained.Entries = append(retained.Entries, read.Entries...)
		rows = append(rows, read.Rows...)
		if more = read.More; more {
			if read.Tip.GetVersion() <= after {
				return nil, fmt.Errorf("%w: the log's reads stall after position %d", ErrSidecarApiReply, after)
			}
			after = read.Tip.GetVersion()
		}
	}
	if len(retained.SignedGenesis) == 0 {
		return nil, ErrConfigClientGenesis
	}
	first := uint64(1)
	if 0 < len(retained.Entries) {
		entry, err := parseConfigSequencerEntry(networkId, retained.Entries[0])
		if err != nil {
			return nil, err
		}
		first = entry.pin.GetVersion()
	}
	rowsSource := newStorageMergeRows(rows)
	if 1 < first {
		return restoreConfigLogRowsOnly(settings, retained, rowsSource, seen, &networkId)
	}
	log, err := NewConfigLogRowsOnly(settings, retained.SignedGenesis)
	if err != nil {
		return nil, err
	}
	if log.networkId != networkId {
		return nil, ErrConfigClientGenesis
	}
	if _, err := log.ApplyRun(retained.Entries, rowsSource); err != nil {
		return nil, err
	}
	return log, log.checkFloor(seen)
}

// Whether the log is one that this device may enter its storage in, by its own log's state (the file header's trust row).
func (self *storageMergeLog) trusted(own *ConfigState, ownId Id, now time.Time) bool {
	self.readLock.Lock()
	defer self.readLock.Unlock()
	if self.log == nil || own == nil {
		return false
	}
	state, err := storageMergeLogState(self.log)
	if err != nil || state.NetworkId() != own.NetworkId() {
		return false
	}
	if storageJoinPairedWith(own, state.Genesis(), now) {
		return true
	}
	designation, standing := state.hostedStorageSourceOf(ownId)
	if !standing {
		return false
	}
	row, admitted := own.standingSidecar(designation.Signer, max(own.timeMs, now.UnixMilli()))
	if !admitted || !configRowPaired(row) {
		return false
	}
	identityKey := own.IdentityKey(designation.Signer)
	if identityKey == nil {
		identityKey = state.IdentityKey(designation.Signer)
	}
	return own.IdentityKeyMatches(designation.Signer, identityKey) && self.signedHere(designation, identityKey)
}

// Whether the log still keeps the designation's entry, signed by identityKey at a place in this very log. Its row alone,
// in a base's rows, is the server's word. For a reader that holds readLock.
func (self *storageMergeLog) signedHere(designation ConfigIndexer, identityKey []byte) bool {
	for _, kept := range self.log.kept {
		if kept.n != designation.At || kept.entry.GetKind() == bridge.AuthEntryKindBase {
			continue
		}
		statement, err := configParseStatementUnverified(kept.entry)
		if err != nil {
			return false
		}
		set, ok := statement.body.(*protocol.IndexerSet)
		return ok && !set.GetRetire() && set.GetScope() == protocol.IndexerScope_INDEXER_SCOPE_HOSTED &&
			bytes.Equal(set.GetSidecarId(), designation.SidecarId.Bytes()) && self.log.State().OnChain(statement.header.GetAt()) &&
			bridge.VerifySigned(statement.signed, statement.purpose, statement.signedType, bridge.SignedKeyAlgDouble, identityKey) == nil
	}
	return false
}
