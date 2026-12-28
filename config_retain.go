// §7.9's retain row, as one ConfigLog holds it: A_k from the retention point on, each base's (n, A_n) for
// ConfigLogSettings.BasePinRetention, the previous and current bases' rows, the ids of statements applied among the
// last 4,096 entries, and every entry's verbatim bytes from the retention point, which a base's re-application and
// the next base's fold check read. How much of that a device persists, 64 KiB on a phone and the whole tail on a
// desktop, is TEAM-M2-10's; ConfigRetained is what it persists and RestoreConfigLog starts from.
//
// Single-writer, as ConfigLog's Apply is. Nothing here creates, derives or unwraps a key, so nothing calls
// testHookSecret.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"time"
)

var errConfigLogRetainsNothing = errors.New("an indexed replay retains nothing")

// What a ConfigLog keeps, which a ConfigStateStore saves and RestoreConfigLog starts from, as a new device or a
// restarted one does (§7.9's retention row).
type ConfigRetained struct {
	// The Signed Genesis, verbatim.
	SignedGenesis []byte
	// Every entry from the retention point to the tip, verbatim, in position order.
	Entries [][]byte
	// The rows of the current and previous bases, verbatim, by rows_sha256.
	Rows map[[sha256.Size]byte][]byte
}

// Where a device keeps its ConfigRetained across restarts (§5.9's authlog/), so a restart resumes with no lower pin.
type ConfigStateStore interface {
	// What was saved for the network, or nil with no error when nothing was.
	LoadConfigRetained(networkId Id) (*ConfigRetained, error)
	// Replaces what was saved for the network.
	SaveConfigRetained(networkId Id, retained *ConfigRetained) error
}

// What this log keeps now, copied, for a ConfigStateStore; nil for an indexed replay, which holds no base's rows as
// their base names them.
func (self *ConfigLog) Retained() *ConfigRetained {
	if self.indexedReplay {
		return nil
	}
	retained := &ConfigRetained{
		SignedGenesis: bytes.Clone(self.signedGenesis),
		Entries:       make([][]byte, 0, len(self.kept)),
		Rows:          map[[sha256.Size]byte][]byte{},
	}
	for _, kept := range self.kept {
		retained.Entries = append(retained.Entries, bytes.Clone(kept.entryBytes))
	}
	for rowsSha256, rows := range self.baseRows {
		retained.Rows[rowsSha256] = bytes.Clone(rows)
	}
	return retained
}

// The bytes Retained would copy, the kept entries' and the base rows', which a cache of many networks' logs bounds
// itself by (AclGateCache). For the log's applying goroutine, as Retained is.
func (self *ConfigLog) RetainedByteCount() int64 {
	byteCount := int64(len(self.signedGenesis))
	for _, kept := range self.kept {
		byteCount += int64(len(kept.entryBytes))
	}
	for _, rows := range self.baseRows {
		byteCount += int64(len(rows))
	}
	return byteCount
}

// Saves what this log keeps, and leaves the store as it was where this log retains nothing.
func (self *ConfigLog) SaveTo(store ConfigStateStore) error {
	retained := self.Retained()
	if retained == nil {
		return errConfigLogRetainsNothing
	}
	return store.SaveConfigRetained(self.networkId, retained)
}

// SidecarAuthority.ProposedSince over what this log keeps (ConfigAuthority.ProposedSince).
func (self *ConfigLog) proposedSince(lostAtMs int64) (uint64, time.Time, bool) {
	entries := self.keptEntries()
	i := slices.IndexFunc(entries, func(kept *configKeptEntry) bool { return lostAtMs <= kept.entry.GetTimeMs() })
	if i < 0 {
		return 0, time.Time{}, false
	}
	if i == 0 {
		// nothing kept is older than the loss, so the entry it names may be one this log dropped
		if n := self.state.Load().positionAfterOlder(lostAtMs); n < entries[0].n {
			return n, time.Time{}, true
		}
	}
	return entries[i].n, time.UnixMilli(entries[i].entry.GetTimeMs()), true
}

// Whether the replay ring of this log's state (§7.9's replay row) still names every statement that took effect at atMs or
// after. False too where nothing kept says how old the first entry of the ring is.
func (self *ConfigLog) remembersStatementsSince(atMs int64) bool {
	state := self.state.Load()
	if state.n <= configStatementWindow || state.timeMs < atMs {
		return true
	}
	first := state.n + 1 - configStatementWindow
	if since, _, found := self.proposedSince(atMs); found {
		return first <= since
	}
	return first <= state.positionAfterOlder(atMs)
}

// The position after the newest entry this state knows to be older than timeMs, 1 for none: of the bases whose pins it
// holds and the entries that admitted its sidecars, whose times it keeps whatever entries its log does.
func (self *ConfigState) positionAfterOlder(timeMs int64) uint64 {
	position := uint64(1)
	for _, basePin := range self.basePins {
		if basePin.timeMs < timeMs {
			position = max(position, basePin.n+1)
		}
	}
	for _, sidecarId := range self.SidecarIds() {
		row := self.SidecarRow(sidecarId)
		if admittedTimeMs := row.GetAdmittedTimeMs(); 0 < admittedTimeMs && admittedTimeMs < timeMs {
			position = max(position, row.GetAdmittedAt()+1)
		}
	}
	return position
}

// Moves the retention point to a new base's: drops the entries and chain digests before it, keeps the new base's
// (n, A_n) beside those still within BasePinRetention, and the rows of the new and previous bases only. state is the
// new base's, not yet published, so its chains may still change. An owned
// row buffer is exclusively the log's after the head check. digest is the base's rows_sha256.
func (self *ConfigLog) retainBase(state *ConfigState, digest [sha256.Size]byte, rows []byte, owned bool) {
	point := state.RetentionPoint()
	if self.keptFrom < point {
		dropCount := min(int(point-self.keptFrom), len(self.kept))
		self.setKept(append([]*configKeptEntry(nil), self.kept[dropCount:]...), point)
	}
	self.retainPins(state, point)

	if self.indexedReplay {
		self.indexedLogRows = rows
		return
	}
	baseRows := map[[sha256.Size]byte][]byte{}
	if state.previousBase != nil {
		for rowsSha256, previousRows := range self.baseRows {
			if bytes.Equal(rowsSha256[:], state.previousBase.header.GetRowsSha256()) {
				baseRows[rowsSha256] = previousRows
			}
		}
	}
	// A policy-only base can carry the same rows as its predecessor.
	// Reuse the retained copy in that case.
	if _, held := baseRows[digest]; !held {
		if !owned {
			rows = bytes.Clone(rows)
		}
		baseRows[digest] = rows
	}
	self.setBaseRows(baseRows)
}

// The part of retainBase a state holds alone: its chain digests before point go, and its base's (n, A_n) joins those
// still within BasePinRetention.
func (self *ConfigLog) retainPins(state *ConfigState, point uint64) {
	if state.chainsFrom < point && point <= state.n {
		state.chains = slices.Clone(state.chains[point-state.chainsFrom:])
		state.chainsFrom = point
	}

	basePins := []configBasePin{}
	retention := self.settings.BasePinRetention.Milliseconds()
	for _, basePin := range state.basePins {
		previous := state.previousBase != nil && basePin.n == state.previousBase.n
		if previous || (0 < retention && state.timeMs-basePin.timeMs <= retention) {
			basePins = append(basePins, basePin)
		}
	}
	state.basePins = append(basePins, configBasePin{n: state.base.n, chain: state.base.chain, timeMs: state.base.timeMs})
}
