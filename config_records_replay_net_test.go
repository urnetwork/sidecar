package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A test network's rows, with heads that hold its log's entries as their records, as real ones do. A start at one of its
// bases replays them.
type testConfigRecordsSource struct {
	*testConfigRowsSource
	entries [][]byte
	// the replay under way, and what the last start took from its base
	records *configRecordsReplay
	decided []*ConfigBaseDecided
	// the start's context and progress, as a client sets them; nil for none
	ctx      context.Context
	progress func(done uint64, total uint64)
	// called before each record, for a test that stops there
	step func(n uint64)
	// takes what the replay keeps after each base, nil for a replay that keeps nothing; the kept one it goes on from
	save  func(saved *configReplaySaved) error
	saved *configReplaySaved
}

func (self *testConfigRecordsSource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	if check.records == nil {
		return nil, errors.New("a start that replays no record")
	}
	if self.ctx != nil {
		check.records.ctx = self.ctx
	}
	check.records.progress, check.records.save = self.progress, self.save
	if self.saved != nil && !check.records.goOn(self.saved) {
		return nil, errors.New("the kept replay is of no use here")
	}
	self.records = check.records
	for i := uint64(0); i < check.Header.GetFoldedThrough(); i += 1 {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(self.entries[i], entry); err != nil {
			return nil, err
		}
		if self.step != nil {
			self.step(i + 1)
		}
		if err := check.records.apply(&protocol.ConfigRecord{N: entry.GetN(), TimeMs: entry.GetTimeMs(), Kind: entry.GetKind(), Body: entry.GetBody()}); err != nil {
			return nil, err
		}
	}
	if err := check.records.finish(); err != nil {
		return nil, err
	}
	self.decided = check.records.decided
	return self.testConfigRowsSource.CheckHead(check)
}

func (self *testConfigNet) recordsSource() *testConfigRecordsSource {
	return &testConfigRecordsSource{testConfigRowsSource: self.source, entries: self.entries}
}

// A new device's start at the newest base of entries, whose head it opens.
func (self *testConfigNet) startsAt(source *testConfigRecordsSource, entries [][]byte) (*ConfigLog, error) {
	rows := map[[sha256.Size]byte][]byte{}
	for digest, rowsBytes := range self.source.rows {
		rows[digest] = rowsBytes
	}
	return RestoreConfigLog(self.log.settings, &ConfigRetained{SignedGenesis: self.signedGenesis, Entries: entries, Rows: rows}, source)
}

// How many bases of a test's log a new device starts at, and how long a log it does so for.
const (
	testConfigStartMaxCount      = 12
	testConfigStartMaxEntryCount = 600
)

// Whether the rows of the base entry, or of one before it, are not what the log gives. Only a test's own hand makes such
// a base, which every start refuses.
func (self *testConfigNet) noteRowsByHand(entry *bridge.AuthEntry) {
	if entry.GetKind() != bridge.AuthEntryKindBase || self.rowsByHand {
		return
	}
	_, header, err := configParseBase(entry)
	if err != nil {
		return
	}
	held, err := self.log.foldRows(self.log.State(), header)
	if err != nil || configCheckLogPart(self.source.rows[[sha256.Size]byte(header.GetRowsSha256())], held) != nil {
		self.rowsByHand = true
	}
}

// Has a new device start at the base entry that a test just pushed. An honest log is never refused, whatever a test put
// into it; only a release that lacks one of its features waits.
func (self *testConfigNet) newDeviceStarts(entry *bridge.AuthEntry) {
	self.t.Helper()
	if entry.GetKind() != bridge.AuthEntryKindBase || self.rowsByHand || testConfigStartMaxEntryCount < len(self.entries) ||
		testConfigStartMaxCount <= self.startCount {
		return
	}
	self.startCount += 1
	source := self.recordsSource()
	// a test may count the heads its own reader checks
	source.testConfigRowsSource = &testConfigRowsSource{rows: self.source.rows, settings: self.source.settings, versioning: self.source.versioning}
	if _, err := self.startsAt(source, self.entries); err != nil && !errors.Is(err, ErrConfigUpgradeRequired) {
		self.t.Errorf("a new device at %d: %v", entry.GetN(), err)
	}
}

// Puts an entry api let through at the tip without applying it, as a modified api takes a base no reader does.
func (self *testConfigNet) sequenceUnchecked(entryBytes []byte) {
	self.t.Helper()
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		self.t.Fatal(err)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		self.t.Fatal(err)
	}
	self.n, self.chain, self.timeMs = entry.GetN(), chain, entry.GetTimeMs()
	self.entries = append(self.entries, entryBytes)
	self.verdicts[entry.GetN()] = ConfigVerdict{}
}

// A new device's start at a base over rows that signer puts at the tip.
func (self *testConfigNet) startsAtForged(signer testConfigDevice, rows *bridge.ProjectionRows, threshold uint32) (*ConfigLog, []*ConfigBaseDecided, error) {
	self.t.Helper()
	self.sequenceUnchecked(self.makeBase(signer, rows, self.n, self.log.State().Base().GetConfigVersion(), threshold))
	source := self.recordsSource()
	log, err := self.startsAt(source, self.entries)
	return log, source.decided, err
}
