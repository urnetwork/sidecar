// RECORD.md section 5.5's cut row, on every leg: how a reader goes on with a log whose store came back shorter than it had
// read it, after a site loss or the import of an older export (§11.13's re-seed row, §11.13.1's older row). evs's pins
// take such a loss under a statement a repo admin signed, once; this is what the record's own pins and chains make of it.
//
//	taken    at each sync the binding says which refs of the log this device took a loss of (RecordLossStreams). One this
//	         reader has not read on from, by its ref and incident, lowers the pins of the streams it cut to where they end
//	         now and drops every writer's pinned head, since a head may lie in what is lost: evs's own pins still hold
//	         every version of every stream that is left. What was read is forgotten and the log is read again from its
//	         start, so what is lost shows no more, as it would not after a restart
//	once     the loss is kept in read-loss/<log_id> after the pins fell, so a stop between the two only takes it again. A
//	         stream that lies below its pin with no loss left to take is one wound back, and alarms as ever
//	erased   what an ERASE or an erasure entry destroyed before stays destroyed, though the store that came back is older
//	followed a follower's index into the log's order (EntriesOfKinds) goes on past the entries forgotten, so it sees every
//	         entry of the new read, those it saw before among them, as after a restart
//	gap      a writer goes on at its next seq, and what it wrote in the versions lost is in no copy, so its chain has a gap
//	         there for every reader and for good. A gap raises no alarm where the entry above it landed in a stream after
//	         the version that stream was cut at, and the entry below it did not. It stays a gap: the chain's head stands
//	         below it, and what asks for a whole chain, a program's history or a question's, is refused as before
//	asked    a reader that had read nothing past the cut, a new device's among them, has no loss of its own. Before a gap
//	         alarms, the binding asks evs for the statements that cut its streams, and a verified one is kept the same way
//
// Not on a log reserved for private payloads, whose rows no read may replace.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The loss file's format values.
const (
	recordLossDirectory = "read-loss"
	recordLossVersion   = 1
)

// A loss came to light as a merge stream was read: the log's pins fell, and it is to be read again from its start.
var errRecordLossTaken = errors.New("record: a log came back shorter under a signed statement")

// The loss file's document.
type recordLossDocument struct {
	Version int              `json:"version"`
	LogId   Id               `json:"log_id"`
	Losses  []*recordLossRow `json:"losses"`
}

// One loss of one ref, as this reader read on from it.
type recordLossRow struct {
	RefId      Id     `json:"ref_id"`
	IncidentId []byte `json:"incident_id"`
	// The last version left, where the ref's history from before the loss ends. One a later loss of the ref cut deeper than
	// is at that one's.
	Through uint64 `json:"through,omitempty"`
}

// The loss file of a log.
func recordLossName(logId Id) string {
	return recordLossDirectory + "/" + recordChainIdText(logId)
}

// Reads the losses this reader took of log, once: never a file that does not decode as none, which would take them again.
func (self *RecordReader) loadLosses(log *recordReadLog) error {
	if log.lossesLoaded {
		return nil
	}
	content, err := self.chain.readFile(recordLossName(log.logId))
	if err != nil {
		return err
	}
	document := &recordLossDocument{}
	if content != nil {
		if err := recordChainDecode(content, document); err != nil || document.Version != recordLossVersion || document.LogId != log.logId {
			return fmt.Errorf("%w: the losses of log %s", ErrRecordChainCorrupt, log.logId)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.losses, log.lossesLoaded = document.Losses, true
	return nil
}

// Keeps losses beside those held, durably.
func (self *RecordReader) keepLosses(log *recordReadLog, losses []*RecordStreamLoss) error {
	rows := []*recordLossRow{}
	for _, held := range log.losses {
		row := *held
		for _, loss := range losses {
			if loss.RefId == row.RefId {
				row.Through = min(row.Through, loss.Version)
			}
		}
		rows = append(rows, &row)
	}
	for _, loss := range losses {
		rows = append(rows, &recordLossRow{RefId: loss.RefId, IncidentId: bytes.Clone(loss.IncidentId), Through: loss.Version})
	}
	content, err := json.Marshal(&recordLossDocument{Version: recordLossVersion, LogId: log.logId, Losses: rows})
	if err != nil {
		return err
	}
	if err := self.chain.writeFile(recordLossName(log.logId), content); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log.losses = rows
	return nil
}

// Those of losses this reader has not read on from.
func (self *recordReadLog) newLosses(losses []*RecordStreamLoss) []*RecordStreamLoss {
	return slices.DeleteFunc(slices.Clone(losses), func(loss *RecordStreamLoss) bool {
		return loss == nil || slices.ContainsFunc(self.losses, func(row *recordLossRow) bool {
			return row.RefId == loss.RefId && bytes.Equal(row.IncidentId, loss.IncidentId)
		})
	})
}

// Takes what streams says the log lost since this reader last asked (the file header's taken and once rows). True where
// that cut a stream this reader had read past, whose log then has nothing read and is read from its start.
func (self *RecordReader) takeLosses(ctx context.Context, streams RecordStreams, log *recordReadLog, heads []*RecordStreamHead) (bool, error) {
	binding, ok := streams.(RecordLossStreams)
	if !ok || log.payloadReserved {
		return false, nil
	}
	if err := self.loadLosses(log); err != nil {
		return false, err
	}
	losses, err := binding.StreamLosses(ctx, log.logId)
	if err != nil {
		return false, err
	}
	if losses = log.newLosses(losses); len(losses) == 0 {
		return false, nil
	}
	pins := log.pins
	if log.pinIndex != nil {
		if pins, err = self.pinSession.whole(ctx, log.pinIndex); err != nil {
			return false, err
		}
	}
	lowered, cut, err := self.loweredPins(ctx, binding, log, pins, losses, heads)
	if err != nil {
		return false, err
	}
	if cut {
		if log.pinIndex != nil {
			err = self.pinSession.replace(ctx, self, log, lowered)
		} else {
			err = self.writePins(log, lowered)
		}
		if err != nil {
			return false, err
		}
	}
	if err := self.keepLosses(log, losses); err != nil {
		return false, err
	}
	if !cut {
		return false, nil
	}
	self.forgetRead(log)
	self.log.Warningf("[record]log %s came back shorter than this device had read it, under a statement its admin signed, and is read again", log.logId)
	return true, nil
}

// The log's pins as losses leave them, and whether they cut anything this reader had pinned or read.
func (self *RecordReader) loweredPins(ctx context.Context, binding RecordLossStreams, log *recordReadLog, pins *recordPins,
	losses []*RecordStreamLoss, heads []*RecordStreamHead) (*recordPins, bool, error) {
	refThroughs := map[Id]uint64{}
	for _, loss := range losses {
		if through, ok := refThroughs[loss.RefId]; !ok || loss.Version < through {
			refThroughs[loss.RefId] = loss.Version
		}
	}
	reads, erasureVersion := func() (map[Id]uint64, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, head := range heads {
			if head.RefId != (Id{}) {
				log.streamRefIds[head.SidecarId] = head.RefId
			}
		}
		reads := maps.Clone(log.streamVersions)
		for streamId, version := range pins.streamVersions {
			reads[streamId] = max(version, reads[streamId])
		}
		return reads, log.erasureVersion
	}()
	if err := self.nameStreams(ctx, binding, log, slices.Collect(maps.Keys(reads))); err != nil {
		return nil, false, err
	}
	lowered := &recordPins{streamVersions: maps.Clone(pins.streamVersions), writerHeads: map[Id]RecordChainHead{}}
	cut := false
	if through, ok := refThroughs[EvsErasureRefId(log.logId)]; ok {
		cut = through < erasureVersion
		delete(refThroughs, EvsErasureRefId(log.logId))
	}
	unnamed := []Id{}
	for streamId, version := range reads {
		refId, ok := log.streamRefId(streamId)
		if !ok {
			unnamed = append(unnamed, streamId)
			continue
		}
		through, ok := refThroughs[refId]
		if !ok || version <= through {
			continue
		}
		cut = true
		if pinned, ok := lowered.streamVersions[streamId]; ok {
			lowered.streamVersions[streamId] = min(pinned, through)
		}
	}
	// a merge stream's id does not tell its ref, and one the store holds no more is listed by nobody: such a stream counts
	// as cut, and one that stands is only read again
	if 0 < len(refThroughs) {
		for _, streamId := range unnamed {
			cut = true
			delete(lowered.streamVersions, streamId)
		}
	}
	return lowered, cut, nil
}

// Learns the ref of each of streamIds that no head named: a ref the log's stream heads state is known already, and one the
// binding cannot tell stays unnamed.
func (self *RecordReader) nameStreams(ctx context.Context, binding RecordLossStreams, log *recordReadLog, streamIds []Id) error {
	for _, streamId := range streamIds {
		named := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			_, named := log.streamRefId(streamId)
			return named
		}()
		if named {
			continue
		}
		refId, ok, err := binding.StreamRefId(ctx, log.logId, streamId)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if log.lossRefIds == nil {
				log.lossRefIds = map[Id]Id{}
			}
			log.lossRefIds[streamId] = refId
		}()
	}
	return nil
}

// The ref of a stream of the log, as its head states it or, for a binding whose heads state none, as nameStreams learned
// it; false for one not known. Under the reader's state lock, or its sync's while nothing else writes them.
func (self *recordReadLog) streamRefId(streamId Id) (Id, bool) {
	if refId, ok := self.streamRefIds[streamId]; ok && refId != (Id{}) {
		return refId, true
	}
	refId, ok := self.lossRefIds[streamId]
	return refId, ok
}

// Forgets what was read of log but what was erased of it, for the next read to begin at the log's start.
func (self *RecordReader) forgetRead(log *recordReadLog) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range log.ordered {
		if entry.CommittedBlob != nil {
			// a clone's view fails its reads from here, ErrBlobClosed, as at an erasure
			entry.CommittedBlob.Close()
		}
	}
	log.orderedBase += len(log.ordered)
	log.ordered = nil
	log.streamVersions = map[Id]uint64{}
	log.leafEntries = map[[sha256.Size]byte]*RecordReadEntry{}
	log.writerChains = map[Id]*recordReadChain{}
	log.chainWriterIds = map[Id]Id{}
	log.erasureVersion = 0
	log.redactedRows, log.redactedParts, log.entryIds = nil, nil, nil
	log.redactionErasureIds, log.otherErasureMillis, log.openErasures = map[Id]bool{}, map[Id]int64{}, map[Id]*recordOpenErasure{}
	log.streamPushes = map[Id][]*RecordReadPush{}
	log.streamCounterEntries = map[Id]map[uint64]*RecordReadEntry{}
	log.writerDroppedRanges = map[Id][]*protocol.SeqRange{}
	log.mergeSourceLogIds = map[Id]Id{}
	log.partialVersions = nil
	log.programHealth = programHealthProof{}
	if log.hidden != nil {
		log.hidden.again = nil
	}
	log.complete = false
	log.searchChangedWithLock()
}

// Before the gaps of chainIds alarm: asks evs, through the binding, for the statements that cut the streams the entries
// above them came in, and keeps each that holds for what this reader read (the file header's asked row). A failure to ask
// explains nothing, and the gaps alarm.
func (self *RecordReader) askCuts(ctx context.Context, streams RecordStreams, log *recordReadLog, chainIds []Id) error {
	binding, ok := streams.(RecordLossStreams)
	if !ok || log.payloadReserved || len(chainIds) == 0 {
		return nil
	}
	if err := self.loadLosses(log); err != nil {
		return err
	}
	streamIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		streamIds := map[Id]bool{}
		for _, chainId := range chainIds {
			chain := log.writerChains[chainId]
			for seq, leaf := range chain.seqLeafs {
				if entry := log.leafEntries[leaf]; entry != nil && chain.head < seq {
					for _, entryCopy := range entry.Copies {
						streamIds[entryCopy.StreamSidecarId] = true
					}
				}
			}
		}
		return slices.SortedFunc(maps.Keys(streamIds), func(a Id, b Id) int { return a.Cmp(b) })
	}()
	if err := self.nameStreams(ctx, binding, log, streamIds); err != nil {
		return err
	}
	refIds := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		refIds := []Id{}
		for _, streamId := range streamIds {
			if refId, ok := log.streamRefId(streamId); ok {
				refIds = append(refIds, refId)
			}
		}
		return refIds
	}()
	cuts, err := binding.StreamCuts(ctx, log.logId, refIds)
	if err != nil {
		return err
	}
	cuts = slices.DeleteFunc(log.newLosses(cuts), func(cut *RecordStreamLoss) bool { return !self.cutStands(log, cut) })
	if len(cuts) == 0 {
		return nil
	}
	return self.keepLosses(log, cuts)
}

// Whether a cut is one of the history this reader read: a ref's statement stands with evs after a later loss replaced what
// it was signed over, whose chain value at that version is then another.
func (self *RecordReader) cutStands(log *recordReadLog, cut *RecordStreamLoss) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if cut.Version == 0 {
		return true
	}
	for streamId, pushes := range log.streamPushes {
		if refId, ok := log.streamRefId(streamId); !ok || refId != cut.RefId {
			continue
		}
		for _, push := range pushes {
			if push.Version == cut.Version {
				return len(push.Chain) == 0 || len(cut.Chain) == 0 || bytes.Equal(push.Chain, cut.Chain)
			}
		}
	}
	return false
}

// Whether a loss left each gap of the chain (the file header's gap row). lostThrough keeps how far that was found, so a
// sync looks at what came since.
func (self *recordReadLog) gapsLostWithLock(chain *recordReadChain) bool {
	if len(self.losses) == 0 {
		return false
	}
	highest := chain.highest()
	chain.lostThrough = max(chain.head, chain.lostThrough)
	for {
		for {
			if _, ok := chain.seqLeafs[chain.lostThrough+1]; !ok {
				break
			}
			chain.lostThrough += 1
		}
		if highest <= chain.lostThrough {
			return true
		}
		above := highest
		for seq := range chain.seqLeafs {
			if chain.lostThrough < seq {
				above = min(above, seq)
			}
		}
		if !self.lostBetweenWithLock(chain, chain.lostThrough, above) {
			return false
		}
		chain.lostThrough = above
	}
}

// Whether what is missing between the chain's entries at below, 0 for the chain's start, and at above went with a loss: the
// one above landed in a stream past the version it was cut at, and the one below did not.
func (self *recordReadLog) lostBetweenWithLock(chain *recordReadChain, below uint64, above uint64) bool {
	upper := self.leafEntries[chain.seqLeafs[above]]
	if upper == nil {
		return false
	}
	var lower *RecordReadEntry
	if below != 0 {
		if lower = self.leafEntries[chain.seqLeafs[below]]; lower == nil {
			return false
		}
	}
	for _, upperCopy := range upper.Copies {
		refId, ok := self.streamRefId(upperCopy.StreamSidecarId)
		if !ok {
			continue
		}
		for _, row := range self.losses {
			if row.RefId != refId || upperCopy.Version <= row.Through {
				continue
			}
			if lower == nil || !slices.ContainsFunc(lower.Copies, func(lowerCopy *RecordEntryCopy) bool {
				return lowerCopy.StreamSidecarId == upperCopy.StreamSidecarId && row.Through < lowerCopy.Version
			}) {
				return true
			}
		}
	}
	return false
}

// The versions the log's refs were cut at, by ref, as this reader took them, and how many losses that is: what its
// verifiable log's monitor reads an older batch's frontier by (record_log.go).
func (self *RecordReader) refCuts(logId Id) (map[Id][]uint64, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log, ok := self.logs[logId]
	if !ok || len(log.losses) == 0 {
		return nil, 0
	}
	cuts := map[Id][]uint64{}
	for _, row := range log.losses {
		cuts[row.RefId] = append(cuts[row.RefId], row.Through)
	}
	return cuts, len(log.losses)
}
