// An entry whose pin is before the positions the state keeps (owner decision 1125; RECORD.md section 5.5's right step).
// The config log keeps its states from the previous base on, and a device that starts keeps them from the newest alone,
// so a new device could ask no state about most of a vault: it refused all of it, with no error. Its signature, its
// writer and log, its chain, its place in evs's verified stream and its writer's compromise revocation are checked as at
// any pin. Only the right is not a state's answer. The rows (record_auth_past.go) give it instead:
//
//	no                               refused, as at a pin the state keeps
//	yes, and the writer has it still  judged
//	yes, but it ended since, or the   unchecked, unless one of the grounds below stands
//	rows do not say
//
// Three grounds judge such an entry in full:
//
//	ingested  It lies in the stream of another device, whose own signed push took it in as a deposit and judged it at
//	          the state then held (section 5.4). That device writes there at its push's pin and still, and no compromise
//	          revocation of it reaches that pin.
//	kept      This device judged it before, and says so in its sealed store: at or below the head it pinned of the
//	          writer (record_pins.go), or in judged/<log_id> below, on the chain that is read now. What it merely read
//	          is in neither as judged.
//	told      A device that stands and was there judged it, and says so in an entry of its own (record_judged_word.go).
//
// One more takes the mark off without judging: an entry is vouched for by a judged one above it on its writer's unforked
// chain, which signed over it. That holds for showing it. The writer may have had less right at the lower entry's pin
// than at the upper one's, so nothing starts or allows anything on a vouched entry.
//
// The two that are not judged are kept apart from the log's entries, so that nothing takes one for judged: Entries and
// every reader over the log's order leave them out. shownWithLock holds them in their places, for the readers that show
// a person what the log holds, each with its Right, and for what an erasure, an expiry or a size covers; EntriesApart
// answers them alone, and UnshownCounts counts them by writer, beside what was refused, so a log that shows nothing
// never reads as an empty one. They have no effect here: an erasure entry among them erases nothing. A redaction is
// refused at such a pin whatever the rows say, and a vault is not merged while its source holds one of them.
//
//	judged/<log_id>  for each writer with an entry apart: the head read, {seq, leaf}, the span of seqs up to it that
//	                 holds every entry this device did not judge, and how far up judged entries vouched for them. Sealed
//	                 for the network, it names the log, the member and this device, and a chain without that leaf at that
//	                 seq gets nothing from it but an alarm. An absent one says nothing was judged, and so does one that
//	                 does not open or decode, or names another log, member or device: the reader logs that and writes
//	                 its own over it once it judged something. A store that fails to read ends the sync.
//
// A chain cut below, by BASE, has no contiguous head from seq 1 (record_pins.go), so nothing vouches on it. Every leg.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// What a reader knows of the right an entry's writer had at the entry's own pin.
type RecordEntryRight int

const (
	// Judged there, by a state or on one of the grounds that count as one (the file header).
	RecordEntryRightJudged RecordEntryRight = iota
	// Not judged, with a judged entry of its writer above it on the same unforked chain: shown as any other, and never
	// the reason to start or allow something.
	RecordEntryRightVouched
	// Not judged, and shown only named so.
	RecordEntryRightUnchecked
)

// The right as a word, for logs and messages.
func (self RecordEntryRight) String() string {
	switch self {
	case RecordEntryRightJudged:
		return "judged"
	case RecordEntryRightVouched:
		return "vouched"
	case RecordEntryRightUnchecked:
		return "unchecked"
	}
	return fmt.Sprintf("right %d", int(self))
}

// Step 3's answer for an entry at a pin before what the state keeps.
type recordPastEntry struct {
	// where the writer's right was asked of the rows, which a compromise revocation is held to
	position uint64
	right    recordPastRight
	// whether the log is its writer's member's own vault now
	ownVault recordPastAnswer
	// neither the rows with the right today nor its ingester judge it
	unchecked bool
}

// Judges by its rows an entry judgeRecordRight found at a position the state keeps no state for (the file header).
func judgeRecordPast(auth RecordAuthView, logId Id, writerId Id, policyVersion uint64, arrival *RecordEntryArrival) (*recordPastEntry, error) {
	rows, ok := auth.(recordPastRights)
	if !ok {
		return nil, ErrRecordAuthNotRetained
	}
	pushPosition := arrival.PushPin.GetVersion()
	if arrival.StreamSidecarId == writerId {
		right := rows.vaultRightAt(logId, writerId, pushPosition)
		if right.writes == recordPastNo {
			return nil, fmt.Errorf("%w: its writer wrote no stream here at its pin", ErrRecordEntryRefused)
		}
		return &recordPastEntry{
			position: pushPosition, right: right, ownVault: rows.ownVault(logId, writerId),
			unchecked: right.writes != recordPastYes || !auth.Writes(logId, writerId),
		}, nil
	}
	ingesterId := arrival.StreamSidecarId
	ingesterWrote := recordPastNo
	pushView, err := auth.At(arrival.PushPin)
	if err != nil {
		ingesterWrote = rows.vaultRightAt(logId, ingesterId, pushPosition).writes
	} else if pushView.Writes(logId, ingesterId) {
		ingesterWrote = recordPastYes
	}
	if ingesterWrote == recordPastNo {
		return nil, fmt.Errorf("%w: its ingester wrote no stream here at its pin", ErrRecordEntryRefused)
	}
	if pushPosition < policyVersion {
		return nil, fmt.Errorf("%w: policy_version past the ingester's pin", ErrRecordEntryRefused)
	}
	right := rows.vaultRightAt(logId, writerId, policyVersion)
	if right.none() {
		return nil, fmt.Errorf("%w: its writer neither wrote nor deposited here at its policy_version", ErrRecordEntryRefused)
	}
	since, compromised := auth.CompromisedSince(ingesterId)
	ingested := auth.Writes(logId, ingesterId) && (!compromised || pushPosition < since)
	held := (right.writes == recordPastYes || right.deposits == recordPastYes || right.receipts == recordPastYes) &&
		(auth.Writes(logId, writerId) || auth.Deposits(logId, writerId))
	return &recordPastEntry{
		position: policyVersion, right: right, ownVault: rows.ownVault(logId, writerId),
		unchecked: ingesterWrote != recordPastYes || !ingested && !held,
	}, nil
}

// What of a log as read is not among its entries, by sidecar.
type RecordUnshownCount struct {
	SidecarId Id
	// Entries in this sidecar's own stream that failed a check, with a bad_entry each: nothing shows them.
	RefusedCount int
	// Entries it wrote that EntriesApart answers, by their Right.
	VouchedCount   int
	UncheckedCount int
}

// What this reader read of logId and leaves out of Entries, by sidecar in id order, empty when nothing is.
func (self *RecordReader) UnshownCounts(logId Id) []*RecordUnshownCount {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	sidecarIdCounts := map[Id]*RecordUnshownCount{}
	countOf := func(sidecarId Id) *RecordUnshownCount {
		if sidecarIdCounts[sidecarId] == nil {
			sidecarIdCounts[sidecarId] = &RecordUnshownCount{SidecarId: sidecarId}
		}
		return sidecarIdCounts[sidecarId]
	}
	for streamId, count := range log.refusedCounts {
		countOf(streamId).RefusedCount += count
	}
	for _, entry := range log.apart {
		count := countOf(recordIdOf(entry.Header.Header.GetWriterSidecarId()))
		if entry.Right == RecordEntryRightVouched {
			count.VouchedCount += 1
		} else {
			count.UncheckedCount += 1
		}
	}
	return slices.SortedFunc(maps.Values(sidecarIdCounts), func(a *RecordUnshownCount, b *RecordUnshownCount) int {
		return a.SidecarId.Cmp(b.SidecarId)
	})
}

// The log's entries whose writer's right was not judged, in read order, each a copy whose Right says which of the two
// it is. A person may be shown them, an unchecked one named so; nothing starts or allows anything on one.
func (self *RecordReader) EntriesApart(logId Id) []*RecordReadEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	entries := make([]*RecordReadEntry, 0, len(log.apart))
	for _, entry := range log.apart {
		entries = append(entries, entry.clone())
	}
	return entries
}

// Every entry the log holds in read order, those apart in their places: what a person is shown, each with its Right, and
// what an erasure, an expiry, a coverage or a size of the log covers. What starts or allows something reads ordered.
func (self *recordReadLog) shownWithLock() []*RecordReadEntry {
	if self.withApart == nil {
		return self.ordered
	}
	return self.withApart
}

// Takes in an entry as read, in its place by its Right.
func (self *recordReadLog) addWithLock(entry *RecordReadEntry) {
	if entry.Right != RecordEntryRightJudged {
		if self.withApart == nil {
			// never nil, also where nothing was read before it
			self.withApart = append([]*RecordReadEntry{}, self.ordered...)
		}
		self.apart = append(self.apart, entry)
	} else {
		self.ordered = append(self.ordered, entry)
	}
	if self.withApart != nil {
		self.withApart = append(self.withApart, entry)
	}
}

// Entry among all the log holds, for an erasure of one that is apart.
func (self *RecordReader) shownEntry(logId Id, entryId Id) (*RecordReadEntry, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil, false
	}
	return recordEntryAmong(log.shownWithLock(), entryId)
}

// The entries of kinds among all the log holds, each a copy.
func (self *RecordReader) shownEntriesOfKinds(logId Id, kinds ...RecordKind) []*RecordReadEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	entries := []*RecordReadEntry{}
	for _, entry := range log.shownWithLock() {
		if entry.matchesKind(kinds) {
			entries = append(entries, entry.clone())
		}
	}
	return entries
}

// One version of a thing the log keeps as versions that replace one another: a schedule, a share, a program.
type recordVersionLink struct {
	entryId   Id
	replaces  Id
	unchecked bool
}

// Parts the versions into the line, each judged one and each unchecked one a judged one goes back to, since its writer
// built on it, and the loose rest. What such things are is proved over the line alone. A loose version starts nothing:
// it stops the one thing it names, whatever it says, until a person's act later than it starts that again. An unchecked
// version under an id another version has already is loose.
func recordVersionLines[T any](versions []T, linkOf func(version T) recordVersionLink) (line []T, loose []T) {
	judged := map[Id]bool{}
	uncheckedIndexes := map[Id]int{}
	for index, version := range versions {
		link := linkOf(version)
		if !link.unchecked {
			judged[link.entryId] = true
		} else if _, held := uncheckedIndexes[link.entryId]; !held {
			uncheckedIndexes[link.entryId] = index
		}
	}
	if len(uncheckedIndexes) == 0 {
		return versions, nil
	}
	below := map[int]bool{}
	for _, version := range versions {
		link := linkOf(version)
		if link.unchecked {
			continue
		}
		for {
			index, held := uncheckedIndexes[link.replaces]
			if !held || judged[link.replaces] || below[index] {
				break
			}
			below[index] = true
			link = linkOf(versions[index])
		}
	}
	for index, version := range versions {
		if linkOf(version).unchecked && !below[index] {
			loose = append(loose, version)
		} else {
			line = append(line, version)
		}
	}
	return line, loose
}

// Counts a copy of an entry apart that is judged where it lies: settleApart then takes the entry in.
func (self *recordReadLog) judgeEntryWithLock(chainId Id, entry *RecordReadEntry) {
	entry.Right = RecordEntryRightJudged
	if chain := self.writerChains[chainId]; chain != nil {
		delete(chain.unjudged, entry.Header.Header.GetSeq())
	}
}

// What this device keeps of a chain with entries apart (the file header's judged/<log_id>).
type recordJudgedChain struct {
	WriterId Id     `json:"writer_id"`
	Seq      uint64 `json:"seq"`
	Leaf     []byte `json:"leaf"`
	// every seq from 1 to Seq outside UnjudgedFrom to UnjudgedTo was judged here
	UnjudgedFrom uint64 `json:"unjudged_from"`
	UnjudgedTo   uint64 `json:"unjudged_to"`
	// a judged entry at this seq or below vouched for the ones below it, 0 for none
	VouchedSeq uint64 `json:"vouched_seq"`
}

// Whether every seq and number of it can be of one chain.
func (self *recordJudgedChain) valid() bool {
	return len(self.Leaf) == sha256.Size && 1 <= self.UnjudgedFrom && self.UnjudgedFrom <= self.UnjudgedTo &&
		self.UnjudgedTo <= self.Seq && self.VouchedSeq <= self.Seq
}

// Whether two records of a chain say the same.
func (self *recordJudgedChain) equal(other *recordJudgedChain) bool {
	return self.WriterId == other.WriterId && self.Seq == other.Seq && slices.Equal(self.Leaf, other.Leaf) &&
		self.UnjudgedFrom == other.UnjudgedFrom && self.UnjudgedTo == other.UnjudgedTo && self.VouchedSeq == other.VouchedSeq
}

const (
	recordJudgedDirectory = "judged"
	recordJudgedVersion   = 1
)

// The file's document, by writer in id order.
type recordJudgedDocument struct {
	Version int `json:"version"`
	LogId   Id  `json:"log_id"`
	// the member sidecarId is a device of, zero for a tagged one
	MemberId  Id                   `json:"member_id"`
	SidecarId Id                   `json:"sidecar_id"`
	Chains    []*recordJudgedChain `json:"chains"`
}

// Reads what sidecarId, a device of memberId, keeps of a log's chains, none for an absent file. One that does not open or
// decode, or is another log's, member's or device's, is ErrRecordChainCorrupt and never read as judged.
func readRecordJudged(chain *RecordChainStore, logId Id, memberId Id, sidecarId Id) (map[Id]*recordJudgedChain, error) {
	chains := map[Id]*recordJudgedChain{}
	corrupt := fmt.Errorf("%w: the judged chains of log %s", ErrRecordChainCorrupt, logId)
	content, err := chain.readFile(recordJudgedDirectory + "/" + recordChainIdText(logId))
	if errors.Is(err, errSealFormat) || errors.Is(err, errSealOpen) {
		return nil, corrupt
	}
	if err != nil || content == nil {
		return chains, err
	}
	document := &recordJudgedDocument{}
	if err := recordChainDecode(content, document); err != nil || document.Version != recordJudgedVersion ||
		document.LogId != logId || document.MemberId != memberId || document.SidecarId != sidecarId {
		return nil, corrupt
	}
	for _, judged := range document.Chains {
		if judged == nil || !judged.valid() || chains[judged.WriterId] != nil {
			return nil, corrupt
		}
		chains[judged.WriterId] = judged
	}
	return chains, nil
}

// Writes what sidecarId, a device of memberId, keeps of a log's chains, durably.
func writeRecordJudged(chain *RecordChainStore, logId Id, memberId Id, sidecarId Id, chains map[Id]*recordJudgedChain) error {
	content, err := json.Marshal(&recordJudgedDocument{
		Version: recordJudgedVersion, LogId: logId, MemberId: memberId, SidecarId: sidecarId,
		Chains: slices.SortedFunc(maps.Values(chains), func(a *recordJudgedChain, b *recordJudgedChain) int {
			return a.WriterId.Cmp(b.WriterId)
		}),
	})
	if err != nil {
		return err
	}
	return chain.writeFile(recordJudgedDirectory+"/"+recordChainIdText(logId), content)
}

// At a sync's end, takes in the entries apart that are judged by now, as read last, so every reader that goes on from
// where it was finds them, applies what one does here, marks the ones a judged entry vouches for, and keeps what this
// device judged where that changed. complete is whether the sync read every stream to its head.
func (self *RecordReader) settleApart(ctx context.Context, auth RecordAuthView, log *recordReadLog, complete bool) error {
	wordFindings := func() []*recordWordFinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return log.takeWordsWithLock(auth, complete)
	}()
	for _, finding := range wordFindings {
		if self.alarm != nil {
			self.alarm(&RecordAlarm{Reason: finding.reason, LogId: log.logId, SidecarId: &finding.writerId, WordSidecarId: &finding.deviceId})
		}
	}
	chainIds, apart := func() (map[Id]bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		chainIds := map[Id]bool{}
		for chainId, chain := range log.writerChains {
			if len(chain.unjudged) != 0 {
				chainIds[chainId] = true
			}
		}
		return chainIds, len(log.apart) != 0
	}()
	if !apart {
		return nil
	}
	memberId, _ := auth.Member(self.sidecarId)
	if log.judgedChains == nil {
		judgedChains, err := readRecordJudged(self.chain, log.logId, memberId, self.sidecarId)
		if errors.Is(err, ErrRecordChainCorrupt) {
			self.log.Warningf("[record]what was judged before counts for nothing: %s", err)
			judgedChains, err = map[Id]*recordJudgedChain{}, nil
		}
		if err != nil {
			return err
		}
		log.judgedChains = judgedChains
	}
	pinnedHeads := map[Id]RecordChainHead{}
	if log.pinIndex != nil {
		var err error
		if pinnedHeads, err = self.pinSession.heads(ctx, log.pinIndex, chainIds); err != nil {
			return err
		}
	} else if log.pins != nil {
		pinnedHeads = log.pins.writerHeads
	}
	type finding struct {
		reason   SidecarRecordAlarm
		writerId Id
	}
	findings := []*finding{}
	judgedChains := maps.Clone(log.judgedChains)
	judged := func() []*RecordReadEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		changed := false
		for chainId := range chainIds {
			chain, kept := log.writerChains[chainId], judgedChains[chainId]
			if kept != nil && !chain.holds(RecordChainHead{Seq: kept.Seq, Leaf: [sha256.Size]byte(kept.Leaf)}) {
				reason := SidecarRecordAlarmChainFork
				if chain.head < kept.Seq {
					reason = SidecarRecordAlarmChainGap
				}
				if !chain.judgedAlarmed {
					chain.judgedAlarmed = true
					findings = append(findings, &finding{reason: reason, writerId: log.chainWriterWithLock(chainId)})
				}
				// it stays kept: what was read before is not given up for a chain that does not hold it
				changed = chain.settle(pinnedHeads[chainId], nil) || changed
				continue
			}
			changed = chain.settle(pinnedHeads[chainId], kept) || changed
			if next := chain.judgedChain(chainId); next != nil {
				judgedChains[chainId] = next
			}
		}
		judged := []*RecordReadEntry{}
		log.apart = slices.DeleteFunc(log.apart, func(entry *RecordReadEntry) bool {
			if entry.Right == RecordEntryRightJudged {
				judged = append(judged, entry)
				return true
			}
			return false
		})
		log.ordered = append(log.ordered, judged...)
		if changed || len(judged) != 0 {
			log.searchChangedWithLock()
		}
		return judged
	}()
	for _, finding := range findings {
		self.raise(finding.reason, log.logId, &finding.writerId)
	}
	for _, entry := range judged {
		if entry.Kind() == RecordKindErasure && entry.Body != nil {
			self.applyErasureEntry(log, entry)
		}
		if entry.Kind() == RecordKindShownAgain && recordApplyShownAgain != nil {
			recordApplyShownAgain(self, log, entry)
		}
	}
	if maps.EqualFunc(judgedChains, log.judgedChains, (*recordJudgedChain).equal) {
		return nil
	}
	if err := writeRecordJudged(self.chain, log.logId, memberId, self.sidecarId, judgedChains); err != nil {
		return err
	}
	log.judgedChains = judgedChains
	return nil
}

// Whether head is on the chain, all of it below held.
func (self *recordReadChain) holds(head RecordChainHead) bool {
	leaf, held := self.seqLeafs[head.Seq]
	return held && leaf == head.Leaf && head.Seq <= self.head
}

// Marks as judged the entries this device judged before, pinned being the head it pinned and kept what it keeps beside
// it, a chain this one holds or nil, and those another's word judges, and as vouched the others with one above that this
// device judged. True where any changed.
func (self *recordReadChain) settle(pinned RecordChainHead, kept *recordJudgedChain) bool {
	pinnedHeld := self.holds(pinned)
	changed := false
	for seq, entry := range self.unjudged {
		if pinnedHeld && seq <= pinned.Seq || kept != nil && seq <= kept.Seq && (seq < kept.UnjudgedFrom || kept.UnjudgedTo < seq) {
			delete(self.unjudged, seq)
		} else if self.wordSeq < seq {
			continue
		}
		if entry.Right != RecordEntryRightJudged {
			entry.Right = RecordEntryRightJudged
			changed = true
		}
	}
	if kept != nil {
		self.vouchedSeq = max(self.vouchedSeq, kept.VouchedSeq)
	}
	highest := self.head
	for 0 < highest && self.unjudged[highest] != nil {
		highest -= 1
	}
	self.vouchedSeq = max(self.vouchedSeq, highest)
	for seq, entry := range self.unjudged {
		if seq <= self.vouchedSeq && entry.Right == RecordEntryRightUnchecked {
			entry.Right = RecordEntryRightVouched
			changed = true
		}
	}
	return changed
}

// What to keep of the chain past its pinned head, nil where every entry up to its contiguous head is judged, which the
// pin says.
func (self *recordReadChain) judgedChain(writerId Id) *recordJudgedChain {
	from, to := uint64(0), uint64(0)
	for seq := range self.unjudged {
		if self.head < seq {
			continue
		}
		if from == 0 {
			from = seq
		}
		from, to = min(from, seq), max(to, seq)
	}
	if from == 0 {
		return nil
	}
	leaf := self.seqLeafs[self.head]
	return &recordJudgedChain{
		WriterId: writerId, Seq: self.head, Leaf: leaf[:], UnjudgedFrom: from, UnjudgedTo: to, VouchedSeq: self.vouchedSeq,
	}
}

// The contiguous head as far as every entry was judged: what record_pins.go pins, so that an entry this device only read
// never reads as judged after a restart.
func (self *recordReadChain) judgedHead() RecordChainHead {
	seq := self.head
	for unjudged := range self.unjudged {
		seq = min(seq, unjudged-1)
	}
	if seq == 0 {
		return RecordChainHead{}
	}
	return RecordChainHead{Seq: seq, Leaf: self.seqLeafs[seq]}
}
