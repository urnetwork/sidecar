//go:build !ios_extension && !sidecar_http

// The member's active schedule limit at kind 29's effect (§29.10). The writer serializes local
// Program writes and checks the same vault and journal head at append. Another device can still
// publish concurrently. This view cannot reserve a slot across writers or authorize a run.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A new activation would exceed the member's active schedule limit.
var ErrProgramScheduleLimit = errors.New("active program schedule limit reached")

// Other kind-59 states (protocol/program.proto).
const (
	programScheduleStatePaused uint32 = 2
	programScheduleStateOff    uint32 = 3
)

// The signed headers can recover a completed use even where a gap or a missing body prevents
// counting the active schedules. The journal's head is captured with its pending entries.
type programScheduleCatalog struct {
	versions []*programScheduleVersion
	complete bool
	head     RecordChainHead
	revision uint64
	// read while the store's holder was away, from what this device last verified (program_community.go)
	cached bool
	// Approvals no schedule runs on for an entry whose writer's right was not judged, with that writer
	// (programUncheckedApprovals).
	uncheckedApprovals map[Id]Id
	// this writer's session entries that the store had not taken when the vault was read
	sessions []*programJournalSession
}

// An entry with no readable header could conceal a newer grant, a revocation
// or a second root. It cannot be dismissed as a different record kind.
func programScheduleHasHeader(entry *RecordReadEntry) bool {
	return entry != nil && entry.Header != nil && entry.Header.Header != nil
}

// Capture the journal before syncing so a concurrent push appears in at least one view.
// Take the reader's entries, chain checks and completeness together, with a committed
// disposition (including an erasure) taking precedence over the journal.
func programScheduleVersions(ctx context.Context, record *SidecarRecord, vaultId Id) (*programScheduleCatalog, error) {
	return programScheduleVersionsAway(ctx, record, vaultId, false)
}

// programScheduleVersions, and where away is true and the store's holder cannot be reached, what this device last
// verified of the vault, marked cached (programCommunitySync). Only a runner's read takes the cache: a write's limit
// check never does. A read whose journal this device wrote past shows that entry as a gap in its own chain, and is
// taken again: a run reads with no writer lock held while other schedules of its minute write. So is one within a check
// whose one look at the store came before the journal (record_sync_once.go).
func programScheduleVersionsAway(ctx context.Context, record *SidecarRecord, vaultId Id, away bool) (*programScheduleCatalog, error) {
	for {
		catalog, err := programScheduleVersionsOnce(ctx, record, vaultId, away)
		if err != nil || catalog.complete || catalog.cached || ctx.Err() != nil ||
			recordSyncOnceOf(ctx) == nil && !record.writer.wrotePast(vaultId, catalog.head) {
			return catalog, err
		}
		// a check's one look may be from before an entry that this device's journal holds no more
		ctx = withoutRecordSyncOnce(ctx)
	}
}

// One read of programScheduleVersionsAway.
func programScheduleVersionsOnce(ctx context.Context, record *SidecarRecord, vaultId Id, away bool) (*programScheduleCatalog, error) {
	journal := &programJournal{}
	pending, err := programSchedulePending(record, vaultId, journal)
	if err != nil {
		return nil, err
	}
	reader := record.Reader()
	cached := false
	// what this read's own sync left, with no other sync in between
	synced := reader.syncPinned
	if away {
		cached, err = programCommunitySync(ctx, reader, vaultId)
		synced = reader.viewPinned
	}
	if err != nil {
		return nil, err
	}
	catalog := &programScheduleCatalog{head: journal.head, cached: cached}
	auth := record.writer.auth()
	err = synced(ctx, vaultId, func(log *recordReadLog, pins *recordPins) {
		if log == nil {
			return
		}
		catalog.revision = log.searchRevision
		writer := record.writer.sidecarId
		disputed := programScheduleDisputed(log, writer, journal)
		catalog.complete = len(disputed) == 0 && programScheduleChainsComplete(log, pins, writer, journal)
		catalog.uncheckedApprovals = programUncheckedApprovals(log)
		for _, entry := range log.shownWithLock() {
			if !programScheduleHasHeader(entry) {
				catalog.complete = false
				continue
			}
			if entry.Kind() != RecordKindProgramSchedule {
				continue
			}
			if entry.State == RecordEntryForked || entry.State == RecordEntryLost || disputed[entry.Leaf] {
				catalog.complete = false
				continue
			}
			author := recordIdOf(entry.Header.Header.GetWriterSidecarId())
			if _, merged := entry.SourceLogId(); merged {
				// A merge has no verified runner stream at this vault's
				// push pin. Do not infer that evidence from signed ids.
				if _, ordinary := auth.Member(author); !ordinary {
					catalog.complete = false
					continue
				}
			}
			version := &programScheduleVersion{
				writer: author, enclaveWriter: entry.Header.programRunner,
				entryId: entry.EntryId, leaf: entry.Leaf, actionId: bytes.Clone(entry.Header.Header.GetActionId()), writtenMillis: entry.Header.Header.GetTimeMillis(),
				pushTimeMillis: entry.PushTimeMillis, unchecked: entry.Right != RecordEntryRightJudged,
			}
			if entry.State == RecordEntryLive && !entry.BodyInvalid && len(entry.Body) != 0 {
				body := &protocol.ProgramScheduleBody{}
				if proto.Unmarshal(entry.Body, body) == nil {
					version.body = body
				}
			}
			if version.unchecked && version.body == nil && !entry.State.KeyGone() && !entry.BodyInvalid && len(entry.Body) == 0 {
				// its body may come yet and say which schedule it stops
				catalog.complete = false
			}
			catalog.versions = append(catalog.versions, version)
		}
		for _, version := range pending {
			if !disputed[version.leaf] && log.leafEntries[version.leaf] == nil {
				if log.erasedEntryIds[version.entryId] {
					version.body = nil
				}
				catalog.versions = append(catalog.versions, version)
			}
		}
		programScheduleApprovals(auth, log, catalog.versions)
		for _, session := range journal.sessions {
			if !disputed[session.leaf] && log.leafEntries[session.leaf] == nil {
				if log.erasedEntryIds[session.entryId] {
					session.body = nil
				}
				catalog.sessions = append(catalog.sessions, session)
			}
		}
	})
	// a cache proves nothing complete: the holder may hold more
	catalog.complete = catalog.complete && !cached
	return catalog, err
}

// The approvals no schedule runs on for an entry of log whose writer's right was not judged, with that writer: one that
// cancels or denies it, or, where no judged one stands beside it, its request or its approval. The reader's lock is held.
func programUncheckedApprovals(log *recordReadLog) map[Id]Id {
	if len(log.apart) == 0 {
		return nil
	}
	type part struct {
		approvalId Id
		kind       RecordKind
	}
	// a refusal is a part no judged entry takes away
	partOf := func(entry *RecordReadEntry) (part, bool) {
		if len(entry.Body) == 0 {
			return part{}, false
		}
		switch entry.Kind() {
		case RecordKindApproval:
			request, err := ParseStoredApprovalRequest(entry.Body)
			if err != nil {
				return part{}, false
			}
			return part{approvalId: recordIdOf(request.Request.GetApprovalId()), kind: RecordKindApproval}, true
		case RecordKindApprovalDecision:
			decision, err := ParseStoredApprovalDecision(entry.Body)
			if err != nil {
				return part{}, false
			}
			kind := RecordKindApprovalDecision
			if protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
				kind = RecordKindApprovalCancel
			}
			return part{approvalId: recordIdOf(decision.Decision.GetApprovalId()), kind: kind}, true
		case RecordKindApprovalCancel:
			approvalId, ok := recordAnswerApprovalId(entry)
			return part{approvalId: approvalId, kind: RecordKindApprovalCancel}, ok
		}
		return part{}, false
	}
	unchecked := map[part]Id{}
	for _, entry := range log.apart {
		if held, ok := partOf(entry); ok {
			unchecked[held] = recordIdOf(entry.Header.Header.GetWriterSidecarId())
		}
	}
	if len(unchecked) == 0 {
		return nil
	}
	for _, entry := range log.ordered {
		if held, ok := partOf(entry); ok && held.kind != RecordKindApprovalCancel {
			delete(unchecked, held)
		}
	}
	writers := map[Id]Id{}
	for held, writerId := range unchecked {
		writers[held.approvalId] = writerId
	}
	return writers
}

// Recovery can use a signed journal header despite an incomplete read. A known
// contradiction is different. Exclude the conflicting link and the journal suffix
// that depends on it, even when the first conflicting entry is of another kind
// or lies below the journal's first link.
func programScheduleDisputed(log *recordReadLog, writer Id, journal *programJournal) map[[sha256.Size]byte]bool {
	disputed := map[[sha256.Size]byte]bool{}
	chain := log.writerChains[writer]
	var pin RecordChainHead
	if log.pins != nil {
		pin = log.pins.writerHeads[writer]
	}
	for _, link := range journal.entries {
		seq, leaf := link.head.Seq, link.head.Leaf
		conflict := pin.Seq == seq && pin.Leaf != leaf || pin.Seq == seq-1 && pin.Leaf != link.previous
		if chain != nil {
			at, seen := chain.seqLeafs[seq]
			before, held := chain.seqLeafs[seq-1]
			conflict = conflict || seen && at != leaf || held && before != link.previous ||
				chain.forkedLeafs[leaf] || chain.forkedLeafs[link.previous] || chain.forksUpTo(seq)
		}
		if conflict || len(disputed) != 0 {
			disputed[leaf] = true
		}
	}
	return disputed
}

// A missing link, even of another kind, might conceal a newer schedule. A pin by itself
// can locate a writer's head after compaction but cannot recover the missing entries. pins are every writer's, as
// viewPinned reads them.
func programScheduleChainsComplete(log *recordReadLog, pins *recordPins, writer Id, journal *programJournal) bool {
	if !log.complete || pins == nil {
		return false
	}
	for id, pin := range pins.streamVersions {
		if log.streamVersions[id] < pin {
			return false
		}
	}
	for id, chain := range log.writerChains {
		if chain.head < chain.highest() || len(chain.forkedLeafs) != 0 ||
			id != writer && programVerifiedHead(log, chain, RecordChainHead{}).Seq != chain.head {
			return false
		}
	}
	for id, pin := range pins.writerHeads {
		if chain := log.writerChains[id]; chain == nil || chain.head < pin.Seq || chain.seqLeafs[pin.Seq] != pin.Leaf {
			return false
		}
	}
	history := programHistory{}
	return history.addJournal(log, writer, journal) && !history.journalPinned
}

// The program history check syncs the vault again. Hold a new write if that sync discovered
// anything (errProgramScheduleMoved), or if the device no longer reads this vault. A retry takes
// both views again.
func (self *programScheduleCatalog) admit(ctx context.Context, store *ProgramStore, vaultId Id,
	schedule *ProgramStandingSchedule) (*programScheduleVersion, error) {
	current := false
	err := store.record.Reader().viewSynced(ctx, vaultId, nil, func(log *recordReadLog) {
		current = log != nil && log.complete && log.searchRevision == self.revision
	})
	if err != nil {
		return nil, err
	}
	if id, err := store.readableVault(); err != nil || id != vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	switch {
	case !self.complete:
		return nil, ErrProgramStandingHistoryUnproved
	case !current:
		// after a whole read, a log with entries unread is one that another sync, cut off, has begun to read
		return nil, errProgramScheduleMoved
	}
	heads, err := self.heads()
	if err != nil {
		return nil, err
	}
	previous := heads[schedule.ScheduleId]
	if previous != nil && !bytes.Equal(previous.body.GetProgramId(), schedule.ProgramId[:]) {
		return nil, fmt.Errorf("%w: %w: schedule belongs to another program", ErrSidecarEffectNotDone, ErrProgramVersionConflict)
	}
	active := 0
	for id, version := range heads {
		if id != schedule.ScheduleId && version.body.GetState() == programScheduleStateActive {
			active++
		}
	}
	if store.settings.ScheduleMaxCount <= active {
		return nil, errors.Join(ErrSidecarEffectNotDone, ErrProgramScheduleLimit)
	}
	return previous, nil
}

// The versions the schedules' lines are proved over, those that can only stop their own schedule, and those that a version
// written at the same time overtook (programScheduleOneLine).
func (self *programScheduleCatalog) lines() (line []*programScheduleVersion, loose []*programScheduleVersion, overtaken []*programScheduleVersion) {
	line, loose = recordVersionLines(self.versions, func(version *programScheduleVersion) recordVersionLink {
		return recordVersionLink{entryId: version.entryId, replaces: recordIdOf(version.body.GetReplaces()), unchecked: version.unchecked}
	})
	line, overtaken = programScheduleOneLine(line)
	return line, loose, overtaken
}

// This version as the head of a schedule that writerId's unchecked entry stops, zero for a judged one that was overtaken:
// off, until a person approves it again.
func (self *programScheduleVersion) stoppedBy(writerId Id) *programScheduleVersion {
	stopped := *self
	stopped.body = proto.Clone(self.body).(*protocol.ProgramScheduleBody)
	stopped.body.State, stopped.uncheckedWriter = programScheduleStateOff, writerId
	return &stopped
}

// Each schedule must have one unbroken line of versions of the same program, in any
// arrival order. A branch that programScheduleOneLine can't settle, or a missing body,
// could hide a different state or last fire.
// A schedule that a version or an approval not judged stops is off and names its writer; it stops no other.
func (self *programScheduleCatalog) heads() (map[Id]*programScheduleVersion, error) {
	entries := map[Id]*programScheduleVersion{}
	replaced := map[Id]bool{}
	line, loose, overtaken := self.lines()
	for _, version := range line {
		body := version.body
		if version.entryId == (Id{}) || entries[version.entryId] != nil || body == nil ||
			len(body.GetScheduleId()) != len(Id{}) || recordIdOf(body.GetScheduleId()) == (Id{}) ||
			len(body.GetProgramId()) != len(Id{}) || recordIdOf(body.GetProgramId()) == (Id{}) {
			return nil, ErrProgramStandingHistoryUnproved
		}
		switch body.GetState() {
		case programScheduleStateActive, programScheduleStatePaused, programScheduleStateOff:
		default:
			return nil, ErrProgramStandingHistoryUnproved
		}
		entries[version.entryId] = version
		if prior := body.GetReplaces(); len(prior) != 0 {
			if len(prior) != len(Id{}) || replaced[recordIdOf(prior)] {
				return nil, ErrProgramStandingHistoryUnproved
			}
			replaced[recordIdOf(prior)] = true
		}
	}
	heads := map[Id]*programScheduleVersion{}
	activations := map[Id]*programScheduleVersion{}
	remaining := len(entries)
	for id, version := range entries {
		if replaced[id] {
			continue
		}
		schedule := recordIdOf(version.body.GetScheduleId())
		if heads[schedule] != nil {
			return nil, ErrProgramStandingHistoryUnproved
		}
		heads[schedule] = version
		chain := []*programScheduleVersion{}
		for {
			chain = append(chain, version)
			remaining--
			prior := version.body.GetReplaces()
			if len(prior) == 0 {
				break
			}
			version = entries[recordIdOf(prior)]
			if version == nil || recordIdOf(version.body.GetScheduleId()) != schedule ||
				!bytes.Equal(version.body.GetProgramId(), heads[schedule].body.GetProgramId()) {
				return nil, ErrProgramStandingHistoryUnproved
			}
		}
		if !programCheckRunnerWriters(chain) {
			return nil, ErrProgramStandingHistoryUnproved
		}
		for _, version := range chain {
			if !bytes.Equal(version.body.GetApprovalId(), chain[0].body.GetApprovalId()) {
				break
			}
			activations[schedule] = version
		}
	}
	if remaining != 0 {
		// A cycle has no head.
		return nil, ErrProgramStandingHistoryUnproved
	}
	for schedule, head := range heads {
		if writerId, unchecked := self.uncheckedApprovals[recordIdOf(head.body.GetApprovalId())]; unchecked && head.body.GetState() != programScheduleStateOff {
			heads[schedule] = head.stoppedBy(writerId)
		}
	}
	for schedule, version := range programScheduleStops(loose) {
		head := heads[schedule]
		if head == nil && version.body.GetState() == programScheduleStateOff {
			// off by the person's own act, as far as this device can tell: nothing waits for them
			heads[schedule] = version
		} else if head == nil {
			heads[schedule] = version.stoppedBy(version.writer)
		} else if activations[schedule].pushTimeMillis <= version.pushTimeMillis && head.body.GetState() != programScheduleStateOff {
			heads[schedule] = head.stoppedBy(version.writer)
		}
	}
	for _, version := range overtaken {
		replaced[recordIdOf(version.body.GetReplaces())] = true
	}
	for _, version := range overtaken {
		schedule := recordIdOf(version.body.GetScheduleId())
		if head := heads[schedule]; head != nil && !replaced[version.entryId] && version.body.GetState() == programScheduleStateOff &&
			head.body.GetState() != programScheduleStateOff && activations[schedule].pushTimeMillis <= version.pushTimeMillis {
			// the person's last act on that device, which nothing they approved since takes back
			heads[schedule] = head.stoppedBy(Id{})
		}
	}
	return heads, nil
}

// The newest of the loose versions of each schedule they name. One whose body does not read names none.
func programScheduleStops(loose []*programScheduleVersion) map[Id]*programScheduleVersion {
	replaced := map[Id]bool{}
	for _, version := range loose {
		replaced[recordIdOf(version.body.GetReplaces())] = true
	}
	stops := map[Id]*programScheduleVersion{}
	for _, version := range loose {
		if replaced[version.entryId] || len(version.body.GetScheduleId()) != len(Id{}) || len(version.body.GetProgramId()) != len(Id{}) {
			continue
		}
		schedule := recordIdOf(version.body.GetScheduleId())
		held := stops[schedule]
		if held == nil || cmp.Or(cmp.Compare(held.pushTimeMillis, version.pushTimeMillis), held.entryId.Cmp(version.entryId)) < 0 {
			stops[schedule] = version
		}
	}
	return stops
}
