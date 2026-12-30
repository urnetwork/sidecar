//go:build !ios_extension && !sidecar_http

// The history rewrite (DESIGN-COMPUTE §37.9; RECORD.md sections 6.4 and 8; QD-1937, QD-2021; INTEGRATION.md SCRUB-4):
// a value the person redacts leaves every entry of their vault that held it, on every device, by code alone.
//
//	who       one device at a time: one of the person's that may erase in the vault, an admin of it. The device that
//	          decided goes first, then the others by their ids, each after another ScrubSettings.RewriteTakeoverTimeout,
//	          so a device that went away mid-way is taken over. Two that race both write: the newest replacement
//	          stands and the other is erased as well
//	scans     every body its reader can open, those filed apart fetched and dropped one by one. What the last finished
//	          scan read, and what a device sealed after it confirmed the decision, is not read again. No posting is
//	          kept: they only ever narrowed the scan
//	rewrites  each entry that holds the value, in any form §37.5 decodes, by a kind-63 replacement (record_redacted.go):
//	          its text with the marker, its hashes taken again (scrub_record.go). A session's part goes whole, its
//	          pieces together (record_redacted.go's parts row) and the nodes that name it after them, and a node that
//	          repeats a rewritten one after it. Of a part with a piece that never comes, its body dropped or its writer
//	          stopped before it, each piece that holds the value goes by itself, as a part of one piece
//	reasoning a provider's encrypted reasoning cannot be matched, so it goes from every entry of a run at or after the
//	          first that held the value
//	erases    once a replacement landed and reads back, the old body's key, under the erasure id the replacement names,
//	          reason 5. That order loses nothing: a crash between the two leaves the replacement, which names what is
//	          still to erase
//	leaves    an entry of a kind no replacement takes keeps the redaction open and is counted, never passed over
//	memory    the person's memory is a file of the vault beside its record: scrub_rewrite_memory.go's
//
// Nothing here logs, counts or writes anything of a value but its marker.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A replacement did not read back as it was written, so nothing it stands for is erased.
var errScrubReadBack = errors.New("redaction: a replacement does not read back")

// A RecordAuthView that can tell every device and enclave a vault's history is held on (DESIGN-COMPUTE §37.9's confirms
// row). A view that cannot leaves a redaction's rewrite undone and pending.
type RecordHistoryHolders interface {
	// The owner's devices and enclaves that hold repoId's bodies now, nil for a repo no person owns.
	HistoryHolders(repoId Id) []Id
}

var _ RecordHistoryHolders = (*configRecordAuth)(nil)

// The holders of vault's history at auth's time, by id, false where auth cannot tell them.
func scrubHolders(auth RecordAuthView, vault Id) ([]scrubHolder, bool) {
	view, ok := auth.(RecordHistoryHolders)
	if !ok {
		return nil, false
	}
	holders := []scrubHolder{}
	for _, id := range view.HistoryHolders(vault) {
		holders = append(holders, scrubHolder{id: id, admin: !scrubEnclave(auth, id) && recordEraseAdmin(auth, id, vault) == nil})
	}
	slices.SortFunc(holders, func(a scrubHolder, b scrubHolder) int { return a.id.Cmp(b.id) })
	return holders, 0 < len(holders)
}

// See RecordHistoryHolders: every device and enclave that holds what repoId's owner seals to their own, at this view's
// time: the owner's consented devices, a page Worker aside, which keeps nothing, and the standing incarnations of their
// agents' enclave. A revoked or removed one is none.
func (self *configRecordAuth) HistoryHolders(repoId Id) []Id {
	repo := self.acl.repos[repoId]
	if repo == nil || repo.deleted || repo.ownerId == (Id{}) {
		return nil
	}
	holders := []Id{}
	for _, sidecarId := range self.state.SidecarIds() {
		row := self.state.SidecarRow(sidecarId)
		if row.GetRevokedAt() != 0 {
			continue
		}
		if _, worker := configPageWorkerMember(row, self.state.TimeMs()); worker {
			continue
		}
		if deviceSealHolder(self.acl, sidecarId, repo.ownerId, self.at) {
			holders = append(holders, sidecarId)
		}
	}
	return holders
}

// One device's rewrite of one vault's history.
type scrubRewrite struct {
	record *SidecarRecord
	vault  Id
	// the reader's log and its revision the last finished scan read
	log      *recordReadLog
	revision uint64
	// what the scans so far looked for, and each entry they read by what held its body then
	values  map[string]bool
	scanned map[Id]Id
	// each entry a scan of this process found a value in, by value: a copy keeps no marker that says so afterwards
	placed map[string]map[Id]bool
	// the erasures that did not finish, by id, those this device's journals hold among them (finish): nothing counts as
	// gone until each did
	unmade map[Id]*RecordEraseArgs
	// those among them the search index has no room for, each with when it is tried again
	refused map[Id]time.Time
	// the erasures of any other reason that stood open once a scan that had something new to look for ended: no scan reads
	// what they took, which may have held a value, and the search index may list it still. One begun later took nothing the
	// scan did not read first, so an expiry a day holds no redaction up for good
	awaited map[Id]bool
	// the confirmations the last finished scan read past
	passed map[Id]bool
	// the person's memory, a file of the vault beside its record (scrub_rewrite_memory.go); nil for a record no Sidecar
	// holds
	memory *scrubMemory
}

// What a pass came to.
type scrubRewritten struct {
	// every body it had to read was read, and none is left that a replacement could stand for
	finished bool
	// by value: the entries it was found in, and those among them no replacement takes
	places map[string]map[Id]bool
	left   map[string]map[Id]bool
	// the entries encrypted reasoning went from, those of earlier passes too
	reasoning       map[Id]bool
	reasoningCounts map[string]int
	// a body it needs is not whole here yet: the next pass reads it again
	unsettled bool
	// another device's replacement stands where this pass wrote one, or an erasure took the entry as it wrote: the next pass
	// reads the one, and erases what this one wrote for the other
	raced bool
	// evs's time for the newest push it knew of
	readMillis int64
	// the erasures it made
	erasureIds []Id
}

// One node of a session, as the pieces and nodes that hang on it need it.
type scrubRewriteNode struct {
	nodeId     Id
	sameAs     Id
	itemSha256 []byte
	parts      []*protocol.SessionPart
}

// One piece of a session's part.
type scrubRewritePiece struct {
	partSha256 [sha256.Size]byte
	index      int
	count      int
}

// One replacement ready to be written.
type scrubRewriteJob struct {
	row  *recordRewriteRow
	body []byte
	// encrypted reasoning went from the entry, now or before
	reasoning bool
}

// One pass over the vault.
type scrubRewritePass struct {
	*scrubRewrite
	ctx    context.Context
	list   *RedactionList
	values map[string]*RedactionEntry
	rows   map[Id]*recordRewriteRow
	marks  *recordRedactedMarks
	result *scrubRewritten

	nodes  map[Id]*scrubRewriteNode
	pieces map[Id]*scrubRewritePiece
	// the first time a run held a value: its reasoning may have come through the value from then on
	runs map[Id]int64
	// entries with a provider's encrypted reasoning
	opaque map[Id]bool
	// what to rewrite
	targets map[Id]bool
	// each rewritten node's new item hash, by node id
	nodeHashes map[Id][]byte
}

// How the marker of a value starts and ends: the start of its keyed hash, which its entry's id is (record_redact.go).
func scrubMarkerEnd(id string) string {
	return ":" + id[:min(2*redactMarkerHashByteCount, len(id))] + "]"
}

// How long this device waits after a redaction's own time before it rewrites, and false where it may not at all: the
// file's who row. firstId is the device that decided last.
func scrubRewriteTurn(holders []scrubHolder, self Id, firstId Id, timeout time.Duration) (time.Duration, bool) {
	turn, found := 0, false
	for _, holder := range holders {
		if !holder.admin {
			continue
		}
		if holder.id == self {
			found = true
		} else if holder.id == firstId || holder.id.Cmp(self) < 0 && self != firstId {
			turn += 1
		}
	}
	return time.Duration(turn) * timeout, found
}

// Finishes every erasure a replacement in the vault names and nobody made: this device's own at once, one an earlier pass
// or process of it began among them, another's once it had its time. Answers the erasures it made.
func (self *scrubRewrite) finish(ctx context.Context, now time.Time, settings *ScrubSettings) ([]Id, error) {
	made := []Id{}
	begun, _, err := self.record.Eraser().redactionsBegun(self.vault)
	if err != nil {
		return made, err
	}
	for _, args := range begun {
		self.leaveUnmade(args)
	}
	for _, erasureId := range slices.SortedFunc(maps.Keys(self.unmade), Id.Cmp) {
		if now.Before(self.refused[erasureId]) {
			continue
		}
		done, err := self.erase(ctx, self.unmade[erasureId])
		if err != nil {
			return made, err
		}
		if done {
			made = append(made, erasureId)
		}
	}
	for _, owed := range self.record.reader.redactionsOwed(self.vault) {
		if owed.writerId != self.record.writer.sidecarId && now.Before(time.UnixMilli(owed.sinceMillis).Add(settings.RewriteTakeoverTimeout)) {
			continue
		}
		for batch := range slices.Chunk(owed.entryIds, settings.RewriteBatchCount) {
			args := &RecordEraseArgs{LogId: self.vault, EntryIds: batch, Reason: RecordErasureReasonRedaction, Source: owed.source}
			args.ErasureId = &owed.erasureId
			if owed.superseded {
				erasureId, err := self.record.writer.drawId()
				if err != nil {
					return made, err
				}
				args.ErasureId = &erasureId
			}
			done, err := self.erase(ctx, args)
			if err != nil {
				return made, err
			}
			if done {
				made = append(made, *args.ErasureId)
			}
		}
	}
	return made, nil
}

// Whether an erasure of a redaction in the vault has more to do, those of made aside where this device finished them: its
// entries may still open, or the search index still list them. Another device's replacement owes one too, until its
// writer made it, or this device did once the writer had its time. So does an erasure of another reason among those
// awaited, and an erased entry a copy of which still opens.
func (self *scrubRewrite) erasing(made []Id) (bool, error) {
	begun, waits, err := self.record.Eraser().redactionsBegun(self.vault)
	if err != nil {
		return true, err
	}
	reader := self.record.reader
	return waits || 0 < len(begun) || 0 < len(self.unmade) || 0 < len(reader.redactionsOwed(self.vault)) ||
		slices.ContainsFunc(reader.erasuresOpen(self.vault), func(open recordOpenErasure) bool {
			return (open.redaction || self.awaited[open.erasureId]) && !slices.Contains(made, open.erasureId)
		}) || reader.erasedStanding(self.vault), nil
}

// Takes the erasures open as a scan ended as awaited where uncovered, the confirmations by value that its sweep is to name,
// holds one no finished scan read past. Answers those confirmations.
func (self *scrubRewrite) await(uncovered map[string][]Id) map[Id]bool {
	ids := map[Id]bool{}
	for _, confirmIds := range uncovered {
		for _, id := range confirmIds {
			ids[id] = true
		}
	}
	if !slices.ContainsFunc(slices.Collect(maps.Keys(ids)), func(id Id) bool { return !self.passed[id] }) {
		return ids
	}
	if self.awaited == nil {
		self.awaited = map[Id]bool{}
	}
	// an erasure this device is making took its entries from the scan at once, and is read as open before this is free
	self.record.eraseLock.Lock()
	defer self.record.eraseLock.Unlock()
	for _, open := range self.record.reader.erasuresOpen(self.vault) {
		self.awaited[open.erasureId] = true
	}
	return ids
}

// How many entries an erasure the search index has no room for took the replacements of (erase).
func (self *scrubRewrite) refusedCount() int {
	count := 0
	for erasureId := range self.refused {
		if args := self.unmade[erasureId]; args != nil {
			count += len(args.EntryIds)
		}
	}
	return count
}

// Whether the last finished scan looked for all of values in log as it stands at revision.
func (self *scrubRewrite) current(log *recordReadLog, revision uint64, values map[string]*RedactionEntry) bool {
	for id := range values {
		if !self.values[id] {
			return false
		}
	}
	return self.scanned != nil && self.log == log && self.revision == revision
}

// Makes one erasure, kept as unmade until it is through: a refused one leaves its entries' keys standing while this
// device's reader counts them erased already. False with no error for one the search index has no room for, as in a run
// of more turns than one erasure takes: it holds up no other, is tried again a RetryInterval on, and the person reads of it.
func (self *scrubRewrite) erase(ctx context.Context, args *RecordEraseArgs) (bool, error) {
	self.leaveUnmade(args)
	eraser := self.record.Eraser()
	_, err := eraser.Erase(ctx, args)
	if errors.Is(err, ErrRecordEraseTooLarge) {
		if self.refused == nil {
			self.refused = map[Id]time.Time{}
		}
		self.refused[*args.ErasureId] = self.record.writer.clock.Now().Add(eraser.settings.RetryInterval)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	delete(self.unmade, *args.ErasureId)
	delete(self.refused, *args.ErasureId)
	return true, nil
}

// Keeps args as an erasure still to make.
func (self *scrubRewrite) leaveUnmade(args *RecordEraseArgs) {
	if self.unmade == nil {
		self.unmade = map[Id]*RecordEraseArgs{}
	}
	self.unmade[*args.ErasureId] = args
}

// Has the scans look for values: from the start where one of them is new.
func (self *scrubRewrite) lookFor(values map[string]*RedactionEntry) {
	if self.scanned != nil && !slices.ContainsFunc(slices.Collect(maps.Keys(values)), func(id string) bool { return !self.values[id] }) {
		return
	}
	self.values, self.scanned = map[string]bool{}, map[Id]Id{}
	for id := range values {
		self.values[id] = true
	}
}

// Which of values a body this device holds still shows as written, in an entry a replacement could stand for. It
// fetches nothing and writes nothing.
func (self *scrubRewrite) standing(ctx context.Context, list *RedactionList, values map[string]*RedactionEntry) (map[string]bool, error) {
	self.lookFor(values)
	pass := &scrubRewritePass{
		scrubRewrite: self, ctx: ctx, list: list, values: values, rows: map[Id]*recordRewriteRow{},
		result: &scrubRewritten{places: map[string]map[Id]bool{}, left: map[string]map[Id]bool{}},
		nodes:  map[Id]*scrubRewriteNode{}, pieces: map[Id]*scrubRewritePiece{}, runs: map[Id]int64{},
		opaque: map[Id]bool{}, targets: map[Id]bool{},
	}
	for id := range values {
		pass.result.places[id], pass.result.left[id] = map[Id]bool{}, map[Id]bool{}
	}
	looks := map[Id]bool{}
	for _, row := range self.record.reader.rewriteRows(self.vault) {
		pass.rows[row.rootId] = row
		if self.scanned[row.rootId] != row.tipId {
			looks[row.rootId] = true
		}
	}
	if err := self.record.reader.visitHeldBodies(ctx, self.vault, list.Settings().RewriteBodyCount, looks, func(entryId Id, body []byte) error {
		if pass.look(pass.rows[entryId], body) && !pass.targets[entryId] {
			self.scanned[entryId] = pass.rows[entryId].tipId
		}
		return nil
	}); err != nil {
		return nil, err
	}
	standing := map[string]bool{}
	for id, places := range pass.result.places {
		standing[id] = len(pass.result.left[id]) < len(places)
	}
	return standing, nil
}

// One pass: looks through what may still hold one of values, and rewrites what does. The last finished scan read all that
// was pushed before sinceMillis by evs's time, 0 for none; clean says after which confirmation a writer's entries hold no value.
func (self *scrubRewrite) run(ctx context.Context, list *RedactionList, values map[string]*RedactionEntry, sinceMillis int64,
	clean map[Id]scrubConfirm) (*scrubRewritten, error) {
	settings, reader := list.Settings(), self.record.reader
	self.lookFor(values)
	testHookBarrier("scrub.rewrite.scan", "")
	markers := []string{}
	for id := range values {
		markers = append(markers, scrubMarkerEnd(id))
	}
	pass := &scrubRewritePass{
		scrubRewrite: self, ctx: ctx, list: list, values: values,
		rows: map[Id]*recordRewriteRow{}, marks: reader.redactedMarks(self.vault, settings.RewriteBodyCount, markers),
		result: &scrubRewritten{places: map[string]map[Id]bool{}, left: map[string]map[Id]bool{}, reasoning: map[Id]bool{}, reasoningCounts: map[string]int{}},
		nodes:  map[Id]*scrubRewriteNode{}, pieces: map[Id]*scrubRewritePiece{}, runs: map[Id]int64{},
		opaque: map[Id]bool{}, targets: map[Id]bool{}, nodeHashes: map[Id][]byte{},
	}
	for id := range values {
		pass.result.places[id], pass.result.left[id] = map[Id]bool{}, map[Id]bool{}
		maps.Copy(pass.result.places[id], pass.marks.marked[scrubMarkerEnd(id)])
		maps.Copy(pass.result.places[id], self.placed[id])
	}
	looks, readMillis := map[Id]bool{}, int64(0)
	for _, row := range reader.rewriteRows(self.vault) {
		pass.rows[row.rootId] = row
		if row.reasoningDropped {
			pass.result.reasoning[row.rootId] = true
		}
		if row.redactedMillis != 0 && row.runId != (Id{}) {
			pass.held(row.runId, row.timeMillis)
		}
		// what holds the body now is judged, not the entry: a replacement another device made for another value, before it
		// knew of these, may hold them again
		readMillis = max(readMillis, row.tipPushTimeMillis)
		confirm, confirmed := clean[row.tipWriterId]
		if self.scanned[row.rootId] == row.tipId ||
			// an entry the redactor passed just before the confirmation may be sealed just after it
			confirmed && confirm.seq < row.tipSeq && confirm.timeMillis+settings.RewriteTakeoverTimeout.Milliseconds() < row.tipTimeMillis ||
			row.tipPushTimeMillis != 0 && row.tipPushTimeMillis < sinceMillis-settings.RewriteScanOverlapTimeout.Milliseconds() {
			continue
		}
		looks[row.rootId] = true
	}
	pass.result.readMillis = readMillis
	unread := len(looks)
	if err := reader.visitBodies(ctx, self.vault, settings.RewriteBodyCount, looks, func(entryId Id, body []byte) error {
		if pass.look(pass.rows[entryId], body) {
			unread -= 1
			self.scanned[entryId] = pass.rows[entryId].tipId
		}
		return nil
	}); err != nil {
		return pass.result, err
	}
	if err := pass.gather(looks); err != nil {
		return pass.result, err
	}
	self.placed = map[string]map[Id]bool{}
	for id, places := range pass.result.places {
		self.placed[id] = maps.Clone(places)
	}
	if err := pass.rewrite(); err != nil {
		// how far it came is in the vault, not here: the next pass looks through it all again
		self.scanned = nil
		return pass.result, err
	}
	for id := range values {
		pass.result.reasoningCounts[id] = pass.reasoningCount(id)
	}
	if self.memory != nil {
		memory, err := self.memory.rewrite(ctx, list, values, self.record.writer.drawId)
		for id := range values {
			maps.Copy(pass.result.places[id], memory.places[id])
			maps.Copy(pass.result.left[id], memory.left[id])
		}
		if err != nil {
			return pass.result, err
		}
	}
	pass.result.finished = unread == 0 && !pass.result.unsettled && !pass.result.raced
	for _, left := range pass.result.left {
		pass.result.finished = pass.result.finished && len(left) == 0
		for entryId := range left {
			delete(self.scanned, entryId)
		}
	}
	if pass.result.unsettled {
		self.scanned = nil
	}
	return pass.result, nil
}

// Notes that a run held a value at timeMillis.
func (self *scrubRewritePass) held(runId Id, timeMillis int64) {
	if first, held := self.runs[runId]; !held || timeMillis < first {
		self.runs[runId] = timeMillis
	}
}

// Reads one body for the values. Whether it could be read.
func (self *scrubRewritePass) look(row *recordRewriteRow, body []byte) bool {
	if row == nil || body == nil {
		return false
	}
	hits := map[string]int{}
	history := scrubHistory{RedactionList: self.list, keepReasoning: true, hits: hits}
	if _, _, err := history.projectHistoryFields(row.kind, body); err != nil {
		return false
	}
	switch row.kind {
	case RecordKindSessionEntry:
		node := &protocol.SessionEntryBody{}
		if proto.Unmarshal(body, node) != nil {
			return false
		}
		held := &scrubRewriteNode{nodeId: recordIdOf(node.GetNodeId()), sameAs: recordIdOf(node.GetSameAs()), itemSha256: node.GetItemSha256()}
		for _, part := range node.GetParts() {
			if !part.GetOmitted() {
				held.parts = append(held.parts, part)
			}
		}
		if held.sameAs != (Id{}) || len(held.parts) != 0 {
			self.nodes[row.rootId] = held
		}
	case RecordKindSessionBlob:
		piece := &protocol.SessionBlobBody{}
		if proto.Unmarshal(body, piece) != nil || len(piece.GetPartSha256()) != sha256.Size {
			return false
		}
		self.pieces[row.rootId] = &scrubRewritePiece{
			partSha256: [sha256.Size]byte(piece.GetPartSha256()), index: int(piece.GetIndex()), count: int(piece.GetCount()),
		}
	}
	if scrubMayHoldReasoning(body) {
		self.opaque[row.rootId] = true
	}
	self.found(row, hits)
	return true
}

// Notes the values found in row's body, and that it is to be rewritten where one of them is.
func (self *scrubRewritePass) found(row *recordRewriteRow, hits map[string]int) {
	replaced, _ := recordRedactedKind(row.kind)
	for id := range hits {
		entry := self.values[id]
		if entry == nil {
			// masked wherever it is met, and never written since the list first saw it
			continue
		}
		self.result.places[id][row.rootId] = true
		if !replaced {
			self.result.left[id][row.rootId] = true
			continue
		}
		self.targets[row.rootId] = true
		if row.runId != (Id{}) {
			self.held(row.runId, row.timeMillis)
		}
	}
}

// Whether a body may carry a provider's encrypted reasoning, by the names of the fields that hold it
// (scrubReasoningField). The rewrite itself reads the fields.
func scrubMayHoldReasoning(body []byte) bool {
	lower := bytes.ToLower(body)
	return bytes.Contains(lower, []byte("encrypted")) || bytes.Contains(lower, []byte("sidecarplanreasoning")) ||
		bytes.Contains(lower, []byte("sidecar_plan_carry"))
}

// Rewrites what the scan found: the parts of sessions first, then their nodes, then the nodes that repeat those, then
// every other entry; and erases the pieces of a reasoning nothing names any more.
func (self *scrubRewritePass) rewrite() error {
	if err := self.assembled(); err != nil {
		return err
	}
	for entryId := range self.opaque {
		row := self.rows[entryId]
		first, held := self.runs[row.runId]
		if !held || row.timeMillis < first || row.kind == RecordKindSessionBlob {
			continue
		}
		if replaced, _ := recordRedactedKind(row.kind); replaced {
			self.targets[entryId] = true
		}
	}
	parts, err := self.rewriteParts()
	if err != nil {
		return err
	}
	// a node whose part's pieces were rewritten names them by their new hash, those a pass that stopped rewrote too
	moved := map[Id]map[string]*protocol.SessionPart{}
	dropped := map[Id]bool{}
	for entryId, node := range self.nodes {
		for _, part := range node.parts {
			if scrubReasoningPointer(part.GetPointer()) {
				if self.targets[entryId] {
					for _, id := range part.GetBlobEntryIds() {
						dropped[recordIdOf(id)] = true
					}
				}
				continue
			}
			now := parts[[sha256.Size]byte(part.GetSha256())]
			if now == nil {
				now = self.standing(part)
			}
			if now == nil || bytes.Equal(now.GetSha256(), part.GetSha256()) {
				continue
			}
			if moved[entryId] == nil {
				moved[entryId] = map[string]*protocol.SessionPart{}
			}
			moved[entryId][part.GetPointer()] = now
			self.targets[entryId] = true
		}
	}
	for entryId, node := range self.nodes {
		if self.targets[entryId] {
			continue
		}
		for _, part := range node.parts {
			for _, id := range part.GetBlobEntryIds() {
				// a node before the value was there still names it
				delete(dropped, recordIdOf(id))
			}
		}
	}
	// the pieces go before the nodes that name them, so a pass that stops between finds them named still
	alone := slices.DeleteFunc(slices.SortedFunc(maps.Keys(dropped), Id.Cmp), func(id Id) bool {
		row := self.rows[id]
		return row == nil || row.tipId != row.rootId
	})
	for batch := range slices.Chunk(alone, self.list.Settings().RewriteBatchCount) {
		if err := self.replace(nil, batch); err != nil {
			return err
		}
	}
	if err := self.rewriteKinds(func(row *recordRewriteRow) bool {
		node := self.nodes[row.rootId]
		return row.kind == RecordKindSessionEntry && (node == nil || node.sameAs == (Id{}))
	}, moved, nil); err != nil {
		return err
	}
	hashes := map[Id][]byte{}
	for entryId, node := range self.nodes {
		if node.sameAs == (Id{}) {
			continue
		}
		hash := self.nodeHashes[node.sameAs]
		if hash == nil {
			hash = self.marks.nodes[node.sameAs]
		}
		if hash != nil && !bytes.Equal(hash, node.itemSha256) {
			hashes[entryId], self.targets[entryId] = hash, true
		}
	}
	if err := self.rewriteKinds(func(row *recordRewriteRow) bool {
		return row.kind == RecordKindSessionEntry
	}, moved, hashes); err != nil {
		return err
	}
	return self.rewriteKinds(func(row *recordRewriteRow) bool {
		return row.kind != RecordKindSessionBlob
	}, nil, nil)
}

// The part as its pieces stand rewritten by an earlier pass, nil where they do not all stand so.
func (self *scrubRewritePass) standing(part *protocol.SessionPart) *protocol.SessionPart {
	now := &protocol.SessionPart{}
	for _, id := range part.GetBlobEntryIds() {
		piece := self.marks.pieces[recordIdOf(id)]
		if piece == nil || now.Sha256 != nil && !bytes.Equal(now.Sha256, piece.partSha256) {
			return nil
		}
		now.Sha256, now.Size = piece.partSha256, now.Size+piece.size
	}
	if now.Sha256 == nil {
		return nil
	}
	return now
}

// The pieces read that are of one writer's one part, each index's entries, by the first piece's place.
type scrubRewritePart struct {
	writerId Id
	runId    Id
	sha256   [sha256.Size]byte
	count    int
	entries  map[int][]Id
}

// The parts in pieces, by who wrote them, in which run.
func (self *scrubRewritePass) partsOf(takes func(piece *scrubRewritePiece) bool) []*scrubRewritePart {
	type key struct {
		writerId Id
		runId    Id
		sha256   [sha256.Size]byte
		count    int
	}
	parts := map[key]*scrubRewritePart{}
	for entryId, piece := range self.pieces {
		if !takes(piece) {
			continue
		}
		row := self.rows[entryId]
		at := key{writerId: row.writerId, runId: row.runId, sha256: piece.partSha256, count: piece.count}
		if parts[at] == nil {
			parts[at] = &scrubRewritePart{writerId: row.writerId, runId: row.runId, sha256: piece.partSha256, count: piece.count, entries: map[int][]Id{}}
		}
		parts[at].entries[piece.index] = append(parts[at].entries[piece.index], entryId)
	}
	return slices.SortedFunc(maps.Values(parts), func(a *scrubRewritePart, b *scrubRewritePart) int {
		return cmp.Or(bytes.Compare(a.sha256[:], b.sha256[:]), a.first().Cmp(b.first()))
	})
}

// The lowest entry id of the part's pieces.
func (self *scrubRewritePart) first() Id {
	first, found := Id{}, false
	for _, ids := range self.entries {
		for _, id := range ids {
			if !found || id.Cmp(first) < 0 {
				first, found = id, true
			}
		}
	}
	return first
}

// The part's pieces as they are replaced together, one unit for each time its writer wrote it whole, since a pass may stop
// before any of them. A writer that stopped between two pieces wrote the part again from the first: what it left goes with
// the last unit and before the pieces of it, which alone make that one whole, so a pass that stops among them leaves the
// part as it was.
func (self *scrubRewritePass) copiesOf(part *scrubRewritePart) [][]Id {
	if part.count == 1 {
		// each stands by itself
		return [][]Id{part.entries[0]}
	}
	whole := len(part.entries[0])
	for index, ids := range part.entries {
		// the newest first
		slices.SortFunc(ids, func(a Id, b Id) int {
			return cmp.Or(cmp.Compare(self.rows[b].seq, self.rows[a].seq), a.Cmp(b))
		})
		whole = min(whole, len(part.entries[index]))
	}
	units, left := [][]Id{}, []Id{}
	for copyIndex := range whole {
		unit := []Id{}
		for index := range part.count {
			unit = append(unit, part.entries[index][copyIndex])
		}
		units = append(units, unit)
	}
	for index := range part.count {
		left = append(left, part.entries[index][whole:]...)
	}
	units[whole-1] = append(left, units[whole-1]...)
	return units
}

// Whether no piece of the part was read at one of its places.
func (self *scrubRewritePart) lacks() bool {
	return len(self.entries) < self.count
}

// Reads the pieces of every part this pass read some pieces of alone, looked aside: those an earlier scan read, or that
// stand before what this one reads.
func (self *scrubRewritePass) gather(looked map[Id]bool) error {
	type source struct {
		writerId Id
		runId    Id
	}
	lacking := map[source]bool{}
	for _, part := range self.partsOf(func(piece *scrubRewritePiece) bool { return 1 < piece.count }) {
		if part.lacks() {
			lacking[source{writerId: part.writerId, runId: part.runId}] = true
		}
	}
	wants := map[Id]bool{}
	for rootId, row := range self.rows {
		if row.kind == RecordKindSessionBlob && !looked[rootId] && lacking[source{writerId: row.writerId, runId: row.runId}] {
			wants[rootId] = true
		}
	}
	return self.record.reader.visitBodies(self.ctx, self.vault, self.list.Settings().RewriteBodyCount, wants, func(entryId Id, body []byte) error {
		self.look(self.rows[entryId], body)
		return nil
	})
}

// Whether a piece the part lacks may still come: a body of its run's pieces is not here yet, or its writer may be about to
// push the next.
func (self *scrubRewritePass) awaits(part *scrubRewritePart) bool {
	for rootId, row := range self.rows {
		if row.kind == RecordKindSessionBlob && self.pieces[rootId] == nil && row.writerId == part.writerId && row.runId == part.runId &&
			(row.state == RecordEntryWithheld || row.state == RecordEntryDeferred) {
			return true
		}
	}
	if part.entries[part.count-1] != nil {
		// the last was written after every other
		return false
	}
	last := slices.Max(slices.Collect(maps.Keys(part.entries)))
	writer := self.record.writer
	untilMillis := writer.clock.Now().Add(-self.list.Settings().RewriteTakeoverTimeout).UnixMilli()
	return slices.ContainsFunc(part.entries[last], func(id Id) bool {
		return self.record.reader.partMayGrow(writer.auth(), self.vault, id, untilMillis)
	})
}

// The part's bytes as its pieces hold them now, or nil: whether it may be whole at a later pass, which this one then leaves
// unsettled, or never is.
func (self *scrubRewritePass) content(part *scrubRewritePart) ([]byte, bool, error) {
	if part.lacks() {
		waits := self.awaits(part)
		self.result.unsettled = self.result.unsettled || waits
		return nil, waits, nil
	}
	wants := map[Id]bool{}
	for _, ids := range part.entries {
		wants[ids[0]] = true
	}
	held, seen := make([][]byte, part.count), map[int]bool{}
	if err := self.record.reader.visitBodies(self.ctx, self.vault, self.list.Settings().RewriteBodyCount, wants, func(entryId Id, body []byte) error {
		piece := &protocol.SessionBlobBody{}
		if body != nil && proto.Unmarshal(body, piece) == nil && int(piece.GetIndex()) < len(held) {
			held[piece.GetIndex()], seen[int(piece.GetIndex())] = piece.GetContent(), true
		}
		return nil
	}); err != nil {
		return nil, false, err
	}
	if len(seen) != part.count {
		// one went while this pass read: the next finds what is left
		self.result.unsettled = true
		return nil, true, nil
	}
	content := bytes.Join(held, nil)
	if sha256.Sum256(content) != part.sha256 {
		return nil, false, nil
	}
	return content, false, nil
}

// Looks through each part of more than one piece whole, since a value can stand across the cut between two.
func (self *scrubRewritePass) assembled() error {
	for _, part := range self.partsOf(func(piece *scrubRewritePiece) bool { return 1 < piece.count }) {
		content, _, err := self.content(part)
		if err != nil {
			return err
		}
		if content == nil {
			// each piece was looked through by itself
			continue
		}
		hits := map[string]int{}
		if _, _, err := (scrubHistory{RedactionList: self.list, keepReasoning: true, hits: hits}).projectHistory(content); err != nil {
			return err
		}
		for _, ids := range part.entries {
			for _, id := range ids {
				self.found(self.rows[id], hits)
			}
		}
	}
	return nil
}

// Rewrites every part a value was found in, all its pieces together, and answers what each became by its old hash; and of
// a part that is never whole, each piece a value was found in by itself.
func (self *scrubRewritePass) rewriteParts() (map[[sha256.Size]byte]*protocol.SessionPart, error) {
	structured := map[Id]bool{}
	for _, node := range self.nodes {
		for _, part := range node.parts {
			for _, id := range part.GetBlobEntryIds() {
				structured[recordIdOf(id)] = part.GetMediaType() == sessionWorkPartMediaType
			}
		}
	}
	moved := map[[sha256.Size]byte]*protocol.SessionPart{}
	for _, part := range self.partsOf(func(piece *scrubRewritePiece) bool { return true }) {
		entries := []Id{}
		for _, ids := range part.entries {
			entries = append(entries, ids...)
		}
		if !slices.ContainsFunc(entries, func(id Id) bool { return self.targets[id] }) {
			continue
		}
		content, waits, err := self.content(part)
		if err != nil {
			return nil, err
		}
		if content == nil {
			if !waits {
				if err := self.rewritePieces(entries); err != nil {
					return nil, err
				}
			}
			continue
		}
		history := scrubHistory{RedactionList: self.list}
		clean, count := []byte(nil), 0
		if structured[entries[0]] {
			if clean, count, err = history.projectHistoryJson(content); err == nil && count != 0 {
				clean, err = CanonicalJson(clean)
			}
		} else {
			clean, count, err = history.projectHistory(content)
		}
		if err != nil {
			return nil, err
		}
		if count == 0 {
			continue
		}
		limit := DefaultRecordBodySettings().BlobByteCount
		clean = clean[:harnessCutAtRune(string(clean), min(len(clean), part.count*limit))]
		sum := sha256.Sum256(clean)
		step := max(1, (len(clean)+part.count-1)/part.count)
		bodies := [][]byte{}
		for index := range part.count {
			body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SessionBlobBody{
				PartSha256: sum[:], Index: uint32(index), Count: uint32(part.count),
				Content: clean[min(index*step, len(clean)):min((index+1)*step, len(clean))],
			})
			if err != nil {
				return nil, err
			}
			bodies = append(bodies, body)
		}
		for _, unit := range self.copiesOf(part) {
			jobs := []*scrubRewriteJob{}
			for _, id := range unit {
				jobs = append(jobs, &scrubRewriteJob{row: self.rows[id], body: bodies[self.pieces[id].index]})
			}
			// one unit, however many pieces a batch takes: a part stands replaced once one of each was written with it
			if err := self.replace(jobs, nil); err != nil {
				return nil, err
			}
		}
		moved[part.sha256] = &protocol.SessionPart{Sha256: sum[:], Size: uint64(len(clean))}
	}
	return moved, nil
}

// Rewrites those of entryIds, pieces of a part that is never whole, that a value was found in: each becomes a part of one
// piece, since nothing can take the hash of the whole again. A node that names it shows no part, as before.
func (self *scrubRewritePass) rewritePieces(entryIds []Id) error {
	wants := map[Id]bool{}
	for _, id := range entryIds {
		if self.targets[id] {
			wants[id] = true
		}
	}
	jobs := []*scrubRewriteJob{}
	if err := self.record.reader.visitBodies(self.ctx, self.vault, self.list.Settings().RewriteBodyCount, wants, func(entryId Id, body []byte) error {
		piece := &protocol.SessionBlobBody{}
		if body == nil || proto.Unmarshal(body, piece) != nil {
			// it went while this pass read
			self.result.unsettled = true
			return nil
		}
		clean, count, err := scrubHistory{RedactionList: self.list}.projectHistory(piece.GetContent())
		if err != nil {
			return err
		}
		if count == 0 {
			// it cannot hold its markers: counted, never passed over
			for value, places := range self.result.places {
				if places[entryId] {
					self.result.left[value][entryId] = true
				}
			}
			return nil
		}
		clean = clean[:harnessCutAtRune(string(clean), min(len(clean), DefaultRecordBodySettings().BlobByteCount))]
		sum := sha256.Sum256(clean)
		alone, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SessionBlobBody{PartSha256: sum[:], Count: 1, Content: clean})
		if err != nil {
			return err
		}
		jobs = append(jobs, &scrubRewriteJob{row: self.rows[entryId], body: alone})
		return nil
	}); err != nil {
		return err
	}
	return self.commit(jobs)
}

// Rewrites the targets takes names that no earlier step did: parts are a node's moved parts by pointer, and hashes the
// new hash of what a node repeats.
func (self *scrubRewritePass) rewriteKinds(takes func(row *recordRewriteRow) bool, parts map[Id]map[string]*protocol.SessionPart, hashes map[Id][]byte) error {
	rows := []*recordRewriteRow{}
	for entryId := range self.targets {
		if row := self.rows[entryId]; takes(row) {
			rows = append(rows, row)
		}
	}
	// one run's entries together, since an erasure lists every document of each run it takes an entry of
	slices.SortFunc(rows, func(a *recordRewriteRow, b *recordRewriteRow) int {
		return cmp.Or(a.runId.Cmp(b.runId), cmp.Compare(a.timeMillis, b.timeMillis), a.rootId.Cmp(b.rootId))
	})
	settings := self.list.Settings()
	for 0 < len(rows) {
		count := 1
		for count < len(rows) && count < settings.RewriteBatchCount && rows[count].runId == rows[0].runId &&
			(rows[0].kind != RecordKindBlob && rows[count].kind != RecordKindBlob || count < settings.RewriteBodyCount) {
			count += 1
		}
		batch := rows[:count]
		rows = rows[count:]
		wants := map[Id]bool{}
		for _, row := range batch {
			wants[row.rootId] = true
			delete(self.targets, row.rootId)
		}
		jobs := []*scrubRewriteJob{}
		if err := self.record.reader.visitBodies(self.ctx, self.vault, settings.RewriteBodyCount, wants, func(entryId Id, body []byte) error {
			row := self.rows[entryId]
			dropped := 0
			history := scrubHistory{RedactionList: self.list, parts: parts[entryId], sameAsSha256: hashes[entryId], dropped: &dropped}
			clean, err := history.rewrite(row.kind, body)
			switch {
			case errors.Is(err, errScrubUnmatched):
				// another device's replacement stands already, or no reasoning was there after all
				return nil
			case err != nil:
				// it cannot hold its markers: counted, never passed over
				for value, places := range self.result.places {
					if places[entryId] {
						self.result.left[value][entryId] = true
					}
				}
				self.result.unsettled = true
				return nil
			}
			if 0 < dropped {
				self.result.reasoning[entryId] = true
			}
			jobs = append(jobs, &scrubRewriteJob{row: row, body: clean, reasoning: self.result.reasoning[entryId]})
			if row.kind == RecordKindSessionEntry {
				node := &protocol.SessionEntryBody{}
				if err := proto.Unmarshal(clean, node); err != nil {
					return err
				}
				self.nodeHashes[recordIdOf(node.GetNodeId())] = node.GetItemSha256()
			}
			return nil
		}); err != nil {
			return err
		}
		if err := self.commit(jobs); err != nil {
			return err
		}
	}
	return nil
}

// Writes the replacements of jobs, reads each back, then erases what they stand for.
func (self *scrubRewritePass) commit(jobs []*scrubRewriteJob) error {
	for batch := range slices.Chunk(jobs, self.list.Settings().RewriteBatchCount) {
		if err := self.replace(batch, nil); err != nil {
			return err
		}
	}
	return nil
}

// How many entries encrypted reasoning went from in the runs that held value id.
func (self *scrubRewritePass) reasoningCount(id string) int {
	runs := map[Id]bool{}
	for entryId := range self.result.places[id] {
		if row := self.rows[entryId]; row != nil && row.runId != (Id{}) {
			runs[row.runId] = true
		}
	}
	count := 0
	for entryId := range self.result.reasoning {
		if row := self.rows[entryId]; self.result.places[id][entryId] || row != nil && runs[row.runId] {
			count += 1
		}
	}
	return count
}

// The source of what this pass writes: the person's where a value it takes out is theirs to decide, else a rule's.
func (self *scrubRewritePass) source() RecordSource {
	for id, entry := range self.values {
		if entry.DecidedBy == RedactionDeciderYou && 0 < len(self.result.places[id]) {
			return RecordSourceApprover
		}
	}
	return RecordSourceObserved
}

// One batch: jobs' replacements, landed and read back, then the erasure of what they replace, or of alone, which nothing
// replaces.
func (self *scrubRewritePass) replace(jobs []*scrubRewriteJob, alone []Id) error {
	if len(jobs)+len(alone) == 0 {
		return nil
	}
	record, source := self.record, self.source()
	erasureId, err := record.writer.drawId()
	if err != nil {
		return err
	}
	refs, erased := []*RecordEntryRef{}, slices.Clone(alone)
	for _, job := range jobs {
		// the replacement is held to what a second reading of it finds: nothing
		hits := map[string]int{}
		if _, _, err := (scrubHistory{RedactionList: self.list, keepReasoning: true, hits: hits}).projectHistoryFields(job.row.kind, job.body); err != nil ||
			slices.ContainsFunc(slices.Collect(maps.Keys(hits)), func(id string) bool { return self.values[id] != nil }) {
			return fmt.Errorf("%w: a replacement still holds what it takes out", errScrubReadBack)
		}
		written, err := record.writer.Append(&RecordDraft{
			Kind: RecordKindRedacted, Source: source, NoSession: true, LogId: &self.vault,
			Body: &protocol.RedactedBody{
				Original: job.row.original, OriginalKind: uint32(job.row.kind), Body: job.body, ErasureId: erasureId.Bytes(), First: job.row.first,
				ReasoningDropped: job.reasoning,
			},
		})
		if err != nil {
			return err
		}
		if len(written) != 1 {
			return errScrubReadBack
		}
		refs, erased = append(refs, written[0]), append(erased, job.row.tipId)
	}
	if 0 < len(refs) {
		if err := record.Land(self.ctx, refs); err != nil {
			return err
		}
		if err := record.reader.Sync(self.ctx, self.vault); err != nil {
			return err
		}
	}
	for i, job := range jobs {
		entry, ok := record.reader.Entry(self.vault, job.row.rootId)
		if ok && entry.State.KeyGone() && entry.State != RecordEntryRedacted {
			// it was erased as this device wrote, or its days ran out: nothing stands for it, and the next pass erases this too
			self.result.raced = true
			continue
		}
		if !ok || entry.State != RecordEntryRedacted || entry.Redacted == nil {
			return fmt.Errorf("%w: %s", errScrubReadBack, job.row.rootId)
		}
		shown := entry.BodyBytes()
		if shown == nil {
			shown = entry.Redacted.Body
		}
		if entry.Redacted.EntryId == refs[i].EntryId && !bytes.Equal(shown, job.body) {
			return fmt.Errorf("%w: %s", errScrubReadBack, job.row.rootId)
		}
		if entry.Redacted.EntryId != refs[i].EntryId {
			// another device's stands, made for what that device knew of: this pass did not read it
			delete(self.scanned, job.row.rootId)
			self.result.raced = true
			continue
		}
		self.scanned[job.row.rootId] = entry.Redacted.EntryId
	}
	made, err := self.erase(self.ctx, &RecordEraseArgs{
		LogId: self.vault, EntryIds: erased, Reason: RecordErasureReasonRedaction, ErasureId: &erasureId, Source: source,
	})
	if err != nil {
		return err
	}
	if made {
		self.result.erasureIds = append(self.result.erasureIds, erasureId)
	}
	return nil
}
