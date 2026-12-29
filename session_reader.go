//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.6's and §24.7's reader of a run's session (CTXH-M11-04; R-CTXH-2, CF-18's first steps, D-CTXH-9,
// D-CTXH-10): a run's nodes as this device's record reads them from the vault.
//
//	headers   Headers reads the run's session entries from the log's sync alone, every header verified by the
//	          record's reader and no body fetched, as a phone holds a run it has not opened
//	open      Open fetches the run's bodies, its nodes' and its blobs', only now, as a run is opened, continued,
//	          forked or exported (RecordReader.FetchBodies), each held to its header's commitment as it comes; a log's
//	          mirror fetches every body at its syncs
//	checked   Open refuses a run that holds an entry nobody checked. Another run may go on from the last entry before it
//	          that was, and rests on nothing after that: OpenChecked gives the run without what nobody checked, for
//	          what follows a parent link into it (session_rebuild.go, file_open_mention.go)
//	writers   a run's nodes are its runner's, the writer of its model calls, or of most of its nodes where it holds
//	          none: a node another writer filed in the run is shown invalid and alarmed
//	chains    each node held to its item_sha256, or its same_as node's, its parts' references in its item, and its
//	          chain_sha256 to its parent's (SessionNodeCheck); a node whose parent's body this device does not hold, or
//	          another run's, is checked without its chain, the parent unread; a parent the run does not hold when every
//	          body is held is invalid
//	blobs     each part is checked against its pieces and its sha256. The storage tree keeps verified pointers.
//	          Other views assemble the bytes. A failing piece invalidates the node and alarms. A piece pruned,
//	          expired or not fetched leaves the part unheld, which a rebuild reads as unverifiable.
//	trust     a node is untrusted when its header is flagged, or a tagged sidecar other than the member's own enclave
//	          wrote it (D-CTXH-9), its taint bit then its own word; untrusted nodes taint what continues or forks from
//	          them and return from record_query as stubs
//
// Bodies are held in memory for the view's life, as the record's reader holds them; a phone's offload of large runs to
// storage is the review phase's (QD-641). Safe for concurrent use: a view is the caller's.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The run holds no session entry this device reads in the log.
	ErrSessionRunUnknown = errors.New("session run unknown")
	// An entry of the run is one whose writer's right this device could not judge (record_unchecked.go): a person sees
	// the run, and nothing goes on from it.
	ErrSessionRunUnchecked   = errors.New("session run not checked on this device")
	errSessionViewPartBudget = errors.New("session view reached its part budget")
)

// One node of a run as the reader holds it.
type SessionReadNode struct {
	EntryId         Id
	WriterSidecarId Id
	Seq             uint64
	TimeMillis      int64
	State           RecordEntryState
	Flagged         bool
	Source          RecordSource
	// What this device knows of its writer's right (record_unchecked.go): one never judged is untrusted too.
	Right RecordEntryRight
	// The node's body as recorded, nil while it is away (deferred, withheld, dropped), erased or invalid.
	Body *protocol.SessionEntryBody
	// What the reader's checks found against the node: a body that did not open or commit, its hashes, its same_as,
	// its parts or its parent chain, or a writer not the run's. Nil while it passes or its body is not held.
	Invalid error
	// Flagged, written by a tagged sidecar other than the member's own enclave (the file header's trust row), by a
	// writer whose right was not judged and nothing vouches for, or by one that only a device's merge vouches for.
	Untrusted bool
	// A different writer whose native Harness accounting this device cannot trust.
	untrustedAccounting bool
	// Seq is this device's guess, which keeps the order alone: the entry waits in the spool and gets its number as it is sealed.
	unnumbered bool
	// Each part's bytes assembled from its pieces and checked, by pointer; a part omitted or not held is absent.
	PartBytes map[string][]byte
}

// The node's id, false while its body is not held.
func (self *SessionReadNode) NodeId() (Id, bool) {
	if self.Body == nil {
		return Id{}, false
	}
	return recordIdOf(self.Body.GetNodeId()), true
}

// One piece of a part, as the reader holds it.
type SessionReadBlob struct {
	EntryId Id
	State   RecordEntryState
	// Nil while its body is away, erased or invalid.
	Body *protocol.SessionBlobBody
}

// One model call of the run.
type SessionReadCall struct {
	EntryId         Id
	WriterSidecarId Id
	Seq             uint64
	TimeMillis      int64
	// Nil while its body is not held.
	Body *protocol.ModelCallBody
	// SessionReadNode.unnumbered
	unnumbered bool
}

// A run's session as one read found it.
type SessionRunView struct {
	LogId Id
	RunId Id
	// Every session_entry of the run, in the log's read order, held or not.
	Nodes []*SessionReadNode
	// Every session_blob of the run, by entry id.
	Blobs map[Id]*SessionReadBlob
	// The run's model calls, in the log's read order.
	Calls []*SessionReadCall
	// Bodies this read fetched.
	Fetched int
	// the nodes whose bodies are held, by node id
	nodeIds map[Id]*SessionReadNode
	// some node of the run is not held, so an unknown node id may be its
	unheld bool
	// some node of the run is not held whose words are not gone for good
	unread bool
	// OpenChecked left out entries that nobody checked, so an unknown node id may be one of theirs
	leftOut bool
}

// The node of nodeId, false while no held node of the run has it.
func (self *SessionRunView) Node(nodeId Id) (*SessionReadNode, bool) {
	node, ok := self.nodeIds[nodeId]
	return node, ok
}

// The node's item and parts as a render reads them: its own, or the node its same_as names.
func (self *SessionRunView) itemOf(node *SessionReadNode) (*SessionReadNode, bool) {
	if node.Body == nil {
		return nil, false
	}
	sameAs := node.Body.GetSameAs()
	if len(sameAs) == 0 {
		return node, true
	}
	named, ok := self.nodeIds[recordIdOf(sameAs)]
	if !ok || named.Body == nil {
		return nil, false
	}
	return named, true
}

// Whether the node's words were erased or expired: they are nowhere, on no device.
func (self *SessionReadNode) wordsGone() bool {
	return self.Body == nil && (self.State == RecordEntryErased || self.State == RecordEntryExpired)
}

// The run's model call at the 1-based index n of its calls, in read order.
func (self *SessionRunView) Call(n int) (*SessionReadCall, bool) {
	if n < 1 || len(self.Calls) < n {
		return nil, false
	}
	return self.Calls[n-1], true
}

// The reader of a record's sessions.
type SessionReader struct {
	record *SidecarRecord
}

// The record's session reader.
func (self *SidecarRecord) SessionReader() *SessionReader {
	return &SessionReader{record: self}
}

// The vault this device reads its runs in: its author's, the member's or its sponsor's, which it must read.
// ErrRecordLogUnread while this device has not read its network's log.
func (self *SessionReader) VaultId() (Id, error) {
	auth := self.record.writer.auth()
	route, err := recordVaultRoute(auth, self.record.writer.sidecarId)
	if err != nil {
		return Id{}, err
	}
	if !auth.Reads(route.logId, self.record.writer.sidecarId) {
		return Id{}, fmt.Errorf("%w: %s", ErrRecordNotReader, route.logId)
	}
	return route.logId, nil
}

// The run's session headers, from the log's sync alone (the file header's headers row): no body is fetched.
func (self *SessionReader) Headers(ctx context.Context, logId Id, runId Id) (*SessionRunView, error) {
	if err := self.record.reader.Sync(ctx, logId); err != nil {
		return nil, err
	}
	return self.view(logId, runId, 0)
}

// The run opened (the file header's open row): its bodies fetched, then its nodes and parts checked. For what goes on
// from the run or decides by it, so ErrSessionRunUnchecked where an entry of the run was not judged.
func (self *SessionReader) Open(ctx context.Context, logId Id, runId Id) (*SessionRunView, error) {
	return self.open(ctx, logId, runId, nil, false)
}

// Open for a person to see, or erase from: with the entries that were not judged, each node's Right saying so.
func (self *SessionReader) openShown(ctx context.Context, logId Id, runId Id, treeParts sessionTreeParts) (*SessionRunView, error) {
	return self.open(ctx, logId, runId, treeParts, true)
}

// Only the storage tree requests membership. Its view stays local to the projection.
func (self *SessionReader) open(ctx context.Context, logId Id, runId Id, treeParts sessionTreeParts, shown bool) (*SessionRunView, error) {
	fetched, err := self.fetchRun(ctx, logId, runId)
	if err != nil {
		return nil, err
	}
	return self.viewWithParts(logId, runId, fetched, treeParts, shown)
}

// The run opened without the entries that nobody checked (the file header's checked row): they count for nothing in the
// view, a node that hangs from one keeps an unread parent, and ErrSessionRunUnchecked where no other is left. An entry
// that only a later one vouches for is in it, its node's Right saying so.
func (self *SessionReader) OpenChecked(ctx context.Context, logId Id, runId Id) (*SessionRunView, error) {
	fetched, err := self.fetchRun(ctx, logId, runId)
	if err != nil {
		return nil, err
	}
	return self.checkedView(logId, runId, fetched)
}

// Syncs the log and fetches the run's bodies, and answers how many came.
func (self *SessionReader) fetchRun(ctx context.Context, logId Id, runId Id) (int, error) {
	reader := self.record.reader
	if err := reader.Sync(ctx, logId); err != nil {
		return 0, err
	}
	return reader.fetchBodies(ctx, logId, recordBodySelection{sessionRunId: &runId})
}

// OpenChecked's view over what the reader holds now.
func (self *SessionReader) checkedView(logId Id, runId Id, fetched int) (*SessionRunView, error) {
	auth := self.record.writer.auth()
	entries := self.record.reader.sessionViewEntries(logId, runId)
	count := len(entries)
	entries = slices.DeleteFunc(entries, func(entry *RecordReadEntry) bool { return entry.Right == RecordEntryRightUnchecked })
	leftOut := len(entries) != count
	if leftOut && len(entries) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrSessionRunUnchecked, runId)
	}
	view, err := self.viewEntries(context.Background(), logId, runId, entries, auth, sessionViewOptions{fetched: fetched, unheld: leftOut, alarm: true})
	if err != nil {
		return nil, err
	}
	view.leftOut = leftOut
	return view, nil
}

// The run's view over what the reader holds now, checked, for what Open is for.
func (self *SessionReader) view(logId Id, runId Id, fetched int) (*SessionRunView, error) {
	return self.viewWithParts(logId, runId, fetched, nil, false)
}

// The run's view over the reader's resident entries, with treeParts and alarms.
func (self *SessionReader) viewWithParts(logId Id, runId Id, fetched int, treeParts sessionTreeParts, shown bool) (*SessionRunView, error) {
	auth := self.record.writer.auth()
	entries := self.record.reader.sessionViewEntries(logId, runId)
	if !shown && slices.ContainsFunc(entries, func(entry *RecordReadEntry) bool { return entry.Right != RecordEntryRightJudged }) {
		return nil, fmt.Errorf("%w: %s", ErrSessionRunUnchecked, runId)
	}
	return self.viewEntries(context.Background(), logId, runId, entries, auth,
		sessionViewOptions{fetched: fetched, alarm: true, treeParts: treeParts})
}

// Take one ordered snapshot of just the inputs viewEntries reads. Preserve
// every matching occurrence, including absent and invalid bodies. As with
// Entries, detach inline bytes and keep the reader's existing blob handles.
// Reads, writer lookups and alarms all happen after releasing the lock.
func (self *RecordReader) sessionViewEntries(logId Id, runId Id) []*RecordReadEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	var entries []*RecordReadEntry
	for _, entry := range log.shownWithLock() {
		if !sessionEntryOfRun(entry, runId) {
			continue
		}
		switch entry.Kind() {
		case RecordKindSessionEntry, RecordKindSessionBlob, RecordKindModelCall:
			entries = append(entries, &RecordReadEntry{
				EntryId: entry.EntryId, Header: entry.Header, State: entry.State, Flagged: entry.Flagged,
				BodyInvalid: entry.BodyInvalid, Body: bytes.Clone(entry.Body),
				BodyBlob: entry.BodyBlob, CommittedBlob: entry.CommittedBlob, Right: entry.Right,
				VouchedBy: entry.VouchedBy,
			})
		}
	}
	return entries
}

// The verified part pointers for each node in a storage tree.
type sessionTreeParts map[*SessionReadNode]map[string]bool

// Controls a view of already read entries, including its optional part budget.
type sessionViewOptions struct {
	fetched int
	unheld  bool
	alarm   bool
	// A caller may limit materialization in addition to the bytes of the record it has read.
	partBytesLeft *int
	// When set, record verified pointers here and leave PartBytes nil.
	treeParts sessionTreeParts
	// Only the storage tree may replace a single piece's content with a digest.
	treeDigests map[*protocol.SessionBlobBody]*sessionPieceDigest
}

// Verifies a run from entries the caller has already read. Local search supplies a bounded subset and does not raise alarms.
func (self *SessionReader) viewEntries(ctx context.Context, logId Id, runId Id, entries []*RecordReadEntry,
	auth RecordAuthView, options sessionViewOptions) (*SessionRunView, error) {
	view := &SessionRunView{LogId: logId, RunId: runId, Blobs: map[Id]*SessionReadBlob{}, Fetched: options.fetched,
		nodeIds: map[Id]*SessionReadNode{}, unheld: options.unheld, unread: options.unheld}
	sidecarId := self.record.writer.sidecarId
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !sessionEntryOfRun(entry, runId) {
			continue
		}
		header := entry.Header.Header
		switch entry.Kind() {
		case RecordKindSessionEntry:
			node := &SessionReadNode{
				EntryId: entry.EntryId, WriterSidecarId: recordIdOf(header.GetWriterSidecarId()), Seq: header.GetSeq(),
				TimeMillis: header.GetTimeMillis(), State: entry.State, Flagged: entry.Flagged, Source: RecordSource(header.GetSource()),
				Right: entry.Right, unnumbered: entry.unnumbered,
			}
			taggedOther := recordWriterTaggedOther(auth, sidecarId, node.WriterSidecarId)
			// a device's merge vouches for the writer, whatever the log says of its id since (record_merge_vouched.go)
			vouchedBy := entry.VouchedBy != (Id{})
			node.Untrusted = node.Flagged || taggedOther || node.Right == RecordEntryRightUnchecked || vouchedBy
			node.untrustedAccounting = node.Source != RecordSourceObserved || node.Right != RecordEntryRightJudged || (node.WriterSidecarId != sidecarId && taggedOther)
			switch {
			case entry.BodyInvalid:
				node.Invalid = fmt.Errorf("%w: a body that does not open or commit", ErrSessionNodeInvalid)
			case entry.BodySource() != nil:
				body := &protocol.SessionEntryBody{}
				if err := proto.Unmarshal(entry.BodyBytes(), body); err != nil {
					node.Invalid = fmt.Errorf("%w: a body that does not parse", ErrSessionNodeInvalid)
				} else {
					node.Body = body
				}
			}
			if node.Body == nil {
				view.unheld = true
				view.unread = view.unread || !node.wordsGone()
			}
			view.Nodes = append(view.Nodes, node)
		case RecordKindSessionBlob:
			blob := &SessionReadBlob{EntryId: entry.EntryId, State: entry.State}
			if options.treeDigests != nil {
				if prior := view.Blobs[entry.EntryId]; prior != nil {
					delete(options.treeDigests, prior.Body)
				}
			}
			if entry.BodySource() != nil && !entry.BodyInvalid {
				blob.Body = options.blobBody(entry)
			}
			view.Blobs[entry.EntryId] = blob
		case RecordKindModelCall:
			call := &SessionReadCall{EntryId: entry.EntryId, WriterSidecarId: recordIdOf(header.GetWriterSidecarId()), Seq: header.GetSeq(), TimeMillis: header.GetTimeMillis(),
				unnumbered: entry.unnumbered}
			if entry.BodySource() != nil && !entry.BodyInvalid {
				body := &protocol.ModelCallBody{}
				if proto.Unmarshal(entry.BodyBytes(), body) == nil {
					call.Body = body
				}
			}
			view.Calls = append(view.Calls, call)
		}
	}
	if len(view.Nodes) == 0 && len(view.Calls) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrSessionRunUnknown, runId)
	}
	if err := self.check(ctx, view, options); err != nil {
		return nil, err
	}
	return view, nil
}

// The run's writer (the file header's writers row): the writer of its model calls, else of its most nodes, a tie to
// the lower id.
func sessionRunWriter(view *SessionRunView) Id {
	counts := map[Id]int{}
	for _, call := range view.Calls {
		counts[call.WriterSidecarId] += 1
	}
	if len(counts) == 0 {
		for _, node := range view.Nodes {
			counts[node.WriterSidecarId] += 1
		}
	}
	var writer Id
	best := -1
	for _, candidate := range slices.SortedFunc(maps.Keys(counts), Id.Cmp) {
		if best < counts[candidate] {
			writer, best = candidate, counts[candidate]
		}
	}
	return writer
}

// Checks view's nodes and parts (the file header's writers, chains and blobs rows), raising bad_entry
// when the caller enables alarms.
func (self *SessionReader) check(ctx context.Context, view *SessionRunView, options sessionViewOptions) error {
	// the run's writer: its model calls' writer, the runner, where it holds a call; else the writer of the most nodes,
	// a tie to the lower id. A body that did not open or commit the record's reader alarmed already.
	runWriter := sessionRunWriter(view)
	held := []*SessionReadNode{}
	checked := []*SessionReadNode{}
	for _, node := range view.Nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if node.Body == nil || node.Invalid != nil {
			continue
		}
		if options.alarm {
			checked = append(checked, node)
		}
		if node.WriterSidecarId != runWriter {
			node.Invalid = fmt.Errorf("%w: a node another writer filed in the run", ErrSessionNodeInvalid)
			continue
		}
		nodeId := recordIdOf(node.Body.GetNodeId())
		if _, twice := view.nodeIds[nodeId]; twice {
			node.Invalid = fmt.Errorf("%w: a node id the run holds twice", ErrSessionNodeInvalid)
			continue
		}
		view.nodeIds[nodeId] = node
		held = append(held, node)
	}
	// parents before children: a writer journals a parent first, so seq order holds them so
	slices.SortStableFunc(held, func(a *SessionReadNode, b *SessionReadNode) int {
		switch {
		case a.Seq < b.Seq:
			return -1
		case b.Seq < a.Seq:
			return 1
		}
		return 0
	})
	for _, node := range held {
		if err := ctx.Err(); err != nil {
			return err
		}
		args := &SessionNodeCheckArgs{}
		body := node.Body
		redacted := node.State == RecordEntryRedacted
		if parentId := body.GetParentNodeId(); len(parentId) != 0 {
			parent, ok := view.nodeIds[recordIdOf(parentId)]
			switch {
			case redacted || ok && parent.State == RecordEntryRedacted:
				// a redaction rewrote the node or its parent (DESIGN-COMPUTE §37.9): the chain through it is the one its
				// writer signed over the words that are gone, which no reader can take again, and no fault
				args.ParentUnread = true
			case len(body.GetParentRunId()) != 0:
				// another run's node: its chain is that run's, read when it is opened
				args.ParentUnread = true
			case ok && parent.Invalid == nil:
				args.ParentChainSha256 = parent.Body.GetChainSha256()
			case ok:
				// an invalid parent's chain is not taken
				args.ParentUnread = true
			case view.unheld:
				args.ParentUnread = true
			default:
				node.Invalid = fmt.Errorf("%w: a parent the run does not hold", ErrSessionNodeInvalid)
				continue
			}
		}
		if sameAs := body.GetSameAs(); len(sameAs) != 0 {
			named, ok := view.nodeIds[recordIdOf(sameAs)]
			if !ok {
				if !view.unheld {
					node.Invalid = fmt.Errorf("%w: a same_as node the run does not hold", ErrSessionNodeInvalid)
				}
				continue
			}
			if (redacted || named.State == RecordEntryRedacted) && !bytes.Equal(named.Body.GetItemSha256(), body.GetItemSha256()) {
				// one of the two is rewritten and the other not yet
				continue
			}
			args.SameAs = named.Body
		}
		if err := SessionNodeCheck(body, args); err != nil {
			node.Invalid = err
			continue
		}
		if options.treeParts == nil {
			node.PartBytes = map[string][]byte{}
		} else {
			options.treeParts[node] = map[string]bool{}
		}
		for _, part := range body.GetParts() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if part.GetOmitted() {
				continue
			}
			pieces := []*protocol.SessionBlobBody{}
			for _, blobEntryId := range part.GetBlobEntryIds() {
				blob := view.Blobs[recordIdOf(blobEntryId)]
				if blob == nil || blob.Body == nil ||
					(redacted || blob.State == RecordEntryRedacted) && !bytes.Equal(blob.Body.GetPartSha256(), part.GetSha256()) {
					// not held, or rewritten while its node, or another piece, is not yet
					pieces = nil
					break
				}
				pieces = append(pieces, blob.Body)
			}
			if pieces == nil {
				// a piece not held: pruned, expired or not fetched
				continue
			}
			if left := options.partBytesLeft; left != nil {
				if part.GetSize() > uint64(*left) {
					return errSessionViewPartBudget
				}
				*left -= int(part.GetSize())
			}
			content, err := sessionPartCheck(part, pieces, options.treeParts == nil, options.treeDigests)
			if err != nil {
				node.Invalid = err
				node.PartBytes = nil
				delete(options.treeParts, node)
				break
			}
			if options.treeParts == nil {
				node.PartBytes[part.GetPointer()] = content
			} else {
				options.treeParts[node][part.GetPointer()] = true
			}
		}
	}
	if options.alarm {
		for _, node := range checked {
			if node.Invalid != nil {
				writerId := node.WriterSidecarId
				self.record.writer.raise(SidecarRecordAlarmBadEntry, view.LogId, &writerId)
			}
		}
	}
	return ctx.Err()
}
