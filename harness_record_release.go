//go:build !ios_extension && !sidecar_http

// An open run's memory (DESIGN-COMPUTE §24.6, §53.3): it keeps the text its next call sends, and the rest is read back
// from the session it is recorded in when something asks for it.
//
//	kept      every node's key, parent, tool, taint, marks and chain, and which calls and results it names. And the text
//	          of the last call's context, of a person's messages and answers, of every node but an answer and a tool's
//	          result, and of a node whose recorded form is not its live one whole
//	released  the text of an answer or a tool's result no call carries since a compaction, a context edit or a turn taken
//	          again, once this device answered the same text back from its own copy of the session
//	read      a call that carries a released node again, and result_read, read the text back, this device's copy first,
//	          and check it against the hash kept. A text not answered, or answered changed, fails the read
//
// One goroutine a run releases its text, holding the run's render lock only to swap a batch in, and ends with the run.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// A released node's text the session did not answer.
var errHarnessTextAway = errors.New("the node's text was not read back from its session")

// Reads a run's nodes back from its session. Safe for concurrent use.
type harnessNodeReader interface {
	// Whether this device keeps a copy of its own sessions, which a local read answers from.
	keepsLocal() bool
	// The nodes the run's session holds of those at nodeSeqs, by their ids. A local read asks nothing of the network and
	// leaves out what this device does not hold.
	readNodes(ctx context.Context, runId Id, nodeSeqs map[Id]uint64, local bool) (map[Id]*harnessReadNode, error)
}

// A node's two forms as its session holds them.
type harnessReadNode struct {
	entry *HarnessPiEntry
	// the item as recorded
	item []byte
}

// Reads a run's nodes back from a Sidecar's record, a page's way (session_page_nodes.go).
type harnessRecordNodeReader struct {
	record func() (*SidecarRecord, error)
}

var _ harnessNodeReader = (*harnessRecordNodeReader)(nil)

// See harnessNodeReader.
func (self *harnessRecordNodeReader) keepsLocal() bool {
	record, err := self.record()
	return err == nil && record.SessionReader().localCopy().keeps()
}

// See harnessNodeReader.
func (self *harnessRecordNodeReader) readNodes(ctx context.Context, runId Id, nodeSeqs map[Id]uint64, local bool) (map[Id]*harnessReadNode, error) {
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	nodes, err := record.SessionReader().nodesAt(ctx, runId, slices.Collect(maps.Values(nodeSeqs)), local)
	if err != nil {
		return nil, err
	}
	read := map[Id]*harnessReadNode{}
	for _, node := range nodes {
		if _, wanted := nodeSeqs[node.nodeId]; !wanted {
			continue
		}
		entry, _, _, err := harnessRecordedEntry(node.whole)
		if err != nil {
			return nil, err
		}
		read[node.nodeId] = &harnessReadNode{entry: entry, item: node.item}
	}
	return read, nil
}

// The nodes released at a time, and so read at once and swapped under one hold of the run's render lock.
const harnessReleaseNodeCount = 32

// A run's text on its way out of memory, under the journal's lock.
type harnessTextRelease struct {
	// the nodes journaled since the run's last call
	added   []*harnessSessionNode
	waiting []*harnessSessionNode
	// nodes this device's copy did not answer, tried again with the next
	refused []*harnessSessionNode
	// closed once the goroutine releasing them ends, nil while none does
	done chan struct{}
}

// Whether the node's text is held, recorded, and at least byteCount bytes.
func (self *harnessSessionNode) holdsText(byteCount int) bool {
	recorded := self.node.archived != nil || self.journaled.Entry != nil && !self.journaled.Entry.Spooled
	if self.textSha256 != nil || byteCount <= 0 || !recorded {
		return false
	}
	recordedByteCount := uint64(len(self.journaled.Item))
	for _, part := range self.journaled.Parts {
		recordedByteCount += part.GetSize()
	}
	return uint64(byteCount) <= recordedByteCount
}

// The node's place in its run's record.
func (self *harnessSessionNode) recordSeq() uint64 {
	if entry := self.journaled.Entry; entry != nil && !entry.Spooled {
		return entry.Seq
	}
	return self.node.recordSequence
}

// Whether the node's text can go: recorded whole, and read by nothing but a call or result_read.
func (self *harnessSessionNode) releasable() bool {
	shape, err := self.shapeOf()
	if err != nil || !shape.whole || shape.system {
		return false
	}
	// a person's answer is read by its question
	return shape.answer || shape.toolResult && self.node.Tool != nil && self.node.Tool.Name != HarnessToolAskPerson
}

// The hash of a node's two forms.
func harnessTextSha256(entry *HarnessPiEntry, item []byte) ([sha256.Size]byte, error) {
	encoded, err := entry.Json()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if encoded, err = CanonicalJson(encoded); err != nil {
		return [sha256.Size]byte{}, err
	}
	hash := sha256.New()
	fmt.Fprintf(hash, "%d,", len(encoded))
	hash.Write(encoded)
	hash.Write(item)
	return [sha256.Size]byte(hash.Sum(nil)), nil
}

// entry with what its path is read by, and none of its text.
func harnessReleasedEntry(entry *HarnessPiEntry) (*HarnessPiEntry, error) {
	message := entry.Message()
	calls := []*HarnessPiBlock{}
	for _, call := range message.ToolCalls() {
		calls = append(calls, NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: call.Id, Name: call.Name, Arguments: []byte("{}")}))
	}
	message.object.set("content", calls)
	message.object.remove("details")
	released := entry.Clone()
	released.object.set("message", message)
	encoded, err := released.Json()
	if err != nil {
		return nil, err
	}
	// read again, so no member holds on to the text it was cut from
	released = &HarnessPiEntry{}
	return released, released.UnmarshalJSON(encoded)
}

// The node with entry and item in place of its own, which another holder may be reading. textSha256 is nil for a node
// that holds its text.
func (self *harnessSessionNode) with(entry *HarnessPiEntry, item []byte, textSha256 *[sha256.Size]byte) *harnessSessionNode {
	node, journaled := *self.node, *self.journaled
	node.Entry, node.released, journaled.Item = entry, textSha256 != nil, item
	if node.archived != nil {
		if node.archived == self.journaled {
			// a node read back is the writer's own by this
			node.archived = &journaled
		} else {
			archived := *node.archived
			archived.Item = item
			node.archived = &archived
		}
	}
	node.recordedWork = nil
	if node.recorded != nil {
		recorded := *node.recorded
		recorded.workEntry = nil
		node.recorded = &recorded
	}
	swapped := &harnessSessionNode{node: &node, journaled: &journaled, native: self.native, textSha256: textSha256,
		continuedLogId: self.continuedLogId}
	swapped.shape.Store(self.shape.Load())
	return swapped
}

// The node without its text, whose hash is textSha256.
func (self *harnessSessionNode) release(textSha256 [sha256.Size]byte) (*harnessSessionNode, error) {
	entry, err := harnessReleasedEntry(self.node.Entry)
	if err != nil {
		return nil, err
	}
	return self.with(entry, nil, &textSha256), nil
}

// Puts replaced's node in place of held wherever the run holds it.
func (self *harnessSessionRun) swapWithLock(held *harnessSessionNode, swapped *harnessSessionNode) {
	key := held.node.Entry.Id()
	swapped.depth = held.depth
	if self.keyNodes[key] == held {
		self.keyNodes[key] = swapped
	}
	if self.inherited[key] == held {
		self.inherited[key] = swapped
	}
	if at := held.depth - 1; 0 <= at && at < len(self.render.path) && self.render.path[at] == held {
		self.render.path[at] = swapped
	}
}

// Releases what the run's last call left out of its context, under the run's render lock: left, or every node of the run
// where the render started over.
func (self *harnessSessionJournal) releaseLeft(runId Id, sessionRun *harnessSessionRun, left []*harnessSessionNode, startedOver bool) {
	reader := self.reader
	if reader == nil || !reader.keepsLocal() || sessionRun.render.whole {
		return
	}
	byteCount := self.releasedTextByteCount()
	carried := map[*harnessSessionNode]bool{}
	for _, at := range sessionRun.render.contextAt {
		carried[sessionRun.render.path[at]] = true
	}
	left = func() []*harnessSessionNode {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if startedOver {
			return slices.AppendSeq(slices.Collect(maps.Values(sessionRun.keyNodes)), maps.Values(sessionRun.inherited))
		}
		return append(left, sessionRun.release.refused...)
	}()
	released := []*harnessSessionNode{}
	seen := map[*harnessSessionNode]bool{}
	for _, node := range left {
		if !seen[node] && !carried[node] && node.holdsText(byteCount) {
			released = append(released, node)
		}
		seen[node] = true
	}
	if len(released) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	release := &sessionRun.release
	release.waiting, release.refused = append(release.waiting, released...), nil
	if release.done == nil {
		release.done = make(chan struct{})
		go self.releaseText(runId, sessionRun)
	}
}

// Releases the run's waiting nodes until none is left or the run is freed.
func (self *harnessSessionJournal) releaseText(runId Id, sessionRun *harnessSessionRun) {
	for {
		batch := func() []*harnessSessionNode {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			release := &sessionRun.release
			if self.runs[runId] != sessionRun || len(release.waiting) == 0 {
				close(release.done)
				release.waiting, release.done = nil, nil
				return nil
			}
			count := min(len(release.waiting), harnessReleaseNodeCount)
			batch := slices.Clone(release.waiting[:count])
			release.waiting = release.waiting[count:]
			return batch
		}()
		if len(batch) == 0 {
			return
		}
		refused := self.releaseBatch(sessionRun, batch)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			sessionRun.release.refused = append(sessionRun.release.refused, refused...)
		}()
	}
}

// Releases the nodes of batch this device's copy answers unchanged, and answers the others.
func (self *harnessSessionJournal) releaseBatch(sessionRun *harnessSessionRun, batch []*harnessSessionNode) []*harnessSessionNode {
	batch = slices.DeleteFunc(batch, func(node *harnessSessionNode) bool { return !node.releasable() })
	refused := []*harnessSessionNode{}
	released := map[*harnessSessionNode]*harnessSessionNode{}
	read, _ := self.readText(context.Background(), batch, true)
	for _, node := range batch {
		answered := read[node]
		if answered == nil {
			refused = append(refused, node)
			continue
		}
		textSha256, err := harnessTextSha256(node.node.Entry, node.journaled.Item)
		if err != nil {
			continue
		}
		if answeredSha256, err := harnessTextSha256(answered.entry, answered.item); err != nil || answeredSha256 != textSha256 {
			// never answered as the run holds it, so the run keeps it
			continue
		}
		if light, err := node.release(textSha256); err == nil {
			released[node] = light
		}
	}
	state := &sessionRun.render
	state.renderLock.Lock()
	defer state.renderLock.Unlock()
	carried := map[*harnessSessionNode]bool{}
	for _, at := range state.contextAt {
		if at < len(state.path) {
			carried[state.path[at]] = true
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for node, light := range released {
		if !carried[node] {
			sessionRun.swapWithLock(node, light)
		}
	}
	return refused
}

// The nodes' text as their sessions hold it, by node, those answered.
func (self *harnessSessionJournal) readText(ctx context.Context, nodes []*harnessSessionNode, local bool) (map[*harnessSessionNode]*harnessReadNode, error) {
	runNodeSeqs := map[Id]map[Id]uint64{}
	for _, node := range nodes {
		seqs := runNodeSeqs[node.node.RunId]
		if seqs == nil {
			seqs = map[Id]uint64{}
			runNodeSeqs[node.node.RunId] = seqs
		}
		seqs[node.journaled.NodeId] = node.recordSeq()
	}
	answered := map[*harnessSessionNode]*harnessReadNode{}
	for runId, nodeSeqs := range runNodeSeqs {
		read, err := self.reader.readNodes(ctx, runId, nodeSeqs, local)
		if err != nil {
			return answered, err
		}
		for _, node := range nodes {
			if node.node.RunId == runId && read[node.journaled.NodeId] != nil {
				answered[node] = read[node.journaled.NodeId]
			}
		}
	}
	return answered, nil
}

// The released nodes with their text back, by node: this device's copy first, then the network. Errors where a node's
// text is not answered as it was released.
func (self *harnessSessionJournal) restoreText(ctx context.Context, nodes []*harnessSessionNode) (map[*harnessSessionNode]*harnessSessionNode, error) {
	restored := map[*harnessSessionNode]*harnessSessionNode{}
	for _, local := range []bool{true, false} {
		wanted := slices.DeleteFunc(slices.Clone(nodes), func(node *harnessSessionNode) bool { return node.textSha256 == nil || restored[node] != nil })
		if len(wanted) == 0 {
			break
		}
		if self.reader == nil {
			return nil, errHarnessTextAway
		}
		read, err := self.readText(ctx, wanted, local)
		if err != nil && !local {
			return nil, fmt.Errorf("%w: %w", errHarnessTextAway, err)
		}
		for node, answered := range read {
			if textSha256, err := harnessTextSha256(answered.entry, answered.item); err == nil && textSha256 == *node.textSha256 {
				restored[node] = node.with(answered.entry, answered.item, nil)
			}
		}
	}
	for _, node := range nodes {
		if node.textSha256 != nil && restored[node] == nil {
			return nil, fmt.Errorf("%w: node %s", errHarnessTextAway, node.node.Entry.Id())
		}
	}
	return restored, nil
}

// Puts back the text of the nodes at the path's places at, under the run's render lock.
func (self *harnessSessionJournal) restorePath(ctx context.Context, sessionRun *harnessSessionRun, path []*harnessSessionNode, at []int) error {
	released := []*harnessSessionNode{}
	for _, i := range at {
		if path[i].textSha256 != nil {
			released = append(released, path[i])
		}
	}
	if len(released) == 0 {
		return nil
	}
	restored, err := self.restoreText(ctx, released)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSessionRenderRefused, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for node, whole := range restored {
		sessionRun.swapWithLock(node, whole)
		path[node.depth-1] = whole
	}
	return nil
}

// A journal that reads the text of a node branchPath answered without it.
type harnessTextJournal interface {
	nodeEntry(ctx context.Context, runId Id, key string) (*HarnessPiEntry, error)
}

var _ harnessTextJournal = (*harnessSessionJournal)(nil)

// The entry of the run's node keyed key, its text read back where it was released.
func (self *harnessSessionJournal) nodeEntry(ctx context.Context, runId Id, key string) (*HarnessPiEntry, error) {
	node, ok := self.heldNode(runId, key)
	if !ok {
		return nil, fmt.Errorf("%w: node %s is not journaled here", ErrSessionRenderRefused, key)
	}
	restored, err := self.restoreText(ctx, []*harnessSessionNode{node})
	if err != nil {
		return nil, err
	}
	if whole := restored[node]; whole != nil {
		return whole.node.Entry, nil
	}
	return node.node.Entry, nil
}

// The least text worth releasing.
func (self *harnessSessionJournal) releasedTextByteCount() int {
	if self.recorder != nil {
		if harness := self.recorder.harness.Load(); harness != nil {
			return harness.settings.ReleasedTextByteCount
		}
	}
	return DefaultHarnessSettings().ReleasedTextByteCount
}
