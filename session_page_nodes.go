//go:build !ios_extension && !sidecar_http

// Some nodes of a run by their seqs (DESIGN-COMPUTE §24.6, §24.7), each checked as a page's are (session_page.go), with
// its parts read whole and put back: what an open run asks for when something wants text it let go of
// (harness_record_release.go).
//
//	read      from the writer's queue, this device's copy, then evs, as a page's bodies. LocalOnly stops before evs
//	left out  a node this device does not hold where the read is local, one erased or expired, one that did not check,
//	          and one whose item is an earlier node's (same_as), which no Harness entry's is: each has an id of its own
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One node read whole.
type sessionWholeNode struct {
	nodeId Id
	// the item as recorded, and with its parts in place of their references
	item  []byte
	whole []byte
}

// The nodes of the run at seqs, in the run's order, those answered.
func (self *SessionReader) nodesAt(ctx context.Context, runId Id, seqs []uint64, localOnly bool) ([]*sessionWholeNode, error) {
	read, err := self.newPageRead(ctx, runId, localOnly, false)
	if err != nil {
		return nil, err
	}
	refs := []*sessionPageRef{}
	seqs = slices.Compact(slices.Sorted(slices.Values(seqs)))
	for 0 < len(seqs) {
		newest := seqs[len(seqs)-1]
		window, err := read.window(&SessionPagePosition{Seq: newest}, true, false, len(seqs))
		if err != nil {
			return nil, err
		}
		oldest := newest
		if 0 < len(window) {
			oldest = window[0].Seq
		}
		for _, ref := range window {
			if _, wanted := slices.BinarySearch(seqs, ref.Seq); wanted {
				refs = append(refs, ref)
			}
		}
		// the window holds what the run has from its oldest node on
		left, _ := slices.BinarySearch(seqs, oldest)
		seqs = seqs[:left]
	}
	slices.SortFunc(refs, func(a *sessionPageRef, b *sessionPageRef) int { return cmp.Compare(a.Seq, b.Seq) })
	if err := read.resolveCopied(refs); err != nil {
		return nil, err
	}
	for _, ref := range refs {
		if err := read.resolve(ctx, ref); err != nil {
			return nil, err
		}
	}
	page := &SessionPage{RunId: runId}
	if err := read.fill(ctx, page, refs, refs); err != nil {
		return nil, err
	}
	nodes := []*sessionWholeNode{}
	for i, node := range page.Nodes {
		if node.Invalid != "" || node.Item == nil || node.PartsFrom != nil {
			continue
		}
		body := &protocol.SessionEntryBody{}
		if err := proto.Unmarshal(refs[i].entry.Body, body); err != nil {
			continue
		}
		whole, err := read.wholeItem(ctx, body)
		if errors.Is(err, ErrSessionPartAway) || errors.Is(err, ErrSessionPartGone) {
			continue
		}
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, &sessionWholeNode{nodeId: node.NodeId, item: body.GetItem(), whole: whole})
	}
	return nodes, nil
}

// Reads from this device's copy, each of its files once, the bodies of refs the record's reader holds none of.
func (self *sessionPageRead) resolveCopied(refs []*sessionPageRef) error {
	away := map[Id]*sessionPageRef{}
	seqs := []uint64{}
	for _, ref := range refs {
		if ref.held != nil && !ref.resolved && ref.entry.BodySource() == nil && !ref.entry.BodyInvalid && ref.entry.State.BodyAway() {
			away[ref.EntryId] = ref
			seqs = append(seqs, ref.Seq)
		}
	}
	copied, err := self.reader.localCopy().nodes(self.logId, self.runId, seqs)
	if err != nil {
		return err
	}
	for entryId, node := range copied {
		if ref := away[entryId]; ref != nil {
			ref.entry.Body, ref.entry.State, ref.resolved = node.Body, RecordEntryLive, true
		}
	}
	return nil
}

// body's item with every part it keeps read whole and put back.
func (self *sessionPageRead) wholeItem(ctx context.Context, body *protocol.SessionEntryBody) ([]byte, error) {
	partBytes := map[string][]byte{}
	for _, part := range body.GetParts() {
		if part.GetOmitted() {
			continue
		}
		content := []byte{}
		for {
			piece, err := self.partRange(ctx, part, &SessionPartArgs{Offset: int64(len(content))})
			if err != nil {
				return nil, err
			}
			content = append(content, piece.Data...)
			if len(piece.Data) == 0 || uint64(len(content)) == part.GetSize() {
				break
			}
		}
		partBytes[part.GetPointer()] = content
	}
	return SessionItemRestore(body.GetItem(), body.GetParts(), partBytes)
}
