//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// One node of a run read whole, by its seq.
type SessionWholeNodeForTest struct {
	NodeId Id
	Item   []byte
	Whole  []byte
}

// The nodes of a run after a writer's seq, and the seq of the last (harness_session_old_run.go).
func SessionReadAfterForTest(ctx context.Context, reader *SessionReader, runId Id, after uint64) ([]*HarnessPiEntry, uint64, error) {
	entries := []*HarnessPiEntry{}
	after, err := reader.readAfter(ctx, runId, after, func(node *HarnessJournalNode) { entries = append(entries, node.Entry) })
	return entries, after, err
}

// The nodes of the run at seqs (session_page_nodes.go).
func SessionNodesAtForTest(ctx context.Context, reader *SessionReader, runId Id, seqs []uint64, localOnly bool) ([]*SessionWholeNodeForTest, error) {
	nodes, err := reader.nodesAt(ctx, runId, seqs, localOnly)
	if err != nil {
		return nil, err
	}
	answered := []*SessionWholeNodeForTest{}
	for _, node := range nodes {
		answered = append(answered, &SessionWholeNodeForTest{NodeId: node.nodeId, Item: node.item, Whole: node.whole})
	}
	return answered, nil
}
