//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// One node of a run read whole, by its seq.
type SessionWholeNodeForTest struct {
	NodeId Id
	Item   []byte
	Whole  []byte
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
