//go:build !ios_extension && !sidecar_http

// A merge's bases (DESIGN-COMPUTE §13.5's merge row; R-GIT-3; GIT-M13-06): the best common ancestors of two commits,
// as stock git's merge-base --all finds them, and the commit graph a merge walks:
//
//	bases    every commit both sides reach that no other such commit reaches; listed newest first by committer time,
//	         ties by oid, as git lists them, so the virtual base folds them oldest first (git_merge.go)
//	virtual  a criss-cross merge folds its bases into a virtual commit, held in memory alone: its tree, its two parents
//	         and no time, so a later fold's bases are found through it as through a commit the store holds
//
// Each walk stops at the first commits both sides reach (git_history_walk.go), and the graph keeps in memory what a
// merge's walks read. Not safe for concurrent use: a graph is one merge's.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"slices"
)

// One commit as a merge walks it.
type gitMergeNode struct {
	tree    EvsGitOid
	parents []EvsGitOid
	// the committer's time, seconds since the epoch, which a walk orders it by: a virtual commit's the later of its
	// parents', since it stands over them
	walkTime int64
	// a virtual commit, held in memory alone
	virtual bool
}

// The graph one merge walks: the store's commits, read once, and the virtual commits its folds make.
type gitMergeGraph struct {
	store *GitObjectStore
	nodes map[EvsGitOid]*gitMergeNode
	// how many virtual commits it made, which names the next
	virtualCount uint64
}

// A graph over the store.
func newGitMergeGraph(store *GitObjectStore) *gitMergeGraph {
	return &gitMergeGraph{store: store, nodes: map[EvsGitOid]*gitMergeNode{}}
}

// The commit oid names, read once.
func (self *gitMergeGraph) node(ctx context.Context, oid EvsGitOid) (*gitMergeNode, error) {
	if node, ok := self.nodes[oid]; ok {
		return node, nil
	}
	view, err := self.store.ReadCommit(ctx, oid)
	if err != nil {
		return nil, err
	}
	node := &gitMergeNode{tree: view.TreeOid, parents: view.ParentOids, walkTime: gitHistoryTime(view)}
	self.nodes[oid] = node
	return node, nil
}

// See gitHistorySource.
func (self *gitMergeGraph) historyCommit(ctx context.Context, oid EvsGitOid) ([]EvsGitOid, int64, error) {
	if self.nodes[oid] == nil {
		if parents, seconds, held, err := self.store.graphHistory(oid); err != nil || held {
			return parents, seconds, err
		}
	}
	node, err := self.node(ctx, oid)
	if err != nil {
		return nil, 0, err
	}
	return node.parents, node.walkTime, nil
}

// A virtual commit of tree over two parents, held in memory alone, and the id it goes by, which names no object.
func (self *gitMergeGraph) virtual(tree EvsGitOid, parents []EvsGitOid) EvsGitOid {
	self.virtualCount += 1
	seed := sha1.New()
	seed.Write([]byte("ur git virtual merge base\x00"))
	seed.Write(binary.BigEndian.AppendUint64(nil, self.virtualCount))
	seed.Write(tree[:])
	oid := EvsGitOid(seed.Sum(nil))
	node := &gitMergeNode{tree: tree, parents: slices.Clone(parents), virtual: true}
	for _, parent := range parents {
		if held := self.nodes[parent]; held != nil {
			node.walkTime = max(node.walkTime, held.walkTime)
		}
	}
	self.nodes[oid] = node
	return oid
}

// Whether ancestor is descendant or one of its ancestors.
func (self *gitMergeGraph) reaches(ctx context.Context, descendant EvsGitOid, ancestor EvsGitOid) (bool, error) {
	return gitHistoryReached(ctx, self, ancestor, []EvsGitOid{descendant})
}

// The best common ancestors of a and b: see the file header's bases row.
func gitMergeBase(ctx context.Context, graph *gitMergeGraph, a EvsGitOid, b EvsGitOid) ([]EvsGitOid, error) {
	bases, err := gitHistoryBases(ctx, graph, a, b)
	if err != nil {
		return nil, err
	}
	// asked as the walk asks: one the store's commit-graph answered for was never read into nodes
	oidTimes := map[EvsGitOid]int64{}
	for _, oid := range bases {
		_, seconds, err := graph.historyCommit(ctx, oid)
		if err != nil {
			return nil, err
		}
		if seconds != gitHistoryNoTime {
			oidTimes[oid] = seconds
		}
	}
	slices.SortFunc(bases, func(x EvsGitOid, y EvsGitOid) int {
		return cmp.Or(cmp.Compare(oidTimes[y], oidTimes[x]), bytes.Compare(x[:], y[:]))
	})
	return bases, nil
}
