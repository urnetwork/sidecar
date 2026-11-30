//go:build !ios_extension && !sidecar_http

// A merge's bases (DESIGN-COMPUTE §13.5's merge row; R-GIT-3; GIT-M13-06): the best common ancestors of two commits,
// as stock git's merge-base --all finds them, and the commit graph a merge walks:
//
//	bases    every commit both sides reach that no other such commit reaches; listed newest first by committer time,
//	         ties by oid, as git lists them, so the virtual base folds them oldest first (git_merge.go)
//	virtual  a criss-cross merge folds its bases into a virtual commit, held in memory alone: its tree, its two parents
//	         and no time, so a later fold's bases are found through it as through a commit the store holds
//
// The walk reads every commit both sides reach, once a merge, and keeps the graph in memory: git's walk that stops at
// the first commits both sides reach is not built (incomplete, as the push's walks). Not safe for concurrent use: a
// graph is one merge's.

package sidecar

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"slices"
)

// One commit as a merge walks it.
type gitMergeNode struct {
	tree    EvsGitOid
	parents []EvsGitOid
	// the committer's time, seconds since the epoch; 0 for a virtual commit or one whose committer does not read
	time int64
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
	node := &gitMergeNode{tree: view.TreeOid, parents: view.ParentOids}
	if view.Commit != nil {
		if committer, err := EvsGitIdentDecode(view.Commit.Committer); err == nil {
			node.time = committer.TimeSeconds
		}
	}
	self.nodes[oid] = node
	return node, nil
}

// A virtual commit of tree over two parents, held in memory alone, and the id it goes by, which names no object.
func (self *gitMergeGraph) virtual(tree EvsGitOid, parents []EvsGitOid) EvsGitOid {
	self.virtualCount += 1
	seed := sha1.New()
	seed.Write([]byte("ur git virtual merge base\x00"))
	seed.Write(binary.BigEndian.AppendUint64(nil, self.virtualCount))
	seed.Write(tree[:])
	oid := EvsGitOid(seed.Sum(nil))
	self.nodes[oid] = &gitMergeNode{tree: tree, parents: slices.Clone(parents), virtual: true}
	return oid
}

// Every commit tip reaches, it included.
func (self *gitMergeGraph) closure(ctx context.Context, tip EvsGitOid) (map[EvsGitOid]bool, error) {
	reached := map[EvsGitOid]bool{}
	stack := []EvsGitOid{tip}
	for 0 < len(stack) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		oid := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if reached[oid] {
			continue
		}
		reached[oid] = true
		node, err := self.node(ctx, oid)
		if err != nil {
			return nil, err
		}
		for _, parent := range node.parents {
			if !reached[parent] {
				stack = append(stack, parent)
			}
		}
	}
	return reached, nil
}

// Whether ancestor is descendant or one of its ancestors.
func (self *gitMergeGraph) reaches(ctx context.Context, descendant EvsGitOid, ancestor EvsGitOid) (bool, error) {
	reached, err := self.closure(ctx, descendant)
	if err != nil {
		return false, err
	}
	return reached[ancestor], nil
}

// The best common ancestors of a and b: see the file header's bases row.
func gitMergeBase(ctx context.Context, graph *gitMergeGraph, a EvsGitOid, b EvsGitOid) ([]EvsGitOid, error) {
	fromA, err := graph.closure(ctx, a)
	if err != nil {
		return nil, err
	}
	fromB, err := graph.closure(ctx, b)
	if err != nil {
		return nil, err
	}
	common := []EvsGitOid{}
	for oid := range fromA {
		if fromB[oid] {
			common = append(common, oid)
		}
	}
	// a common commit another common commit reaches is no best one: each one's ancestors are passed over once
	passed := map[EvsGitOid]bool{}
	for _, oid := range common {
		node, err := graph.node(ctx, oid)
		if err != nil {
			return nil, err
		}
		stack := slices.Clone(node.parents)
		for 0 < len(stack) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			parent := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if passed[parent] {
				continue
			}
			passed[parent] = true
			parentNode, err := graph.node(ctx, parent)
			if err != nil {
				return nil, err
			}
			stack = append(stack, parentNode.parents...)
		}
	}
	bases := []EvsGitOid{}
	for _, oid := range common {
		if !passed[oid] {
			bases = append(bases, oid)
		}
	}
	slices.SortFunc(bases, func(x EvsGitOid, y EvsGitOid) int {
		xNode, yNode := graph.nodes[x], graph.nodes[y]
		switch {
		case xNode.time != yNode.time && yNode.time < xNode.time:
			return -1
		case xNode.time != yNode.time:
			return 1
		}
		return slices.Compare(x[:], y[:])
	})
	return bases, nil
}
