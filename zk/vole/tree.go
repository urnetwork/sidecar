package vole

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// The all-but-one vector commitments: 16 GGM trees of depth 8, each node's two children the two halves of a SHA-256 of
// its seed, each leaf committed to by another SHA-256 of its seed (FAEST v3.0 section 5.1, with SHA-256 in place of
// FAEST's AES PRG and H0, both modelled as random oracles). Nodes are numbered as a heap: the root 1, the children of n
// 2n and 2n+1, so the leaves are leafCount to 2·leafCount-1. The leaf's seed keys its stream.

func nodeChildren(iv *[16]byte, tree int, node int, seed *[16]byte) (left [16]byte, right [16]byte) {
	var in [len(labelNode) + 16 + 4 + 4 + 16]byte
	copy(in[:], labelNode)
	at := len(labelNode)
	copy(in[at:], iv[:])
	binary.LittleEndian.PutUint32(in[at+16:], uint32(tree))
	binary.LittleEndian.PutUint32(in[at+20:], uint32(node))
	copy(in[at+24:], seed[:])
	out := sha256.Sum256(in[:])
	copy(left[:], out[:16])
	copy(right[:], out[16:])
	clear(in[at+24:])
	clear(out[:])
	return
}

func leafCommitment(iv *[16]byte, tree int, leaf int, seed *[16]byte) [32]byte {
	var in [len(labelLeaf) + 16 + 4 + 4 + 16]byte
	copy(in[:], labelLeaf)
	at := len(labelLeaf)
	copy(in[at:], iv[:])
	binary.LittleEndian.PutUint32(in[at+16:], uint32(tree))
	binary.LittleEndian.PutUint32(in[at+20:], uint32(leaf))
	copy(in[at+24:], seed[:])
	out := sha256.Sum256(in[:])
	clear(in[at+24:])
	return out
}

// The prover's trees: every node's seed and every leaf's commitment. Secret until opened.
type proverTrees struct {
	nodes       [treeCount][2 * leafCount][16]byte
	commitments [treeCount][leafCount][32]byte
}

// Fresh roots from random.
func newProverTrees(iv *[16]byte, random io.Reader) (*proverTrees, error) {
	self := &proverTrees{}
	for i := range treeCount {
		if _, err := io.ReadFull(random, self.nodes[i][1][:]); err != nil {
			return nil, err
		}
	}
	each(treeCount, 0, func(worker int, i int) {
		nodes := &self.nodes[i]
		for node := 1; node < leafCount; node++ {
			nodes[2*node], nodes[2*node+1] = nodeChildren(iv, i, node, &nodes[node])
		}
		for leaf := range leafCount {
			self.commitments[i][leaf] = leafCommitment(iv, i, leaf, &nodes[leafCount+leaf])
		}
	})
	return self, nil
}

func (self *proverTrees) leafSeed(tree int, leaf int) *[16]byte {
	return &self.nodes[tree][leafCount+leaf]
}

func (self *proverTrees) commitmentsHash() [32]byte {
	return hashCommitments(&self.commitments)
}

// The seeds that let a verifier rebuild every leaf but hidden: the sibling of each node on the way down to it.
func (self *proverTrees) open(tree int, hidden int) (path [treeDepth][16]byte, commitment [32]byte) {
	for depth := 1; depth <= treeDepth; depth++ {
		path[depth-1] = self.nodes[tree][(leafCount+hidden)>>(treeDepth-depth)^1]
	}
	return path, self.commitments[tree][hidden]
}

func (self *proverTrees) clear() {
	clear(self.nodes[:])
}

func hashCommitments(commitments *[treeCount][leafCount][32]byte) [32]byte {
	t := newTranscript(labelCommitments).fieldStart(treeCount * leafCount * 32)
	for i := range commitments {
		for j := range commitments[i] {
			t.write(commitments[i][j][:])
		}
	}
	return t.sum()
}

// One tree as the verifier rebuilds it from an opening: the seed of every leaf but hidden, and every leaf's commitment,
// the hidden one the proof's.
func rebuildTree(iv *[16]byte, tree int, hidden int, path *[treeDepth][16]byte, hiddenCommitment *[32]byte, seeds *[leafCount][16]byte, commitments *[leafCount][32]byte) {
	var nodes [2 * leafCount][16]byte
	var known [2 * leafCount]bool
	for depth := 1; depth <= treeDepth; depth++ {
		sibling := (leafCount+hidden)>>(treeDepth-depth) ^ 1
		nodes[sibling] = path[depth-1]
		known[sibling] = true
	}
	for node := 2; node < leafCount; node++ {
		if known[node] {
			nodes[2*node], nodes[2*node+1] = nodeChildren(iv, tree, node, &nodes[node])
			known[2*node], known[2*node+1] = true, true
		}
	}
	for leaf := range leafCount {
		if leaf == hidden {
			seeds[leaf] = [16]byte{}
			commitments[leaf] = *hiddenCommitment
			continue
		}
		seeds[leaf] = nodes[leafCount+leaf]
		commitments[leaf] = leafCommitment(iv, tree, leaf, &seeds[leaf])
	}
}
