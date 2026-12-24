//go:build !ios_extension && !sidecar_http

// git's commit-graph file in the device's store (DESIGN-COMPUTE §52.2's graph row, §53.5; gitformat-commit-graph): each
// commit's tree, parents, committer's time and generation in one sorted file, so a history walk opens it once instead
// of an object a commit. Stock git reads the same file through a worktree's alternates.
//
//	written  by the store's upkeep, whole, where there is none that reads or packs newer than it hold enough
//	         (StoreGraphCommitCount): every commit the store's refs reach, so a commit's parents are always in it. A history with a commit missing, or one whose time git's 34 bits do not
//	         hold, gets none. A prune that takes anything removes it first (dropCommitGraph)
//	trust    it orders walks and proves nothing: it holds no hash git checks, so what a worktree may read is never told
//	         from it (git_admission.go), and a commit it names is read, checked and admitted like any other before
//	         its content is used. A graph that lies costs a wrong count or a refused push, never a disclosure
//	absent   a commit it lacks, as one just fetched, is read as an object
//
// A gitCommitGraph is one command's: not safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"time"
)

const (
	gitCommitGraphName = gitObjectsDirectory + "/info/commit-graph"

	// The parts of the format this reads and writes.
	gitGraphHeaderByteCount = 8
	gitGraphChunkByteCount  = 12
	gitGraphOidByteCount    = 20
	gitGraphDataByteCount   = 36
	gitGraphNoParent        = 0x70000000
	gitGraphEdge            = 0x80000000
	gitGraphTimeBits        = 34
	gitGraphMaxLevel        = 1<<30 - 1
)

// The chunks: the fanout, the oids, the commits' data and the parents past two.
const (
	gitGraphFanout = 0x4f494446
	gitGraphOids   = 0x4f49444c
	gitGraphData   = 0x43444154
	gitGraphEdges  = 0x45444745
)

// A commit-graph that does not read; the store's upkeep writes another.
var errGitCommitGraph = errors.New("git: the commit-graph does not read")

// A commit as the graph holds it.
type gitGraphCommit struct {
	treeOid    EvsGitOid
	parentOids []EvsGitOid
	// The committer's time, seconds since the epoch.
	time int64
}

// The file, open.
type gitCommitGraph struct {
	file    gitReaderAtCloser
	modTime time.Time
	fanout  [256]uint32
	// Where each chunk starts, and the edges' count.
	oids      int64
	data      int64
	edges     int64
	edgeCount int64
}

// A file read at any place.
type gitReaderAtCloser interface {
	io.ReaderAt
	io.Closer
}

// Opens the store's commit-graph, nil where it has none or it is not one this reads: a walk then reads objects.
func openGitCommitGraph(fileSystem GitFileSystem) (*gitCommitGraph, error) {
	opened, err := fileSystem.Open(gitCommitGraphName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := fileSystem.Lstat(gitCommitGraphName)
	file, ok := opened.(gitReaderAtCloser)
	if err != nil || !ok {
		opened.Close()
		return nil, err
	}
	graph := &gitCommitGraph{file: file, modTime: info.ModTime()}
	if err := graph.readHeader(info.Size()); err != nil {
		file.Close()
		return nil, nil
	}
	return graph, nil
}

// Reads the header, the chunks' places and the fanout of a file of byteCount bytes, holding each to it.
func (self *gitCommitGraph) readHeader(byteCount int64) error {
	header := [gitGraphHeaderByteCount]byte{}
	if _, err := self.file.ReadAt(header[:], 0); err != nil {
		return err
	}
	// version 1, SHA-1, and no graph under it
	if string(header[:6]) != "CGPH\x01\x01" || header[7] != 0 {
		return errGitCommitGraph
	}
	table := make([]byte, (int(header[6])+1)*gitGraphChunkByteCount)
	if _, err := self.file.ReadAt(table, gitGraphHeaderByteCount); err != nil {
		return err
	}
	chunkRanges := map[uint32][2]int64{}
	for at := range int(header[6]) {
		row := table[at*gitGraphChunkByteCount:]
		start, end := int64(binary.BigEndian.Uint64(row[4:])), int64(binary.BigEndian.Uint64(row[4+gitGraphChunkByteCount:]))
		if start < int64(gitGraphHeaderByteCount+len(table)) || end < start || byteCount < end {
			return errGitCommitGraph
		}
		chunkRanges[binary.BigEndian.Uint32(row)] = [2]int64{start, end}
	}
	fanout := make([]byte, 4*len(self.fanout))
	place := chunkRanges[gitGraphFanout]
	if place[1]-place[0] != int64(len(fanout)) {
		return errGitCommitGraph
	}
	if _, err := self.file.ReadAt(fanout, place[0]); err != nil {
		return err
	}
	for at := range self.fanout {
		self.fanout[at] = binary.BigEndian.Uint32(fanout[4*at:])
		if 0 < at && self.fanout[at] < self.fanout[at-1] {
			return errGitCommitGraph
		}
	}
	count := int64(self.fanout[255])
	oids, data, edges := chunkRanges[gitGraphOids], chunkRanges[gitGraphData], chunkRanges[gitGraphEdges]
	if oids[1]-oids[0] != count*gitGraphOidByteCount || data[1]-data[0] != count*gitGraphDataByteCount || (edges[1]-edges[0])%4 != 0 {
		return errGitCommitGraph
	}
	self.oids, self.data, self.edges, self.edgeCount = oids[0], data[0], edges[0], (edges[1]-edges[0])/4
	return nil
}

// Closes the file.
func (self *gitCommitGraph) Close() error {
	return self.file.Close()
}

// The oid at a position.
func (self *gitCommitGraph) oid(at uint32) (EvsGitOid, error) {
	oid := EvsGitOid{}
	if self.fanout[255] <= at {
		return oid, errGitCommitGraph
	}
	_, err := self.file.ReadAt(oid[:], self.oids+int64(at)*gitGraphOidByteCount)
	return oid, err
}

// The commit, nil where the graph lacks it.
func (self *gitCommitGraph) commit(oid EvsGitOid) (*gitGraphCommit, error) {
	low, high := uint32(0), self.fanout[oid[0]]
	if 0 < oid[0] {
		low = self.fanout[oid[0]-1]
	}
	for low < high {
		middle := low + (high-low)/2
		held, err := self.oid(middle)
		if err != nil {
			return nil, err
		}
		switch order := bytes.Compare(held[:], oid[:]); {
		case order < 0:
			low = middle + 1
		case 0 < order:
			high = middle
		default:
			return self.read(middle)
		}
	}
	return nil, nil
}

// The commit at a position.
func (self *gitCommitGraph) read(at uint32) (*gitGraphCommit, error) {
	row := [gitGraphDataByteCount]byte{}
	if _, err := self.file.ReadAt(row[:], self.data+int64(at)*gitGraphDataByteCount); err != nil {
		return nil, err
	}
	first, second := binary.BigEndian.Uint32(row[20:]), binary.BigEndian.Uint32(row[24:])
	commit := &gitGraphCommit{
		treeOid: EvsGitOid(row[:20]),
		time:    int64(binary.BigEndian.Uint64(row[28:]) & (1<<gitGraphTimeBits - 1)),
	}
	positions := []uint32{}
	if first != gitGraphNoParent {
		positions = append(positions, first)
	}
	if second&gitGraphEdge != 0 {
		for edge := int64(second &^ gitGraphEdge); ; edge += 1 {
			held := [4]byte{}
			if self.edgeCount <= edge {
				return nil, errGitCommitGraph
			}
			if _, err := self.file.ReadAt(held[:], self.edges+4*edge); err != nil {
				return nil, err
			}
			position := binary.BigEndian.Uint32(held[:])
			positions = append(positions, position&^gitGraphEdge)
			if position&gitGraphEdge != 0 {
				break
			}
		}
	} else if second != gitGraphNoParent {
		positions = append(positions, second)
	}
	for _, position := range positions {
		oid, err := self.oid(position)
		if err != nil {
			return nil, err
		}
		commit.parentOids = append(commit.parentOids, oid)
	}
	return commit, nil
}

// One commit as the graph is written.
type gitGraphNode struct {
	oid     EvsGitOid
	treeOid EvsGitOid
	parents []*gitGraphNode
	time    int64
	// Its generation, one more than its parents' greatest, 0 until told; and its place among the sorted oids.
	level uint32
	at    uint32
}

// The time in a committer's line as git reads it, the number after its last >, 0 for none.
func gitGraphTime(line []byte) int64 {
	digits, _, _ := bytes.Cut(bytes.TrimLeft(line[bytes.LastIndexByte(line, '>')+1:], " "), []byte(" "))
	seconds, err := strconv.ParseInt(string(digits), 10, 64)
	if err != nil {
		return 0
	}
	return seconds
}

// Every commit roots reach, a tag peeled and a root of another kind passed over: nil where one is missing or its time
// does not fit, for which no graph is written.
func gitGraphNodes(ctx context.Context, open gitObjectOpen, roots []EvsGitOid) ([]*gitGraphNode, error) {
	oidNodes := map[EvsGitOid]*gitGraphNode{}
	node := func(oid EvsGitOid) *gitGraphNode {
		if oidNodes[oid] == nil {
			oidNodes[oid] = &gitGraphNode{oid: oid}
		}
		return oidNodes[oid]
	}
	queue := slices.Clone(roots)
	read := map[EvsGitOid]bool{}
	for 0 < len(queue) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		oid := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if read[oid] {
			continue
		}
		read[oid] = true
		kind, size, content, err := open(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if kind != evsGitCommitKind && kind != evsGitTagKind {
			content.Close()
			if oidNodes[oid] != nil {
				// a commit's parent is no commit
				return nil, nil
			}
			continue
		}
		buffer := bytes.NewBuffer(make([]byte, 0, size))
		_, err = io.Copy(buffer, content)
		content.Close()
		if err != nil {
			return nil, err
		}
		if kind == evsGitTagKind {
			tag, err := EvsGitTagDecode(buffer.Bytes())
			if err != nil || oidNodes[oid] != nil {
				return nil, nil
			}
			queue = append(queue, tag.ObjectOid)
			continue
		}
		treeOid, parentOids, err := EvsGitCommitGraph(buffer.Bytes())
		if err != nil {
			return nil, nil
		}
		_, committer, _ := bytes.Cut(buffer.Bytes(), []byte("\ncommitter "))
		committer, _, _ = bytes.Cut(committer, []byte("\n"))
		commit := node(oid)
		commit.treeOid, commit.time = treeOid, gitGraphTime(committer)
		if commit.time <= 0 || 1<<gitGraphTimeBits <= commit.time {
			return nil, nil
		}
		for _, parentOid := range parentOids {
			commit.parents = append(commit.parents, node(parentOid))
			queue = append(queue, parentOid)
		}
	}
	nodes := make([]*gitGraphNode, 0, len(oidNodes))
	for _, commit := range oidNodes {
		nodes = append(nodes, commit)
	}
	slices.SortFunc(nodes, func(a *gitGraphNode, b *gitGraphNode) int { return bytes.Compare(a.oid[:], b.oid[:]) })
	for at, commit := range nodes {
		commit.at = uint32(at)
	}
	for _, commit := range nodes {
		gitGraphLevel(commit)
	}
	return nodes, nil
}

// Tells a commit's generation and those of all it reaches, on a stack of its own since a history is deeper than one's.
func gitGraphLevel(commit *gitGraphNode) {
	stack := []*gitGraphNode{commit}
	for 0 < len(stack) {
		top := stack[len(stack)-1]
		level, waits := uint32(0), false
		for _, parent := range top.parents {
			if parent.level == 0 {
				stack, waits = append(stack, parent), true
			}
			level = max(level, parent.level)
		}
		if waits {
			continue
		}
		top.level = min(level+1, gitGraphMaxLevel)
		stack = stack[:len(stack)-1]
	}
}

// Writes the graph of nodes, sorted, to out.
func gitWriteCommitGraph(out io.Writer, nodes []*gitGraphNode) error {
	edges := []uint32{}
	data := make([]byte, 0, len(nodes)*gitGraphDataByteCount)
	fanout := [256]uint32{}
	for _, commit := range nodes {
		fanout[commit.oid[0]] += 1
		first, second := uint32(gitGraphNoParent), uint32(gitGraphNoParent)
		if 0 < len(commit.parents) {
			first = commit.parents[0].at
		}
		if len(commit.parents) == 2 {
			second = commit.parents[1].at
		} else if 2 < len(commit.parents) {
			second = gitGraphEdge | uint32(len(edges))
			for _, parent := range commit.parents[1:] {
				edges = append(edges, parent.at)
			}
			edges[len(edges)-1] |= gitGraphEdge
		}
		data = append(data, commit.treeOid[:]...)
		data = binary.BigEndian.AppendUint32(data, first)
		data = binary.BigEndian.AppendUint32(data, second)
		data = binary.BigEndian.AppendUint64(data, uint64(commit.level)<<gitGraphTimeBits|uint64(commit.time))
	}
	type chunk struct {
		id        uint32
		byteCount int
	}
	chunks := []chunk{{id: gitGraphFanout, byteCount: 4 * len(fanout)}, {id: gitGraphOids, byteCount: len(nodes) * gitGraphOidByteCount}, {id: gitGraphData, byteCount: len(data)}}
	if 0 < len(edges) {
		chunks = append(chunks, chunk{id: gitGraphEdges, byteCount: 4 * len(edges)})
	}
	sum := sha1.New()
	writer := bufio.NewWriter(io.MultiWriter(out, sum))
	header := append([]byte("CGPH\x01\x01"), byte(len(chunks)), 0)
	offset := uint64(len(header) + (len(chunks)+1)*gitGraphChunkByteCount)
	for _, chunk := range append(chunks, chunk{}) {
		header = binary.BigEndian.AppendUint32(header, chunk.id)
		header = binary.BigEndian.AppendUint64(header, offset)
		offset += uint64(chunk.byteCount)
	}
	writer.Write(header)
	count := uint32(0)
	for _, held := range fanout {
		count += held
		writer.Write(binary.BigEndian.AppendUint32(nil, count))
	}
	for _, commit := range nodes {
		writer.Write(commit.oid[:])
	}
	writer.Write(data)
	for _, edge := range edges {
		writer.Write(binary.BigEndian.AppendUint32(nil, edge))
	}
	// a buffered writer keeps its first error
	if err := writer.Flush(); err != nil {
		return err
	}
	_, err := out.Write(sum.Sum(nil))
	return err
}

// Writes the store's commit-graph where it is due (see the file header), the packing lock held, which a prune takes too.
func (self *GitStore) writeCommitGraph(ctx context.Context) error {
	if _, err := self.refresh(); err != nil {
		return err
	}
	graph, err := openGitCommitGraph(self.fileSystem)
	if err != nil {
		return err
	}
	graphModTime, commitCount := time.Time{}, int64(0)
	if graph != nil {
		graphModTime, commitCount = graph.modTime, int64(graph.fanout[255])
		graph.Close()
	}
	newCount := int64(0)
	for _, pack := range self.packs.list() {
		modTime, err := self.packModTime(pack)
		if err != nil {
			return err
		}
		if graphModTime.Before(modTime) {
			newCount += int64(pack.count)
		}
	}
	if newCount == 0 || newCount*self.settings.StoreGraphCommitCount < commitCount {
		return nil
	}
	refs, err := self.refs.List(gitRefsPrefix)
	if err != nil {
		return err
	}
	roots := make([]EvsGitOid, 0, len(refs))
	for _, ref := range refs {
		roots = append(roots, ref.Oid)
	}
	nodes, err := gitGraphNodes(ctx, self.open, roots)
	if err != nil {
		return err
	}
	if len(nodes) == 0 || math.MaxInt32 < len(nodes) {
		return nil
	}
	if err := self.fileSystem.MkdirAll(gitObjectsDirectory+"/info", 0o700); err != nil {
		return err
	}
	content := &bytes.Buffer{}
	if err := gitWriteCommitGraph(content, nodes); err != nil {
		return err
	}
	if err := gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, gitCommitGraphName, content.Bytes(), 0o600, false); err != nil {
		return fmt.Errorf("git: the commit-graph: %w", err)
	}
	self.host.syncDirectory("objects/info")
	return nil
}

// The commit as the store's graph holds it, nil where it has none or lacks it.
func (self *GitStore) graphCommit(oid EvsGitOid) (*gitGraphCommit, error) {
	if !self.graphRead {
		graph, err := openGitCommitGraph(self.fileSystem)
		if err != nil {
			return nil, err
		}
		self.graph, self.graphRead = graph, true
	}
	if self.graph == nil {
		return nil, nil
	}
	commit, err := self.graph.commit(oid)
	if errors.Is(err, errGitCommitGraph) {
		self.graph.Close()
		self.graph = nil
		return nil, nil
	}
	return commit, err
}

// A commit's parents and its committer's time for a history walk (git_history_walk.go), from the store's commit-graph
// where the worktree may read the commit or the graph itself led the walk to it: false where the walk reads the object
// (see the file header's trust row).
func (self *GitObjectStore) graphHistory(oid EvsGitOid) ([]EvsGitOid, int64, bool, error) {
	if self.lent == nil || !self.graphNamed[oid] && !self.admission.known(oid) {
		return nil, 0, false, nil
	}
	held, err := self.lent.graphCommit(oid)
	if err != nil || held == nil {
		return nil, 0, false, err
	}
	if self.graphNamed == nil {
		self.graphNamed = map[EvsGitOid]bool{}
	}
	for _, parentOid := range held.parentOids {
		self.graphNamed[parentOid] = true
	}
	return held.parentOids, held.time, true, nil
}
