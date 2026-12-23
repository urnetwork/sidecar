//go:build !ios_extension && !sidecar_http

// The bundled git's history walks (DESIGN-THIRD-PASS 53.5's history walks, C2; R-GIT-3), each newest commit first by
// committer time, as git's are, so a walk reads the commits the two sides differ in and stops near the first ones both
// reach, never at the root:
//
//	bases     the best commits both sides reach (git's paint_down_to_common and remove_redundant): it ends once every
//	          commit left to read is behind a common one, so its answer holds whatever the commits' clocks said
//	reached   whether some tips reach a commit: it ends as soon as they do, or once nothing only they reach is left,
//	          so it too holds under any clock. A no costs a walk down to where the furthest tip parted
//	apart     what one side reaches and the other does not (rev-list a --not b), or each side (a...b). A commit's time
//	          is trusted here, as git trusts it: the walk ends once no commit of one side alone is left to read,
//	          every one left is older than each it found, and GitSettings.HistorySlopCount more were read (git's
//	          SLOP). A commit dated later than one that descends from it, by more than those, can be taken as one
//	          side's alone though both reach it, as stock git without a commit-graph takes it
//
// A commit whose committer does not read has no time to order it, and is read as soon as it is met. A commit the
// device's store has in its commit-graph is read there (git_commit_graph.go), its generation number not used: with it
// "apart" would end exactly, and "reached" sooner.
//
// Not safe for concurrent use: a walk is one call's, and its source one command's.

package sidecar

import (
	"bytes"
	"container/heap"
	"context"
	"math"
	"slices"
	"strconv"
)

// Where a walk reads commits, each read once however many walks meet it.
type gitHistorySource interface {
	// A commit's parents and its committer's time, seconds since the epoch: gitHistoryNoTime for one with none.
	historyCommit(ctx context.Context, oid EvsGitOid) ([]EvsGitOid, int64, error)
}

// The time of a commit whose own does not read.
const gitHistoryNoTime = math.MaxInt64

// What a walk knows of a commit.
type gitHistoryMarks uint8

const (
	// The first side reaches it, and the second.
	gitHistoryFirst gitHistoryMarks = 1 << iota
	gitHistorySecond
	// A commit both sides reach reaches it, so it is no best one.
	gitHistoryBehind
	// Both sides reach it, found by the walk itself.
	gitHistoryCommon
)

// The time a walk orders a commit by, from what the store read of it: the number after the committer's last >, as git
// reads it, so an ident fsck refuses still has one.
func gitHistoryTime(view *GitCommitView) int64 {
	if view.Commit == nil {
		return gitHistoryNoTime
	}
	committer := view.Commit.Committer
	digits, _, _ := bytes.Cut(bytes.TrimLeft(committer[bytes.LastIndexByte(committer, '>')+1:], " "), []byte(" "))
	seconds, err := strconv.ParseInt(string(digits), 10, 64)
	if err != nil {
		return gitHistoryNoTime
	}
	return seconds
}

// One commit a walk met.
type gitHistoryNode struct {
	oid     EvsGitOid
	parents []EvsGitOid
	time    int64
	marks   gitHistoryMarks
	// Waiting to be read, again where a mark came after it was.
	queued bool
	// The order it was met in, which decides between two of one time.
	order int
}

// The commits a walk has still to read, newest first.
type gitHistoryQueue []*gitHistoryNode

// See heap.Interface.
func (self gitHistoryQueue) Len() int {
	return len(self)
}

// See heap.Interface: the newest first, then the first met.
func (self gitHistoryQueue) Less(i int, j int) bool {
	if self[i].time != self[j].time {
		return self[j].time < self[i].time
	}
	return self[i].order < self[j].order
}

// See heap.Interface.
func (self gitHistoryQueue) Swap(i int, j int) {
	self[i], self[j] = self[j], self[i]
}

// See heap.Interface.
func (self *gitHistoryQueue) Push(node any) {
	*self = append(*self, node.(*gitHistoryNode))
}

// See heap.Interface.
func (self *gitHistoryQueue) Pop() any {
	last := len(*self) - 1
	node := (*self)[last]
	(*self)[last] = nil
	*self = (*self)[:last]
	return node
}

// Commits a walk found, oldest first.
type gitHistoryOldest struct {
	gitHistoryQueue
}

// See heap.Interface.
func (self gitHistoryOldest) Less(i int, j int) bool {
	return self.gitHistoryQueue[i].time < self.gitHistoryQueue[j].time
}

// One walk.
type gitHistoryWalk struct {
	source gitHistorySource
	nodes  map[EvsGitOid]*gitHistoryNode
	queue  gitHistoryQueue
	// Whether a commit of marks keeps the walk going, and how many such ones wait.
	open      func(marks gitHistoryMarks) bool
	openCount int
}

// A walk that goes on while a commit open answers for waits.
func newGitHistoryWalk(source gitHistorySource, open func(marks gitHistoryMarks) bool) *gitHistoryWalk {
	return &gitHistoryWalk{source: source, nodes: map[EvsGitOid]*gitHistoryNode{}, open: open}
}

// Adds marks to a commit, which waits to be read, or read again, where they are new to it.
func (self *gitHistoryWalk) mark(ctx context.Context, oid EvsGitOid, marks gitHistoryMarks) error {
	node := self.nodes[oid]
	if node == nil {
		parents, seconds, err := self.source.historyCommit(ctx, oid)
		if err != nil {
			return err
		}
		node = &gitHistoryNode{oid: oid, parents: parents, time: seconds, order: len(self.nodes)}
		self.nodes[oid] = node
	}
	if node.marks|marks == node.marks {
		return nil
	}
	if node.queued && self.open(node.marks) {
		self.openCount -= 1
	}
	node.marks |= marks
	if self.open(node.marks) {
		self.openCount += 1
	}
	if !node.queued {
		node.queued = true
		heap.Push(&self.queue, node)
	}
	return nil
}

// Marks each of oids.
func (self *gitHistoryWalk) markAll(ctx context.Context, oids []EvsGitOid, marks gitHistoryMarks) error {
	for _, oid := range oids {
		if err := self.mark(ctx, oid, marks); err != nil {
			return err
		}
	}
	return nil
}

// The next commit to read, taken from those that wait.
func (self *gitHistoryWalk) next(ctx context.Context) (*gitHistoryNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	node := heap.Pop(&self.queue).(*gitHistoryNode)
	node.queued = false
	if self.open(node.marks) {
		self.openCount -= 1
	}
	return node, nil
}

// Paints what first and the second tips reach until every commit left is behind a common one, and answers the common
// ones it found, which may still reach one another.
func (self *gitHistoryWalk) paint(ctx context.Context, first EvsGitOid, second []EvsGitOid) ([]*gitHistoryNode, error) {
	if err := self.mark(ctx, first, gitHistoryFirst); err != nil {
		return nil, err
	}
	if err := self.markAll(ctx, second, gitHistorySecond); err != nil {
		return nil, err
	}
	both := gitHistoryFirst | gitHistorySecond
	found := []*gitHistoryNode{}
	for 0 < self.openCount {
		node, err := self.next(ctx)
		if err != nil {
			return nil, err
		}
		marks := node.marks & (both | gitHistoryBehind)
		if marks == both {
			if node.marks&gitHistoryCommon == 0 {
				node.marks |= gitHistoryCommon
				found = append(found, node)
			}
			marks |= gitHistoryBehind
		}
		if err := self.markAll(ctx, node.parents, marks); err != nil {
			return nil, err
		}
	}
	return slices.DeleteFunc(found, func(node *gitHistoryNode) bool { return node.marks&gitHistoryBehind != 0 }), nil
}

// The best common ancestors of a and b, in no order: see the file header's bases row.
func gitHistoryBases(ctx context.Context, source gitHistorySource, a EvsGitOid, b EvsGitOid) ([]EvsGitOid, error) {
	walk := newGitHistoryWalk(source, func(marks gitHistoryMarks) bool { return marks&gitHistoryBehind == 0 })
	found, err := walk.paint(ctx, a, []EvsGitOid{b})
	if err != nil {
		return nil, err
	}
	oids := make([]EvsGitOid, len(found))
	for i, node := range found {
		oids[i] = node.oid
	}
	if len(oids) < 2 {
		return oids, nil
	}
	// one that another reaches, which commits dated out of order can leave unmarked, is no best one
	bases := []EvsGitOid{}
	for i, oid := range oids {
		others := slices.Delete(slices.Clone(oids), i, i+1)
		reached, err := gitHistoryReached(ctx, source, oid, others)
		if err != nil {
			return nil, err
		}
		if !reached {
			bases = append(bases, oid)
		}
	}
	return bases, nil
}

// Whether commit is one of tips or an ancestor of one: see the file header's reached row.
func gitHistoryReached(ctx context.Context, source gitHistorySource, commit EvsGitOid, tips []EvsGitOid) (bool, error) {
	if len(tips) == 0 {
		return false, nil
	}
	if slices.Contains(tips, commit) {
		return true, nil
	}
	// what commit reaches cannot reach it, so only a commit the tips alone reach keeps the walk going
	walk := newGitHistoryWalk(source, func(marks gitHistoryMarks) bool { return marks == gitHistorySecond })
	if err := walk.mark(ctx, commit, gitHistoryFirst); err != nil {
		return false, err
	}
	if err := walk.markAll(ctx, tips, gitHistorySecond); err != nil {
		return false, err
	}
	target := walk.nodes[commit]
	for 0 < walk.openCount {
		node, err := walk.next(ctx)
		if err != nil {
			return false, err
		}
		if err := walk.markAll(ctx, node.parents, node.marks); err != nil {
			return false, err
		}
		if target.marks&gitHistorySecond != 0 {
			return true, nil
		}
	}
	return false, nil
}

// The commits first reaches and second does not, and with both set the ones second reaches and first does not: see
// the file header's apart row.
func gitHistoryApart(ctx context.Context, source gitHistorySource, first []EvsGitOid, second []EvsGitOid, both bool, slopCount int) (map[EvsGitOid]bool, map[EvsGitOid]bool, error) {
	alone := func(marks gitHistoryMarks) bool {
		return marks == gitHistoryFirst || both && marks == gitHistorySecond
	}
	walk := newGitHistoryWalk(source, alone)
	if err := walk.markAll(ctx, first, gitHistoryFirst); err != nil {
		return nil, nil, err
	}
	if err := walk.markAll(ctx, second, gitHistorySecond); err != nil {
		return nil, nil, err
	}
	// every commit read as one side's alone, its other side perhaps found since
	found := &gitHistoryOldest{}
	slop := slopCount
	for 0 < walk.queue.Len() {
		if walk.openCount == 0 {
			for 0 < found.Len() && !alone(found.gitHistoryQueue[0].marks) {
				heap.Pop(found)
			}
			if found.Len() == 0 {
				// nothing is one side's alone, and nothing can become so
				break
			}
			if found.gitHistoryQueue[0].time <= walk.queue[0].time {
				slop = slopCount
			} else if slop <= 0 {
				break
			} else {
				slop -= 1
			}
		} else {
			slop = slopCount
		}
		node, err := walk.next(ctx)
		if err != nil {
			return nil, nil, err
		}
		if alone(node.marks) {
			heap.Push(found, node)
		}
		if err := walk.markAll(ctx, node.parents, node.marks); err != nil {
			return nil, nil, err
		}
	}
	ofFirst, ofSecond := map[EvsGitOid]bool{}, map[EvsGitOid]bool{}
	for _, node := range found.gitHistoryQueue {
		switch node.marks {
		case gitHistoryFirst:
			ofFirst[node.oid] = true
		case gitHistorySecond:
			ofSecond[node.oid] = true
		}
	}
	return ofFirst, ofSecond, nil
}
