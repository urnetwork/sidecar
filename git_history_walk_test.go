//go:build !ios_extension && !sidecar_http

// The history walks' tests (the third pass's 53.5, C2; D-MANY-5, MANY-10): each walk's answer against the whole
// graph's, over random histories whose clocks run in order and not, and the objects a command opens on a history of
// 10,000 commits.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A history held in memory, its commits numbered from 0, each after its parents, and how many a walk read.
type gitTestHistorySource struct {
	parents   [][]int
	times     []int64
	missing   map[int]bool
	readCount int
}

// What a history says of a commit it lacks.
var errGitTestHistoryMissing = errors.New("test: no such commit")

// A numbered commit's oid.
func gitTestHistoryOid(number int) EvsGitOid {
	oid := EvsGitOid{}
	binary.BigEndian.PutUint64(oid[:], uint64(number)+1)
	return oid
}

// Each numbered commit's oid.
func gitTestHistoryOids(numbers ...int) []EvsGitOid {
	oids := make([]EvsGitOid, len(numbers))
	for i, number := range numbers {
		oids[i] = gitTestHistoryOid(number)
	}
	return oids
}

// See gitHistorySource.
func (self *gitTestHistorySource) historyCommit(ctx context.Context, oid EvsGitOid) ([]EvsGitOid, int64, error) {
	number := int(binary.BigEndian.Uint64(oid[:]) - 1)
	if self.missing[number] {
		return nil, 0, fmt.Errorf("%w: %d", errGitTestHistoryMissing, number)
	}
	self.readCount += 1
	return gitTestHistoryOids(self.parents[number]...), self.times[number], nil
}

// Every commit tips reach, by reading all of them.
func (self *gitTestHistorySource) closure(tips ...int) map[EvsGitOid]bool {
	reached := map[EvsGitOid]bool{}
	for stack := slices.Clone(tips); 0 < len(stack); {
		number := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if oid := gitTestHistoryOid(number); !reached[oid] {
			reached[oid] = true
			stack = append(stack, self.parents[number]...)
		}
	}
	return reached
}

// What the first set holds and the second does not.
func gitTestHistoryLess(first map[EvsGitOid]bool, second map[EvsGitOid]bool) map[EvsGitOid]bool {
	left := map[EvsGitOid]bool{}
	for oid := range first {
		if !second[oid] {
			left[oid] = true
		}
	}
	return left
}

// A line of count commits a minute apart.
func gitTestHistoryLine(count int) *gitTestHistorySource {
	history := &gitTestHistorySource{}
	for number := range count {
		history.add(int64(number)*60, slices.Repeat([]int{number - 1}, min(number, 1))...)
	}
	return history
}

// Adds a commit and answers its number.
func (self *gitTestHistorySource) add(seconds int64, parents ...int) int {
	self.parents = append(self.parents, parents)
	self.times = append(self.times, seconds)
	return len(self.parents) - 1
}

// Every walk answers as the whole graph does. A commit dated later than one descending from it can only make the
// apart walk name more than it should, never less, and the two others stay exact.
func TestHistoryWalksMatchTheWholeGraph(t *testing.T) {
	random := rand.New(rand.NewSource(53))
	for round := range 6000 {
		skewed := round%2 == 1
		history := &gitTestHistorySource{}
		seconds := int64(1000)
		for number := range 2 + random.Intn(40) {
			parents := []int{}
			for range random.Intn(4) {
				if number != 0 {
					// near ones mostly, so that lines form, and some far ones
					parent := number - 1 - random.Intn(min(number, 1+random.Intn(8)))
					if !slices.Contains(parents, parent) {
						parents = append(parents, parent)
					}
				}
			}
			at := seconds
			if skewed {
				at = int64(random.Intn(2000))
				if random.Intn(10) == 0 {
					at = gitHistoryNoTime
				}
			}
			history.add(at, parents...)
			seconds += int64(random.Intn(3))
		}
		count := len(history.parents)
		a, b, c := random.Intn(count), random.Intn(count), random.Intn(count)
		fromA, fromB, fromC := history.closure(a), history.closure(b), history.closure(c)

		wantedBases := map[EvsGitOid]bool{}
		for number := range count {
			oid := gitTestHistoryOid(number)
			best := fromA[oid] && fromB[oid]
			for other := range count {
				otherOid := gitTestHistoryOid(other)
				best = best && (other == number || !fromA[otherOid] || !fromB[otherOid] || !history.closure(other)[oid])
			}
			if best {
				wantedBases[oid] = true
			}
		}
		bases, err := gitHistoryBases(t.Context(), history, gitTestHistoryOid(a), gitTestHistoryOid(b))
		if err != nil {
			t.Fatal(err)
		}
		heldBases := map[EvsGitOid]bool{}
		for _, oid := range bases {
			heldBases[oid] = true
		}
		if len(bases) != len(heldBases) || !maps.Equal(heldBases, wantedBases) {
			t.Fatalf("round %d: the bases of %d and %d are %x, wanted %v: %+v", round, a, b, bases, wantedBases, history)
		}

		reached, err := gitHistoryReached(t.Context(), history, gitTestHistoryOid(a), gitTestHistoryOids(b, c))
		if err != nil {
			t.Fatal(err)
		}
		if wanted := fromB[gitTestHistoryOid(a)] || fromC[gitTestHistoryOid(a)]; reached != wanted {
			t.Fatalf("round %d: %d reached by %d or %d: %t: %+v", round, a, b, c, reached, history)
		}

		for _, both := range []bool{true, false} {
			walls, wallTips := maps.Clone(fromB), []int{b}
			if !both {
				maps.Copy(walls, fromC)
				wallTips = append(wallTips, c)
			}
			ofFirst, ofSecond, err := gitHistoryApart(t.Context(), history, gitTestHistoryOids(a), gitTestHistoryOids(wallTips...), both, 5)
			if err != nil {
				t.Fatal(err)
			}
			wantedFirst, wantedSecond := gitTestHistoryLess(fromA, walls), map[EvsGitOid]bool{}
			if both {
				wantedSecond = gitTestHistoryLess(walls, fromA)
			}
			if skewed {
				if len(gitTestHistoryLess(wantedFirst, ofFirst)) != 0 || len(gitTestHistoryLess(wantedSecond, ofSecond)) != 0 {
					t.Fatalf("round %d: %d apart from %v lost a commit: %+v", round, a, wallTips, history)
				}
				continue
			}
			if !maps.Equal(ofFirst, wantedFirst) || !maps.Equal(ofSecond, wantedSecond) {
				t.Fatalf("round %d: %d apart from %v: %v and %v, wanted %v and %v: %+v",
					round, a, wallTips, ofFirst, ofSecond, wantedFirst, wantedSecond, history)
			}
		}
	}
}

// A commit's time is read as git reads it, from an ident no strict reader takes too.
func TestHistoryTimeAsGitReadsIt(t *testing.T) {
	for committer, wanted := range map[string]int64{
		"a <a@b> 1700000000 +0000":      1700000000,
		" <> 1700000001 +0000":          1700000001,
		"a <a <b>> 1700000002 +0000":    1700000002,
		"no email 5 +0000":              gitHistoryNoTime,
		"a <a@b>":                       gitHistoryNoTime,
		"a <a@b> then":                  gitHistoryNoTime,
		"a <a@b> 9999999999999999999 0": gitHistoryNoTime,
	} {
		if seconds := gitHistoryTime(&GitCommitView{Commit: &EvsGitCommit{Committer: []byte(committer)}}); seconds != wanted {
			t.Errorf("%q is at %d, wanted %d", committer, seconds, wanted)
		}
	}
	if seconds := gitHistoryTime(&GitCommitView{}); seconds != gitHistoryNoTime {
		t.Errorf("a commit no strict reader takes is at %d", seconds)
	}
}

// The slop finds a common history behind a few commits whose clocks were far behind, and a longer run of them hides
// it, as git's own does.
func TestHistorySlopPassesSlowClocks(t *testing.T) {
	for _, c := range []struct {
		slowCount int
		slopCount int
		apart     int
	}{
		{slowCount: 0, slopCount: 5, apart: 1},
		{slowCount: 4, slopCount: 5, apart: 1},
		{slowCount: 30, slopCount: 5, apart: 101},
		{slowCount: 30, slopCount: 40, apart: 1},
	} {
		history := gitTestHistoryLine(100)
		ours := history.add(100*60, 99)
		theirs := 99
		for range c.slowCount {
			theirs = history.add(-1, theirs)
		}
		theirs = history.add(101*60, theirs)
		apart, _, err := gitHistoryApart(t.Context(), history, gitTestHistoryOids(ours), gitTestHistoryOids(theirs), false, c.slopCount)
		if err != nil {
			t.Fatal(err)
		}
		if len(apart) != c.apart || !apart[gitTestHistoryOid(ours)] {
			t.Errorf("%d slow commits under a slop of %d: %d apart, wanted %d", c.slowCount, c.slopCount, len(apart), c.apart)
		}
		// both other walks are exact under any clock
		bases, err := gitHistoryBases(t.Context(), history, gitTestHistoryOid(ours), gitTestHistoryOid(theirs))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(bases, gitTestHistoryOids(99)) {
			t.Errorf("%d slow commits: bases %x", c.slowCount, bases)
		}
	}
}

// A walk reads what the two sides differ by, however long the history they share.
func TestHistoryWalksStopNearTheFork(t *testing.T) {
	history := gitTestHistoryLine(10_000)
	ours := history.add(10_001*60, 9_999)
	theirs := history.add(10_002*60, 9_999)
	lone := history.add(10_003 * 60)
	for _, c := range []struct {
		name string
		walk func() error
		most int
	}{
		{name: "bases", most: 10, walk: func() error {
			_, err := gitHistoryBases(t.Context(), history, gitTestHistoryOid(ours), gitTestHistoryOid(theirs))
			return err
		}},
		{name: "reached", most: 10, walk: func() error {
			_, err := gitHistoryReached(t.Context(), history, gitTestHistoryOid(9_998), gitTestHistoryOids(ours))
			return err
		}},
		{name: "not reached", most: 10, walk: func() error {
			_, err := gitHistoryReached(t.Context(), history, gitTestHistoryOid(ours), gitTestHistoryOids(theirs))
			return err
		}},
		{name: "apart", most: 10, walk: func() error {
			_, _, err := gitHistoryApart(t.Context(), history, gitTestHistoryOids(ours), gitTestHistoryOids(theirs), true, 5)
			return err
		}},
		{name: "a wall long behind", most: 20, walk: func() error {
			_, _, err := gitHistoryApart(t.Context(), history, gitTestHistoryOids(ours), gitTestHistoryOids(9_999, 10), false, 5)
			return err
		}},
		{name: "a history of its own", most: 10_010, walk: func() error {
			_, _, err := gitHistoryApart(t.Context(), history, gitTestHistoryOids(ours), gitTestHistoryOids(lone), true, 5)
			return err
		}},
	} {
		history.readCount = 0
		if err := c.walk(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d of 10,000 commits read", c.name, history.readCount)
		if c.most < history.readCount {
			t.Errorf("%s read %d commits, wanted at most %d", c.name, history.readCount, c.most)
		}
	}
}

// A commit a walk needs and the store lacks fails the walk, and one it need not read does not; a stopped command
// stops it.
func TestHistoryWalkFailures(t *testing.T) {
	walks := func(ctx context.Context, history *gitTestHistorySource, a int, b int) []error {
		_, basesErr := gitHistoryBases(ctx, history, gitTestHistoryOid(a), gitTestHistoryOid(b))
		_, reachedErr := gitHistoryReached(ctx, history, gitTestHistoryOid(a), gitTestHistoryOids(b))
		_, _, apartErr := gitHistoryApart(ctx, history, gitTestHistoryOids(a), gitTestHistoryOids(b), true, 5)
		return []error{basesErr, reachedErr, apartErr}
	}
	history := gitTestHistoryLine(100)
	ours, theirs := history.add(100*60, 99), history.add(101*60, 99)
	history.missing = map[int]bool{50: true}
	for i, err := range walks(t.Context(), history, ours, theirs) {
		if err != nil {
			t.Errorf("walk %d read past the fork: %v", i, err)
		}
	}
	history.missing = map[int]bool{99: true}
	for i, err := range walks(t.Context(), history, ours, theirs) {
		if !errors.Is(err, errGitTestHistoryMissing) {
			t.Errorf("walk %d over a missing commit: %v", i, err)
		}
	}
	history.missing = nil
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for i, err := range walks(stopped, history, ours, theirs) {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("walk %d of a stopped command: %v", i, err)
		}
	}
}

// A repository on a counted file system whose main holds a line of commits, a minute apart.
type gitTestLongHistory struct {
	*gitTestTwoBranches
	commits []EvsGitOid
	tree    EvsGitOid
}

// The time of the line's first commit.
const gitTestLongHistoryStart = 1_600_000_000

func newGitTestLongHistory(t *testing.T, count int) *gitTestLongHistory {
	t.Helper()
	world := &gitTestLongHistory{gitTestTwoBranches: newGitTestTwoBranches(t, 3)}
	view, err := world.repository.Objects().ReadCommit(t.Context(), world.main)
	if err != nil {
		t.Fatal(err)
	}
	world.tree = view.TreeOid
	for number := range count {
		world.commits = append(world.commits, world.commit(number, world.commits[max(0, number-1):]...))
	}
	return world
}

// Writes a commit of the line's tree, dated minutes after its start.
func (self *gitTestLongHistory) commit(minutes int, parents ...EvsGitOid) EvsGitOid {
	self.t.Helper()
	ident, err := (&EvsGitIdent{Name: []byte("test"), Email: []byte("test@ur.invalid"),
		TimeSeconds: gitTestLongHistoryStart + int64(minutes)*60, TimeZone: "+0000"}).Encode()
	if err != nil {
		self.t.Fatal(err)
	}
	oid, err := self.repository.Objects().WriteCommit(&EvsGitCommit{TreeOid: self.tree, ParentOids: parents, Author: ident, Committer: ident,
		Message: fmt.Appendf(nil, "at %d\n", minutes)})
	if err != nil {
		self.t.Fatal(err)
	}
	return oid
}

// Adds count commits over the line's end, dated from minutes on, and answers the last.
func (self *gitTestLongHistory) line(count int, minutes int) EvsGitOid {
	self.t.Helper()
	tip := self.commits[len(self.commits)-1]
	for number := range count {
		tip = self.commit(minutes+number, tip)
	}
	return tip
}

// MANY-10, and merge's walks: on 10,000 commits a command opens fewer than 50 objects, whichever side is ahead.
func TestCommandsReadTheCommitsApart(t *testing.T) {
	count := 10_000
	world := newGitTestLongHistory(t, count)
	if err := world.repository.SetUpstream("main", GitBranchPrefix+"main"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		args   []string
		ahead  int
		behind int
		says   string
	}{
		{name: "status, level", args: []string{"status"}, says: "up to date with 'origin/main'"},
		{name: "status, ahead", args: []string{"status"}, ahead: 1, says: "ahead of 'origin/main' by 1 commit"},
		{name: "status, behind", args: []string{"status"}, behind: 2, says: "behind 'origin/main' by 2 commits"},
		{name: "status, both", args: []string{"status"}, ahead: 3, behind: 2, says: "have 3 and 2 different commits each"},
		{name: "merge, nothing new", args: []string{"merge", "origin/main"}, ahead: 1, says: "Already up to date"},
		{name: "merge, fast-forward", args: []string{"merge", "origin/main"}, behind: 2, says: "Fast-forward"},
		{name: "merge, both", args: []string{"merge", "origin/main"}, ahead: 3, behind: 2, says: "Merge made"},
		{name: "commit --amend", args: []string{"commit", "--amend", "-m", "again"}, ahead: 1, says: "again"},
	} {
		ours, theirs := world.line(c.ahead, count+10), world.line(c.behind, count+20)
		if err := errors.Join(world.repository.Refs().Set(GitBranchPrefix+"main", ours),
			world.repository.Refs().Set(GitRemotePrefix+"main", theirs)); err != nil {
			t.Fatal(err)
		}
		world.counted.reset()
		said := world.run(c.args...)
		opened := world.counted.openedObjectCount()
		t.Logf("%s: %d objects opened", c.name, opened)
		if 50 <= opened {
			t.Errorf("%s opened %d objects", c.name, opened)
		}
		if !strings.Contains(said, c.says) {
			t.Errorf("%s said %q, wanted %q", c.name, said, c.says)
		}
	}
}

// A push's walks over a ref with 1,000 moves on 10,000 commits: what the push carries, whether it descends, and a new
// branch's base, for a held device too, each open fewer than 50 objects.
func TestPushReadsTheCommitsApart(t *testing.T) {
	count := 10_000
	world := newGitTestLongHistory(t, count)
	mainId, branchId, tagId := Id{1}, Id{2}, Id{3}
	main := &EvsGitReplayState{RefId: mainId, Name: []byte(GitBranchPrefix + "main"), Passed: 1_000, Exists: true,
		Tip: &world.commits[count-1], Kind: protocol.EvsRefKind_EVS_REF_SHARED}
	for version := range 1_000 {
		main.Tips = append(main.Tips, EvsGitReplayTip{Version: uint64(version) + 1, Tip: &world.commits[count-1_000+version]})
	}
	tag := &EvsGitReplayState{RefId: tagId, Name: []byte(evsGitTagRefPrefix + "v1"), Passed: 1, Exists: true,
		Tip: &world.commits[5], Kind: protocol.EvsRefKind_EVS_REF_SHARED, Tips: []EvsGitReplayTip{{Version: 1, Tip: &world.commits[5]}}}
	states := map[Id]*EvsGitReplayState{mainId: main, tagId: tag}
	tip := world.line(2, count+10)

	measure := func(name string, walk func(source *gitPushSource, state EvsGitSourceState) error) {
		source := newGitPushSource(world.repository.Objects())
		world.counted.reset()
		if err := walk(source, newGitReplaySourceState(source, states)); err != nil {
			t.Fatal(err)
		}
		opened := world.counted.openedObjectCount()
		t.Logf("%s: %d objects opened", name, opened)
		if 50 <= opened {
			t.Errorf("%s opened %d objects", name, opened)
		}
	}
	measure("descends", func(source *gitPushSource, state EvsGitSourceState) error {
		reached, err := source.reachedBy(t.Context(), *main.Tip, []EvsGitOid{tip})
		if !reached {
			t.Error("the push does not descend")
		}
		return err
	})
	measure("carried on main", func(source *gitPushSource, state EvsGitSourceState) error {
		carried, err := source.carried(t.Context(), mainId, tip, []EvsGitOid{*main.Tip}, state, nil)
		if err == nil && (len(carried.commits) != 2 || carried.commits[1] != tip || len(carried.sources) != 0) {
			t.Errorf("a push of two commits carries %x from %d sources", carried.commits, len(carried.sources))
		}
		return err
	})
	measure("carried on a new branch", func(source *gitPushSource, state EvsGitSourceState) error {
		carried, err := source.carried(t.Context(), branchId, tip, nil, state, nil)
		if err == nil && (len(carried.commits) != 2 || len(carried.sources) != 1 || carried.sources[0].RefId != mainId) {
			t.Errorf("a new branch of two commits carries %x from %+v", carried.commits, carried.sources)
		}
		return err
	})
	for _, shared := range []bool{false, true} {
		measure(fmt.Sprintf("a new branch's base, held %t", shared), func(source *gitPushSource, state EvsGitSourceState) error {
			base, err := source.overlayBase(t.Context(), branchId, tip, state, 10_000, shared)
			if err == nil && (base == nil || base.RefId != mainId || base.Version != 1_000) {
				t.Errorf("a new branch over main takes %+v", base)
			}
			return err
		})
	}
}
