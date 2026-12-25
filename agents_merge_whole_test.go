//go:build !ios_extension && !sidecar_http

// The agents merge of a device that gives its whole store over (storage_migrate_merge.go's LeaveBehind and Compare;
// decisions 1339 and 1347) in agents_merge_test.go's world: another sidecar's agent left out by name and the rest
// carried; a cut at every write, before it lands and after, and a rerun that ends where a run without one does, each
// agent under the one name its repo's label was filed with; two runs at once; what was taken away in the destination
// staying away; a file both sides hold kept twice, once; and a comparing pass that writes nothing.

package sidecar

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Some of everything a merge carries: two agents of the laptop's whose names the network's store gives to others, one
// launched by the other, with a status and a summary; a message; and a file each store holds with its own content.
type agentsMergeTestWhole struct {
	*agentsMergeTest
	ana, bob         Id
	anaRepo, bobRepo Id
	messagePath      string
}

func newAgentsMergeTestWhole(t *testing.T) *agentsMergeTestWhole {
	t.Helper()
	test := &agentsMergeTestWhole{
		agentsMergeTest: newAgentsMergeTest(t), ana: testConfigId("island ana"), bob: testConfigId("island bob"),
		anaRepo: testConfigId("island ana's repo"), bobRepo: testConfigId("island bob's repo"),
	}
	test.leaveBehind = true
	world := test.world
	test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", test.ana, world.laptop, "", test.anaRepo), false, &test.ana)
	test.put(test.sourceId, world.laptop, agentStatusPath("ana"), test.status(AgentStateWorking, "testing"), false, &test.ana)
	test.put(test.sourceId, world.laptop, AgentSummaryPath("ana"), test.summary("ana's summary"), false, &test.ana)
	test.put(test.sourceId, world.laptop, AgentCardPath("bob"), test.card("bob", test.bob, world.laptop, "ana", test.bobRepo), false, &test.bob)
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	message, data := test.message(thread, 1, AgentMessageFrom{MemberId: world.member, Person: true}, "What are you all doing?")
	test.messagePath = message.Path()
	test.put(test.sourceId, world.laptop, test.messagePath, data, false, nil)
	test.put(test.sourceId, world.laptop, "notes/plan.md", []byte("the island's plan"), false, nil)
	test.put(test.sourceId, world.laptop, "notes/same.md", []byte("the same on both"), false, nil)
	for _, name := range []AgentName{"ana", "bob"} {
		other := testConfigId("network " + string(name))
		test.put(test.destinationId, world.phone, AgentCardPath(name), test.card(name, other, world.phone, "", Id{}), false, &other)
	}
	test.put(test.destinationId, world.phone, "notes/plan.md", []byte("the network's plan"), false, nil)
	test.put(test.destinationId, world.phone, "notes/same.md", []byte("the same on both"), false, nil)
	return test
}

// Files the labels of the source's agent repos in the destination's log, as the join step does before the merge.
func (self *agentsMergeTestWhole) join() map[Id]string {
	self.t.Helper()
	names := map[Id]string{}
	for _, repoId := range []Id{self.anaRepo, self.bobRepo} {
		run, err := self.runOf(&AgentsMergeArgs{})
		if err != nil {
			self.t.Fatal(err)
		}
		name, labelMac, err := run.label(self.world.ctx, repoId)
		if err != nil || !bytes.Equal(labelMac, self.world.labelKey.Mac(AgentName(name))) {
			self.t.Fatalf("the label: %q, %v", name, err)
		}
		if err := self.labels.Label(self.world.ctx, &AgentsMergeRepoLabel{RepoId: repoId, Name: AgentName(name), LabelMac: labelMac}); err != nil {
			self.t.Fatal(err)
		}
		names[repoId] = name
	}
	return names
}

// The merge over the labels the destination's log holds.
func (self *agentsMergeTestWhole) carry() (*StorageMergeResult, error) {
	return self.mergeWith(&AgentsMergeArgs{})
}

// Requires the comparing pass to find missing things missing and behind things behind, and to write nothing.
func (self *agentsMergeTestWhole) requireCompare(missing int, behind int) *StorageMergeResult {
	self.t.Helper()
	paths, writes := self.pathCount(), self.world.writeCount
	self.compare = true
	result, err := self.carry()
	self.compare = false
	if err != nil || result.Missing != missing || result.Behind != behind || result.Written != 0 || result.Beside != 0 {
		self.t.Fatalf("the comparing pass: %+v, %v; want %d missing, %d behind", result, err, missing, behind)
	}
	if self.pathCount() != paths || self.world.writeCount != writes {
		self.t.Fatal("the comparing pass wrote")
	}
	return result
}

// The standing files of the destination by path.
func (self *agentsMergeTestWhole) standing() map[string]string {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	files := map[string]string{}
	repo := self.world.repo(self.destinationId)
	for path := range repo.paths {
		if version := repo.newest(path); !version.removed {
			files[path] = string(version.data)
		}
	}
	return files
}

// Calls act before write number at of the destination, counted from 1.
func (self *agentsMergeTestWhole) beforeWriteAt(at int, act func()) {
	count := 0
	var before func()
	before = func() {
		if count += 1; count < at {
			self.world.stateLock.Lock()
			self.world.beforeWrite = before
			self.world.stateLock.Unlock()
			return
		}
		act()
	}
	self.world.beforeWrite = before
}

// Both agents come over beside the ones that have their names, the launched one naming its parent's new name; the plan
// both sides wrote stands twice, the file alike on both once; and a rerun writes nothing.
func TestAgentsMergeWholeTakesEverythingOnce(t *testing.T) {
	test := newAgentsMergeTestWhole(t)
	// two cards, a status, a summary, a message and the plan
	test.requireCompare(6, 0)
	if names := test.join(); names[test.anaRepo] != "ana-2" || names[test.bobRepo] != "bob-2" {
		t.Fatalf("the names: %v", names)
	}
	result, err := test.carry()
	if err != nil || result.Written != 5 || result.Beside != 1 || result.Kept != 1 || result.Behind != 0 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if card := test.landedCard("ana-2"); card.AgentId != test.ana || card.AgentRepo != test.anaRepo {
		t.Fatalf("ana-2: %+v", card)
	}
	if card := test.landedCard("bob-2"); card.AgentId != test.bob || card.Parent != "ana-2" {
		t.Fatalf("bob-2: %+v", card)
	}
	files := test.standing()
	if files["notes/plan.md"] != "the network's plan" || files["notes/plan (Pixel).md"] != "the island's plan" || files["notes/same (Pixel).md"] != "" {
		t.Fatalf("the notes: %v", files)
	}
	test.requireCompare(0, 0)
	writes := test.world.writeCount
	if again, err := test.carry(); err != nil || again.Written != 0 || again.Beside != 0 || test.world.writeCount != writes {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
	// a file carried and changed since is no other file: no copy of the old content goes beside it
	test.put(test.sourceId, test.world.laptop, "notes/late.md", []byte("late"), false, nil)
	if _, err := test.carry(); err != nil {
		t.Fatal(err)
	}
	test.put(test.destinationId, test.world.phone, "notes/late.md", []byte("late, and changed there"), false, nil)
	test.requireCompare(0, 0)
	if again, err := test.carry(); err != nil || again.Beside != 0 || test.holds("notes/late (Pixel).md") {
		t.Fatalf("after a change: %+v, %v", again, err)
	}
}

// A run cut at each write, before it lands and after it landed with its answer lost, then run again, ends as a run
// without a cut: nothing twice, nothing lost, and every agent under the name its label was filed with.
func TestAgentsMergeWholeGoesOnAfterACutAtEveryWrite(t *testing.T) {
	whole := newAgentsMergeTestWhole(t)
	whole.join()
	before := whole.world.writeCount
	if _, err := whole.carry(); err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(maps.Keys(whole.standing()))
	writeCount := whole.world.writeCount - before
	if writeCount != 6 {
		t.Fatalf("%d writes", writeCount)
	}
	for at := 1; at <= writeCount; at += 1 {
		for _, isLanded := range []bool{false, true} {
			test := newAgentsMergeTestWhole(t)
			names := test.join()
			test.beforeWriteAt(at, func() {
				test.world.stateLock.Lock()
				defer test.world.stateLock.Unlock()
				if isLanded {
					test.world.loseAnswers = 1
				} else {
					test.world.writeRefused[test.world.laptop] = true
				}
			})
			if _, err := test.carry(); !errors.Is(err, errTestAgentsAnswerLost) && !errors.Is(err, ErrEvsWriteInvalid) {
				t.Fatalf("cut at %d, landed %t: %v", at, isLanded, err)
			}
			delete(test.world.writeRefused, test.world.laptop)
			if again := test.join(); !maps.Equal(again, names) {
				t.Fatalf("cut at %d, landed %t: the names %v became %v", at, isLanded, names, again)
			}
			if _, err := test.carry(); err != nil {
				t.Fatalf("again after %d, landed %t: %v", at, isLanded, err)
			}
			// the thread's and the message's ids are each world's own: the paths are counted, the rest named
			got := slices.Sorted(maps.Keys(test.standing()))
			if len(got) != len(want) || !test.holds(test.messagePath) {
				t.Fatalf("cut at %d, landed %t: %v, want %v", at, isLanded, got, want)
			}
			test.requireCompare(0, 0)
		}
	}
}

// A whole second run before each write of a first: the first either finds everything there or stops for its next run,
// and the destination holds everything once.
func TestAgentsMergeWholeOfTwoRunsAtOnce(t *testing.T) {
	for at := 1; at <= 6; at += 1 {
		test := newAgentsMergeTestWhole(t)
		test.join()
		test.beforeWriteAt(at, func() {
			if _, err := test.carry(); err != nil {
				t.Fatal(err)
			}
		})
		if _, err := test.carry(); err != nil && !errors.Is(err, ErrStorageMergeConflict) {
			t.Fatalf("beside at %d: %v", at, err)
		}
		if _, err := test.carry(); err != nil {
			t.Fatal(err)
		}
		// what stood, and the merge's six
		if files := test.standing(); len(files) != 4+6 {
			t.Fatalf("beside at %d: %v", at, files)
		}
		test.requireCompare(0, 0)
	}
}

// Another sidecar's agent is left out and named, with its status, and the laptop's come over: the one it launched
// names no parent, since the name may be another agent's in the destination. Its repo gets no label.
func TestAgentsMergeWholeLeavesOutAnotherSidecarsAgent(t *testing.T) {
	test := newAgentsMergeTestWhole(t)
	world := test.world
	docs, launched := testConfigId("docs on the phone"), testConfigId("launched by docs")
	docsRepo := testConfigId("docs's repo")
	test.put(test.sourceId, world.phone, AgentCardPath("docs"), test.card("docs", docs, world.phone, "", docsRepo), false, &docs)
	test.put(test.sourceId, world.phone, agentStatusPath("docs"), test.status(AgentStateWorking, "writing"), false, &docs)
	test.put(test.sourceId, world.laptop, AgentCardPath("eve"), test.card("eve", launched, world.laptop, "docs", Id{}), false, &launched)
	run, err := test.runOf(&AgentsMergeArgs{})
	if err != nil {
		t.Fatal(err)
	}
	if name, _, err := run.label(world.ctx, docsRepo); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a label of an agent left out: %q, %v", name, err)
	}
	test.join()
	result, err := test.carry()
	if err != nil || result.Behind != 1 || !slices.Equal(result.BehindNames, []string{"docs"}) {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if test.holds(AgentCardPath("docs")) || test.holds(agentStatusPath("docs")) {
		t.Fatal("another sidecar's agent came over")
	}
	if card := test.landedCard("eve"); card.AgentId != launched || card.Parent != "" {
		t.Fatalf("eve: %+v", card)
	}
	if left := test.requireCompare(0, 1); !slices.Equal(left.BehindNames, []string{"docs"}) {
		t.Fatalf("the comparing pass: %+v", left)
	}
}

// An agent, a message and a file taken away in the destination after they came over stay away, the agent's status and
// summary with it, and nothing of them is missing. A name that another agent had there and left is no reason to
// leave one of the source's out: it takes the next.
func TestAgentsMergeWholeLeavesWhatTheDestinationTookAway(t *testing.T) {
	test := newAgentsMergeTestWhole(t)
	world := test.world
	left := testConfigId("an agent that left")
	test.put(test.destinationId, world.phone, AgentCardPath("ana-2"), test.card("ana-2", left, world.phone, "", Id{}), false, &left)
	test.put(test.destinationId, world.phone, AgentCardPath("ana-2"), nil, false, nil)
	if names := test.join(); names[test.anaRepo] != "ana-3" {
		t.Fatalf("the names: %v", names)
	}
	if _, err := test.carry(); err != nil {
		t.Fatal(err)
	}
	if card := test.landedCard("ana-3"); card.AgentId != test.ana {
		t.Fatalf("ana-3: %+v", card)
	}
	removed := []string{AgentCardPath("ana-3"), agentStatusPath("ana-3"), AgentSummaryPath("ana-3"), test.messagePath, "notes/plan (Pixel).md"}
	for _, path := range removed {
		test.put(test.destinationId, world.laptop, path, nil, false, nil)
	}
	test.requireCompare(0, 0)
	result, err := test.carry()
	if err != nil || result.Written != 0 || result.Beside != 0 || result.Behind != 0 {
		t.Fatalf("the rerun: %+v, %v", result, err)
	}
	for _, path := range removed {
		if test.holds(path) {
			t.Fatalf("%s came back", path)
		}
	}
	if test.holds(AgentCardPath("ana-4")) {
		t.Fatal("the agent came back under another name")
	}
}

// A status, a message and a file that are damaged or lost with no erasure naming them are left out by name and the rest
// comes over: the comparing pass keeps the source from being freed. A merge that may leave nothing out fails.
func TestAgentsMergeWholeNamesWhatCantBeRead(t *testing.T) {
	for _, readErr := range []error{ErrEvsObjectMissing, ErrEvsSealInvalid} {
		test := newAgentsMergeTestWhole(t)
		source := test.world.repo(test.sourceId)
		for _, path := range []string{agentStatusPath("ana"), "notes/plan.md", test.messagePath} {
			source.newest(path).readErr = readErr
		}
		test.join()
		test.leaveBehind = false
		if _, err := test.carry(); !errors.Is(err, readErr) {
			t.Fatalf("%v: a merge that leaves nothing out: %v", readErr, err)
		}
		test.leaveBehind = true
		behindNames := []string{"ana", "notes/plan.md", test.messagePath}
		test.requireCompare(3, 3)
		result, err := test.carry()
		if err != nil || result.Written != 3 || result.Beside != 0 || result.Kept != 1 || !slices.Equal(result.BehindNames, behindNames) {
			t.Fatalf("%v: the merge: %+v, %v", readErr, result, err)
		}
		if card := test.landedCard("ana-2"); card.AgentId != test.ana || test.holds(agentStatusPath("ana-2")) {
			t.Fatalf("%v: ana-2: %+v", readErr, card)
		}
		if left := test.requireCompare(0, 3); !slices.Equal(left.BehindNames, behindNames) {
			t.Fatalf("%v: the comparing pass: %+v", readErr, left)
		}
	}
}

// The merge's place in the registry takes the args the engine gives it: a comparing pass over no repos refuses.
func TestAgentsMergeLabelRefusesWithoutRepos(t *testing.T) {
	if _, _, err := AgentsMergeLabel(t.Context(), nil, NewId()); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("no args: %v", err)
	}
	args := &StorageMergeArgs{Kind: protocol.RepoKind_REPO_KIND_AGENTS}
	if _, _, err := AgentsMergeLabel(t.Context(), args, NewId()); !errors.Is(err, ErrStorageMergeRefused) || args.LeaveBehind {
		t.Fatalf("no repos: %v", err)
	}
}
