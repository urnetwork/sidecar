//go:build !ios_extension && !sidecar_http

// The agents merge (storage-compute-agents; DESIGN-COMPUTE §20.4, D-SKILL-13, §20.5's suffix): an island's agents repo
// merged into the destination's as the union of their paths. An agent whose name the destination holds for another
// takes the next free suffix, its card, status and summary moving and the cards naming it as parent with it, its repo's
// label asked under the new name; one agent on both joins; a thread keeps its paths; a rerun writes nothing; and the
// destination's readers take every copy. Another sidecar's agent refuses the merge before it writes, as does a name
// with no suffix left; the default labels bind only what the destination's log holds; no copy reads more trusted than
// its source; a status that read offline is written offline; the copies go in the source's time order as its readers
// can tell it; a name taken meanwhile stops the merge; and the registry's merge runs over evs, its message copies
// passing the inbox guard. On an island the skill's answers name it, a Team broadcast's aside, and elsewhere they read
// as before.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A merge's two agents repos in one agents world, the member's laptop the device that merges.
type agentsMergeTest struct {
	t             *testing.T
	world         *testAgentCardsWorld
	sourceWorld   *testAgentCardsWorld
	settings      *SkillSettings
	sourceId      Id
	destinationId Id
	labels        *agentsMergeTestLabels
	targets       map[Id]Id
}

// The repo ID used by the fake reader and writer.
func (self *testAgentsRepoAs) RepoId() Id {
	return self.repo.repoId
}

// The engine's join step as a test stands it in: each label the merge asks for, filed in the world's log.
type agentsMergeTestLabels struct {
	world  *testAgentCardsWorld
	asked  []*AgentsMergeLabel
	refuse bool
}

// Files label in the world's log as the join step would, recording it, or refuses where the test says to.
func (self *agentsMergeTestLabels) Label(ctx context.Context, label *AgentsMergeLabel) error {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.asked = append(self.asked, label)
	if self.refuse {
		return fmt.Errorf("%w: the join refused", ErrStorageMergeRefused)
	}
	self.world.agentRepos[label.RepoId] = self.world.member
	self.world.agentRepoLabels[label.RepoId] = bytes.Clone(label.LabelMac)
	return nil
}

// Two empty agents repos with independently configured standing singletons.
func newAgentsMergeTest(t *testing.T) *agentsMergeTest {
	t.Helper()
	world := newTestAgentCardsWorld(t)
	sourceWorld := newTestAgentCardsWorld(t)
	test := &agentsMergeTest{
		t: t, world: world, sourceWorld: sourceWorld, settings: world.settings, sourceId: testConfigId("island agents"),
		destinationId: testConfigId("network agents"), labels: &agentsMergeTestLabels{world: world},
	}
	world.repo(test.sourceId)
	world.repo(test.destinationId)
	sourceWorld.agentsRepos[sourceWorld.member] = test.sourceId
	world.agentsRepos[world.member] = test.destinationId
	return test
}

// Writes data at path in repoId as signer, its push sealing tainted and agentId.
func (self *agentsMergeTest) put(repoId Id, signer Id, path string, data []byte, tainted bool, agentId *Id) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.repo(repoId).putAs(signer, path, data, tainted, agentId)
}

// An agent's card, the agent on sidecarId.
func (self *agentsMergeTest) card(name AgentName, agentId Id, sidecarId Id, parent AgentName, agentRepo Id) []byte {
	self.t.Helper()
	encoded, err := EncodeAgentCard(&AgentCard{
		Name: name, AgentId: agentId, SidecarId: sidecarId, Harness: "ur-harness 1.0", Model: "local-gemma",
		AgentRepo: agentRepo, Started: self.world.now(), Parent: parent,
	}, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return encoded
}

// The person's me card.
func (self *agentsMergeTest) meCard(repoId Id) []byte {
	self.t.Helper()
	encoded, err := EncodeAgentCard(&AgentCard{
		Name: AgentNameMe, MemberId: self.world.member, AgentRepo: repoId,
		Harness: "ur-harness 1.0", Started: self.world.now(),
	}, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return encoded
}

// A status in state.
func (self *agentsMergeTest) status(state AgentState, activity string) []byte {
	self.t.Helper()
	encoded, err := EncodeAgentStatus(&AgentStatus{
		State: state, Activity: activity, Task: "the migration's tests", Updated: self.world.now(), RunId: testConfigId("a run"),
	}, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return encoded
}

// An agent's own summary.
func (self *agentsMergeTest) summary(text string) []byte {
	self.t.Helper()
	encoded, err := EncodeAgentSummary(&AgentSummary{Source: AgentSummarySourceAgent, Text: text}, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return encoded
}

// A message of thread to every agent, and its bytes.
func (self *agentsMergeTest) message(thread AgentThreadId, seq uint64, from AgentMessageFrom, body string) (*AgentMessage, []byte) {
	self.t.Helper()
	id, err := NewAgentMessageId()
	if err != nil {
		self.t.Fatal(err)
	}
	message := &AgentMessage{
		Id: id, Thread: thread, Seq: seq, From: from, Kind: AgentMessageKindMessage, Body: body, Created: self.world.now(),
	}
	encoded, err := EncodeAgentMessage(message, self.settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return message, encoded
}

// The merge as the laptop runs it over the world's two repos, args' seams beside the test's own.
func (self *agentsMergeTest) mergeWith(args *AgentsMergeArgs) (*StorageMergeResult, error) {
	world := self.world
	if args.LabelKey == nil {
		args.LabelKey = func(ctx context.Context, merge *StorageMergeArgs) (*AgentRepoLabelKey, error) {
			return world.labelKey, nil
		}
	}
	if args.Settings == nil {
		args.Settings = self.settings
	}
	if args.Clock == nil {
		args.Clock = world.clock
	}
	destinationAuthority := &testAgentsAuthority{world: world}
	sourceAuthority := &testAgentsAuthority{world: self.sourceWorld}
	run, err := NewAgentsMerge(args).over(&StorageMergeArgs{
		MigrationId: testConfigId("agents migration"), Kind: protocol.RepoKind_REPO_KIND_AGENTS, Targets: self.targets,
		SourceLabel: "Pixel", Store: newTestAgentsStore(), Settings: DefaultStorageMergeSettings(),
	}, &testAgentsRepoAs{repo: world.repo(self.sourceId), signer: world.laptop},
		&testAgentsRepoAs{repo: world.repo(self.destinationId), signer: world.laptop},
		world.laptop, sourceAuthority, destinationAuthority)
	if err != nil {
		return nil, err
	}
	return run.run(world.ctx)
}

// The merge with the test's join stand-in.
func (self *agentsMergeTest) merge() (*StorageMergeResult, error) {
	return self.mergeWith(&AgentsMergeArgs{Labels: self.labels})
}

// The newest version of path in the destination, failing where none stands.
func (self *agentsMergeTest) landed(path string) *testAgentsVersion {
	self.t.Helper()
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	version := self.world.repo(self.destinationId).newest(path)
	if version == nil || version.removed {
		self.t.Fatalf("%s did not land", path)
	}
	return version
}

// Whether path stands in the destination.
func (self *agentsMergeTest) holds(path string) bool {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	version := self.world.repo(self.destinationId).newest(path)
	return version != nil && !version.removed
}

// How many paths the destination holds.
func (self *agentsMergeTest) pathCount() int {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return len(self.world.repo(self.destinationId).paths)
}

// The card at name in the destination.
func (self *agentsMergeTest) landedCard(name AgentName) *AgentCard {
	self.t.Helper()
	card, err := ParseAgentCard(self.landed(AgentCardPath(name)).data, self.settings)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	return card
}

// The verdict repoId's readers give the message at path: its first version, its from's name and repo confirmed by
// repoId's cards.
func (self *agentsMergeTest) trust(repoId Id, path string) *AgentMessageTrust {
	self.t.Helper()
	world := self.world
	repo := &testAgentsRepoAs{repo: world.repo(repoId), signer: world.laptop}
	authority := &testAgentsAuthority{world: world}
	first, err := world.client(world.laptop).readMessageFirst(world.ctx, repo, path)
	if err != nil {
		self.t.Fatalf("%s: %v", path, err)
	}
	message, err := ParseAgentMessage(first.data, self.settings)
	if err != nil {
		self.t.Fatalf("%s: %v", path, err)
	}
	judge := &agentMessageJudge{authority: authority, memberId: world.member, card: func(name AgentName) *AgentCard {
		read, err := agentsReaderCheck(world.ctx, repo, authority, world.member, name, self.settings, nil)
		if err != nil {
			return nil
		}
		return read.Card
	}}
	return judge.judge(message, first.version.SignerSidecarId, first.provenance)
}

// D-SKILL-13's union: ana, whose name the destination holds for another agent, takes the next free suffix past ana-2,
// its card, status and summary moving to ana-3 and bob, launched by it, naming ana-3; dee, on both, joins and keeps
// the destination's summary; the person's me card, the thread and a note land; each agent's repo is asked its label
// under its name there. The destination's readers take every copy, and a rerun writes nothing and asks nothing.
func TestAgentsMergeTakesTheUnionAndSuffixesATakenName(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	laptop, phone := world.laptop, world.phone
	ana, bob, dee := testConfigId("ana on the island"), testConfigId("bob on the island"), testConfigId("dee")
	otherAna, thirdAna := testConfigId("ana on the network store"), testConfigId("a third ana")
	anaRepo, bobRepo, meRepo := testConfigId("ana's repo"), testConfigId("bob's repo"), testConfigId("the me repo")
	status, summary := test.status(AgentStateWorking, "running the migration's tests"), test.summary("ana's summary")
	test.put(test.sourceId, laptop, AgentCardPath("ana"), test.card("ana", ana, laptop, "", anaRepo), false, &ana)
	test.put(test.sourceId, laptop, "status/ana.json", status, false, &ana)
	test.put(test.sourceId, laptop, "summary/ana.md", summary, false, &ana)
	test.put(test.sourceId, laptop, AgentCardPath("bob"), test.card("bob", bob, laptop, "ana", bobRepo), false, &bob)
	test.put(test.sourceId, laptop, AgentCardPath("dee"), test.card("dee", dee, laptop, "", Id{}), false, &dee)
	test.put(test.sourceId, laptop, "summary/dee.md", test.summary("dee's summary, the island's"), false, &dee)
	test.put(test.sourceId, phone, AgentCardPath(AgentNameMe), test.meCard(meRepo), false, nil)
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	asked, askedData := test.message(thread, 1, AgentMessageFrom{MemberId: world.member, Person: true}, "What are you all doing?")
	test.put(test.sourceId, laptop, asked.Path(), askedData, false, nil)
	report, reportData := test.message(thread, 2, AgentMessageFrom{
		MemberId: world.member, Name: "ana", AgentId: ana, SidecarId: laptop, RepoId: anaRepo,
	}, "Running the tests.")
	test.put(test.sourceId, laptop, report.Path(), reportData, false, &ana)
	test.put(test.sourceId, laptop, "notes/plan.md", []byte("the plan"), false, nil)
	test.put(test.destinationId, phone, AgentCardPath("ana"), test.card("ana", otherAna, phone, "", Id{}), false, &otherAna)
	test.put(test.destinationId, phone, AgentCardPath("ana-2"), test.card("ana-2", thirdAna, phone, "", Id{}), false, &thirdAna)
	test.put(test.destinationId, laptop, AgentCardPath("dee"), test.card("dee", dee, laptop, "", Id{}), false, &dee)
	test.put(test.destinationId, laptop, "summary/dee.md", test.summary("dee's summary, the network's"), false, &dee)
	if trust := test.trust(test.sourceId, report.Path()); trust.Class != AgentMessageTrustMemberRun {
		t.Fatalf("the report on the island: %+v", trust)
	}

	result, err := test.merge()
	if err != nil {
		t.Fatal(err)
	}
	// ana-3's card, status and summary, bob's and me's cards, the two messages and the note written; dee's card and
	// summary kept
	if result.Written != 8 || result.Kept != 2 || result.Beside != 0 {
		t.Fatalf("the merge: %+v", result)
	}
	moved := test.landedCard("ana-3")
	if moved.AgentId != ana || moved.SidecarId != laptop || moved.AgentRepo != anaRepo {
		t.Errorf("ana-3: %+v", moved)
	}
	if !bytes.Equal(test.landed("status/ana-3.json").data, status) || !bytes.Equal(test.landed("summary/ana-3.md").data, summary) {
		t.Error("ana's status and summary did not move to ana-3")
	}
	if test.holds("status/ana.json") || test.holds("summary/ana.md") {
		t.Error("ana's status or summary landed under the other ana's name")
	}
	if launched := test.landedCard("bob"); launched.Parent != "ana-3" || launched.AgentId != bob {
		t.Errorf("bob: %+v", launched)
	}
	if held := test.landedCard("ana"); held.AgentId != otherAna {
		t.Errorf("the destination's ana: %+v", held)
	}
	if got := string(test.landed("summary/dee.md").data); !strings.Contains(got, "the network's") {
		t.Errorf("dee's summary: %q", got)
	}
	if !bytes.Equal(test.landed("notes/plan.md").data, []byte("the plan")) {
		t.Error("the note did not land")
	}
	if me := test.landedCard(AgentNameMe); !me.Person() || me.AgentRepo != meRepo {
		t.Errorf("the me card: %+v", me)
	}
	wantLabels := []*AgentsMergeLabel{
		{MigrationId: testConfigId("agents migration"), RepoId: anaRepo, Name: "ana-3", LabelMac: world.labelKey.Mac("ana-3")},
		{MigrationId: testConfigId("agents migration"), RepoId: bobRepo, Name: "bob", LabelMac: world.labelKey.Mac("bob")},
		{
			MigrationId: testConfigId("agents migration"), RepoId: meRepo,
			Name: AgentNameMe, LabelMac: world.labelKey.Mac(AgentNameMe),
		},
	}
	if len(test.labels.asked) != len(wantLabels) {
		t.Fatalf("labels asked: %+v", test.labels.asked)
	}
	for i, want := range wantLabels {
		got := test.labels.asked[i]
		if got.MigrationId != want.MigrationId || got.RepoId != want.RepoId || got.Name != want.Name || !bytes.Equal(got.LabelMac, want.LabelMac) {
			t.Errorf("label %d: %+v, wanted %+v", i, got, want)
		}
	}
	// the thread keeps its paths: the person's own message as trusted as it was, the agent's copy no longer the run's
	if copied := test.landed(asked.Path()); copied.tainted || copied.agentId != nil || copied.signer != laptop || !bytes.Equal(copied.data, askedData) {
		t.Errorf("the person's message: %+v", copied)
	}
	if copied := test.landed(report.Path()); !copied.tainted || copied.agentId != nil || !bytes.Equal(copied.data, reportData) {
		t.Errorf("the report: %+v", copied)
	}
	if trust := test.trust(test.destinationId, asked.Path()); trust.Class != AgentMessageTrustPerson {
		t.Errorf("the person's message in the destination: %+v", trust)
	}
	if trust := test.trust(test.destinationId, report.Path()); trust.Class != AgentMessageTrustUntrusted {
		t.Errorf("the report in the destination: %+v", trust)
	}
	// the destination's readers take every card, status and summary the merge wrote
	list, err := world.client(laptop).List(world.ctx, &AgentListArgs{})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range list.Agents {
		names = append(names, entry.Name)
	}
	if !slices.Equal(names, []string{"ana", "ana-2", "ana-3", "bob", "dee", "me"}) {
		t.Fatalf("the destination's agents: %v", names)
	}
	if entry := testAgentListEntry(list, "ana-3"); !entry.Trusted || entry.State != string(AgentStateWorking) || entry.Summary != "ana's summary" {
		t.Errorf("ana-3 as the destination's readers take it: %+v", entry)
	}
	if entry := testAgentListEntry(list, "bob"); entry.Parent != "ana-3" || !entry.Trusted {
		t.Errorf("bob as the destination's readers take it: %+v", entry)
	}
	if world.alarmCount() != 0 {
		t.Errorf("the destination's readers alarmed: %+v", world.alarms)
	}
	// a rerun finds its own writes, and asks for no label of an agent it joins
	again, err := test.merge()
	if err != nil || again.Written != 0 || again.Kept != 10 || len(test.labels.asked) != len(wantLabels) {
		t.Fatalf("a rerun: %+v, %v, %d labels", again, err, len(test.labels.asked))
	}
}

// A card the source's readers take from another sidecar, here an agent of the phone's, is one this device's copy
// would not carry: the merge refuses before it writes anything or asks any label.
func TestAgentsMergeRefusesAnotherSidecarsAgentBeforeItWrites(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	ana, docs := testConfigId("ana"), testConfigId("docs on the phone")
	test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", ana, world.laptop, "", testConfigId("ana's repo")), false, &ana)
	test.put(test.sourceId, world.phone, AgentCardPath("docs"), test.card("docs", docs, world.phone, "", Id{}), false, &docs)
	test.put(test.sourceId, world.laptop, "notes/plan.md", []byte("the plan"), false, nil)
	_, err := test.merge()
	if !errors.Is(err, ErrStorageMergeRefused) || !strings.Contains(err.Error(), "docs") {
		t.Fatalf("the merge: %v", err)
	}
	if test.pathCount() != 0 || len(test.labels.asked) != 0 {
		t.Fatalf("a refused merge wrote %d paths and asked %d labels", test.pathCount(), len(test.labels.asked))
	}
	// a card no reader takes, the phone's forgery of one of the laptop's, stays behind and refuses nothing
	world.stateLock.Lock()
	delete(world.repo(test.sourceId).paths, AgentCardPath("docs"))
	world.stateLock.Unlock()
	test.put(test.sourceId, world.phone, AgentCardPath("ghost"), test.card("ghost", testConfigId("ghost"), world.laptop, "", Id{}), false, nil)
	result, err := test.merge()
	if err != nil || result.Written != 2 || test.holds(AgentCardPath("ghost")) {
		t.Fatalf("the merge past the forgery: %+v, %v", result, err)
	}
}

// A card valid only in the source still counts when deciding whether this device can carry the whole repo.
func TestAgentsMergeRefusesSourceOnlyCardsBeforeCopying(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	delete(world.members, world.phone)
	docs := testConfigId("docs on the island phone")
	card := test.card("docs", docs, world.phone, "", Id{})
	test.put(test.sourceId, world.phone, AgentCardPath("docs"), card, false, &docs)
	test.put(test.sourceId, world.laptop, "notes/plan.md", []byte("the plan"), false, nil)
	_, err := test.merge()
	if !errors.Is(err, ErrStorageMergeRefused) || !strings.Contains(err.Error(), "docs") {
		t.Fatalf("the merge: %v", err)
	}
	if test.pathCount() != 0 || len(test.labels.asked) != 0 {
		t.Fatalf("a refused merge wrote %d paths and asked %d labels", test.pathCount(), len(test.labels.asked))
	}
}

// A driver without the same source member cannot carry even a file outside the agents layout.
func TestAgentsMergeRequiresTheSameMemberInBothStores(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	test.sourceWorld.members[world.laptop] = world.otherMember
	test.put(test.sourceId, world.laptop, "notes/plan.md", []byte("the plan"), false, nil)
	if _, err := test.merge(); !errors.Is(err, ErrStorageMergeRefused) || test.pathCount() != 0 {
		t.Fatalf("the merge wrote %d paths: %v", test.pathCount(), err)
	}
}

// The driver and repo kind are insufficient without the standing singleton from each store's own log.
func TestAgentsMergeRequiresTheStandingSingletonInBothStores(t *testing.T) {
	for _, testCase := range []struct {
		store   string
		missing bool
	}{
		{store: "source"}, {store: "destination"},
		{store: "source", missing: true}, {store: "destination", missing: true},
	} {
		name := testCase.store + " noncanonical"
		if testCase.missing {
			name = testCase.store + " missing"
		}
		t.Run(name, func(t *testing.T) {
			test := newAgentsMergeTest(t)
			world := test.world
			config := world
			if testCase.store == "source" {
				config = test.sourceWorld
			}
			if testCase.missing {
				delete(config.agentsRepos, world.member)
			} else {
				config.agentsRepos[world.member] = testConfigId("a different standing agents repo")
			}
			test.put(test.sourceId, world.laptop, "notes/plan.md", []byte("the plan"), false, nil)
			_, err := test.merge()
			if !errors.Is(err, ErrStorageMergeRefused) || !strings.Contains(err.Error(), "the "+testCase.store+" must") {
				t.Fatalf("the merge: %v", err)
			}
			if test.pathCount() != 0 || len(test.labels.asked) != 0 {
				t.Fatal("a refused merge changed files or labels")
			}
		})
	}
}

// The default labels are the destination's log as it stands: a carried agent's repo whose label the log does not
// hold refuses the merge before it writes, and once the log binds the repo, where it merged into another, to the
// name the agent takes there, the card lands naming that repo.
func TestAgentsMergeLabelsBindOnlyWhatTheDestinationsLogHolds(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	source := test.sourceWorld
	ana, otherAna := testConfigId("ana"), testConfigId("the network's ana")
	anaRepo, mergedRepo := testConfigId("ana's repo"), testConfigId("the repo ana's merged into")
	test.targets = map[Id]Id{anaRepo: mergedRepo}
	source.agentRepos[mergedRepo] = world.member
	source.agentRepoLabels[mergedRepo] = world.labelKey.Mac("ana-2")
	test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", ana, world.laptop, "", anaRepo), false, &ana)
	test.put(test.destinationId, world.phone, AgentCardPath("ana"), test.card("ana", otherAna, world.phone, "", Id{}), false, &otherAna)
	paths := test.pathCount()
	if _, err := test.mergeWith(&AgentsMergeArgs{}); !errors.Is(err, ErrStorageMergeRefused) || test.pathCount() != paths {
		t.Fatalf("a label the log does not hold: %v, %d paths", err, test.pathCount())
	}
	// the source's own label, filed under ana, binds nothing under ana-2
	world.stateLock.Lock()
	world.agentRepos[mergedRepo] = world.member
	world.agentRepoLabels[mergedRepo] = world.labelKey.Mac("ana")
	world.stateLock.Unlock()
	if _, err := test.mergeWith(&AgentsMergeArgs{}); !errors.Is(err, ErrStorageMergeRefused) || test.pathCount() != paths {
		t.Fatalf("a label of the old name: %v, %d paths", err, test.pathCount())
	}
	// a join that refuses refuses the merge too
	test.labels.refuse = true
	if _, err := test.merge(); !errors.Is(err, ErrStorageMergeRefused) || test.pathCount() != paths {
		t.Fatalf("a join that refused: %v", err)
	}
	world.stateLock.Lock()
	world.agentRepoLabels[mergedRepo] = world.labelKey.Mac("ana-2")
	world.stateLock.Unlock()
	if _, err := test.mergeWith(&AgentsMergeArgs{}); err != nil {
		t.Fatal(err)
	}
	if card := test.landedCard("ana-2"); card.AgentRepo != mergedRepo || card.AgentId != ana {
		t.Fatalf("ana-2: %+v", card)
	}
}

// No copy reads more trusted than its source: a card and status a tainted run wrote land tainted; a message the
// person sent from another device, a tainted run's, an agent's, and one evs gave no provenance of land tainted, only
// this device's own clean push untainted; a support notice from a device of the member lands, one from another
// member's device stays behind with the rest no reader takes: a message rewritten keeps its first version, one
// withheld for its history and a file under inbox/ that is no message stay behind.
func TestAgentsMergeCopiesReadNoMoreTrustedThanTheirSources(t *testing.T) {
	test := newAgentsMergeTest(t)
	test.settings.MessageHistoryMaxCount = 2
	world := test.world
	laptop, phone := world.laptop, world.phone
	fix := testConfigId("fix")
	test.put(test.sourceId, laptop, AgentCardPath("fix"), test.card("fix", fix, laptop, "", Id{}), true, &fix)
	test.put(test.sourceId, laptop, "status/fix.json", test.status(AgentStateWorking, "a tainted run's status"), true, &fix)
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	person := AgentMessageFrom{MemberId: world.member, Person: true}
	own, ownData := test.message(thread, 1, person, "the laptop's person")
	test.put(test.sourceId, laptop, own.Path(), ownData, false, nil)
	phoned, phonedData := test.message(thread, 2, person, "the phone's person")
	test.put(test.sourceId, phone, phoned.Path(), phonedData, false, nil)
	taintedRun, taintedRunData := test.message(thread, 3, person, "a tainted run's")
	test.put(test.sourceId, laptop, taintedRun.Path(), taintedRunData, true, nil)
	agents, agentsData := test.message(thread, 4, AgentMessageFrom{MemberId: world.member, Name: "fix", AgentId: fix, SidecarId: laptop}, "fix's")
	test.put(test.sourceId, laptop, agents.Path(), agentsData, false, &fix)
	unknown, unknownData := test.message(thread, 5, person, "no provenance")
	test.put(test.sourceId, laptop, unknown.Path(), unknownData, false, nil)
	world.stateLock.Lock()
	world.repo(test.sourceId).newest(unknown.Path()).noProvenance = true
	world.stateLock.Unlock()
	rewritten, rewrittenData := test.message(thread, 6, person, "the first version")
	test.put(test.sourceId, laptop, rewritten.Path(), rewrittenData, false, nil)
	test.put(test.sourceId, phone, rewritten.Path(), []byte("another write over it"), false, nil)
	withheld, withheldData := test.message(thread, 7, person, "rewritten past its history's bound")
	for range 3 {
		test.put(test.sourceId, laptop, withheld.Path(), withheldData, false, nil)
	}
	test.put(test.sourceId, laptop, AgentThreadPath(thread)+"/readme.txt", []byte("no message"), false, nil)
	notice := func(seq uint32) (*AgentMessage, []byte) {
		message := &AgentMessage{
			Id: AgentSupportNoticeId(AgentMessageSupportFrom, "100171", seq), Thread: AgentSupportThreadId(AgentMessageSupportFrom, "100171"),
			Seq: uint64(seq), From: AgentMessageFrom{Support: true}, Kind: AgentMessageKindSupport, Created: world.now(),
			Support: &AgentMessageSupport{Product: AgentMessageSupportFrom, Entry: "100171", Seq: seq, Type: "note", Status: "in_progress"},
		}
		encoded, err := EncodeAgentMessage(message, test.settings)
		if err != nil {
			t.Fatal(err)
		}
		return message, encoded
	}
	memberNotice, memberNoticeData := notice(1)
	test.put(test.sourceId, phone, memberNotice.Path(), memberNoticeData, false, nil)
	otherNotice, otherNoticeData := notice(2)
	test.put(test.sourceId, world.otherDevice, otherNotice.Path(), otherNoticeData, false, nil)

	result, err := test.merge()
	if err != nil {
		t.Fatal(err)
	}
	// fix's card and status, six messages and the member's notice
	if result.Written != 9 || result.Kept != 0 {
		t.Fatalf("the merge: %+v", result)
	}
	if !test.landed(AgentCardPath("fix")).tainted || !test.landed("status/fix.json").tainted {
		t.Error("a tainted run's card or status landed untainted")
	}
	if copied := test.landed(own.Path()); copied.tainted {
		t.Error("this device's own clean message landed tainted")
	}
	for _, message := range []*AgentMessage{phoned, taintedRun, agents, unknown} {
		if copied := test.landed(message.Path()); !copied.tainted || copied.agentId != nil {
			t.Errorf("%q landed as %+v", message.Body, copied)
		}
		if trust := test.trust(test.destinationId, message.Path()); trust.Class != AgentMessageTrustUntrusted {
			t.Errorf("%q reads %s in the destination", message.Body, trust.Class)
		}
	}
	if trust := test.trust(test.sourceId, phoned.Path()); trust.Class != AgentMessageTrustPerson {
		t.Errorf("the phone's message on the island: %+v", trust)
	}
	if copied := test.landed(rewritten.Path()); !bytes.Equal(copied.data, rewrittenData) || copied.tainted {
		t.Errorf("the rewritten message: %+v", copied)
	}
	if trust := test.trust(test.destinationId, memberNotice.Path()); trust.Class != AgentMessageTrustSupport {
		t.Errorf("the member's notice in the destination: %+v", trust)
	}
	for _, path := range []string{withheld.Path(), AgentThreadPath(thread) + "/readme.txt", otherNotice.Path()} {
		if test.holds(path) {
			t.Errorf("%s landed", path)
		}
	}
	list, err := world.client(laptop).List(world.ctx, &AgentListArgs{})
	if err != nil || len(list.Agents) != 1 || list.Agents[0].Trusted {
		t.Fatalf("fix as the destination's readers take it: %+v, %v", list, err)
	}
}

// Consent in the destination cannot clean text its original writer was not trusted to write in the source.
func TestAgentsMergeDoesNotBorrowDestinationTrust(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	source := test.sourceWorld
	source.consented[world.laptop] = false
	source.members[world.phone] = world.otherMember
	fix := testConfigId("fix")
	cardPath := AgentCardPath("fix")
	statusPath := agentStatusPath("fix")
	summaryPath := AgentSummaryPath("fix")
	test.put(test.sourceId, world.laptop, cardPath, test.card("fix", fix, world.laptop, "", Id{}), false, &fix)
	test.put(test.sourceId, world.laptop, statusPath, test.status(AgentStateWorking, "testing"), false, &fix)
	test.put(test.sourceId, world.laptop, summaryPath, test.summary("a summary"), false, &fix)
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	message, data := test.message(thread, 1, AgentMessageFrom{MemberId: world.member, Person: true}, "a message")
	test.put(test.sourceId, world.laptop, message.Path(), data, false, nil)
	notice := &AgentMessage{
		Id:      AgentSupportNoticeId(AgentMessageSupportFrom, "100171", 1),
		Thread:  AgentSupportThreadId(AgentMessageSupportFrom, "100171"),
		Seq:     1,
		From:    AgentMessageFrom{Support: true},
		Kind:    AgentMessageKindSupport,
		Created: world.now(),
		Support: &AgentMessageSupport{
			Product: AgentMessageSupportFrom, Entry: "100171", Seq: 1, Type: "note", Status: "in_progress",
		},
	}
	noticeData, err := EncodeAgentMessage(notice, test.settings)
	if err != nil {
		t.Fatal(err)
	}
	test.put(test.sourceId, world.phone, notice.Path(), noticeData, false, nil)
	if _, err := test.merge(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{cardPath, statusPath, summaryPath, message.Path()} {
		if !test.landed(path).tainted {
			t.Errorf("%s landed untainted", path)
		}
	}
	if test.holds(notice.Path()) {
		t.Error("a support notice from another member in the source landed")
	}
}

// An ordinary source path follows consented writers across a tagged rewrite, removal and recreation.
func TestAgentsMergeOrdinaryPathsFollowConsentedSourceWriters(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	const keptPath = "notes/plan.md"
	const removedPath = "notes/retired.md"
	const taggedPath = "notes/tagged.md"
	kept := []byte("the member's plan")
	tagged := []byte("tagged text")
	test.put(test.sourceId, world.phone, keptPath, kept, false, nil)
	test.put(test.sourceId, world.cloud, keptPath, tagged, false, nil)
	test.put(test.sourceId, world.cloud, keptPath, nil, false, nil)
	test.put(test.sourceId, world.cloud, keptPath, tagged, false, nil)
	test.put(test.sourceId, world.phone, removedPath, []byte("a retired plan"), false, nil)
	test.put(test.sourceId, world.phone, removedPath, nil, false, nil)
	test.put(test.sourceId, world.cloud, removedPath, tagged, false, nil)
	test.put(test.sourceId, world.cloud, taggedPath, tagged, false, nil)
	result, err := test.merge()
	if err != nil || result.Written != 1 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if version := test.landed(keptPath); !bytes.Equal(version.data, kept) || !version.tainted {
		t.Fatalf("the carried version: %+v", version)
	}
	if test.holds(removedPath) || test.holds(taggedPath) {
		t.Fatal("the merge copied a removed or tagged-only file")
	}
}

// A status that reads offline on the island, older than OfflineAfter, lands offline: the destination's readers age a
// status by its push, which the copy makes now.
func TestAgentsMergeWritesAStatusThatReadOfflineAsOffline(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	fix := testConfigId("fix")
	test.put(test.sourceId, world.laptop, AgentCardPath("fix"), test.card("fix", fix, world.laptop, "", Id{}), false, &fix)
	test.put(test.sourceId, world.laptop, "status/fix.json", test.status(AgentStateWorking, "long gone"), false, &fix)
	world.clock.Set(world.now().Add(test.settings.OfflineAfter + time.Minute))
	if _, err := test.merge(); err != nil {
		t.Fatal(err)
	}
	status, err := ParseAgentStatus(test.landed("status/fix.json").data, test.settings)
	if err != nil || status.State != AgentStateOffline || status.Activity != "long gone" {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	list, err := world.client(world.laptop).List(world.ctx, &AgentListArgs{})
	if err != nil || len(list.Agents) != 1 || list.Agents[0].State != string(AgentStateOffline) {
		t.Fatalf("fix as the destination's readers take it: %+v, %v", list, err)
	}
}

// D-UI-6's time order as the readers can tell it: every copy is pushed at the merge, so the cards go in the order the
// source pushed them and the inbox a thread at a time, the threads in the order of their newest message there, and the
// person's inbox in the destination, newest thread first, reads them as the source's did.
func TestAgentsMergeWritesInTheSourcesTimeOrder(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	laptop := world.laptop
	at := func(minute int) {
		world.clock.Set(time.Date(2026, 12, 1, 9, minute, 0, 0, time.UTC))
	}
	ana, bob := testConfigId("ana"), testConfigId("bob")
	at(5)
	test.put(test.sourceId, laptop, AgentCardPath("ana"), test.card("ana", ana, laptop, "", Id{}), false, &ana)
	at(4)
	test.put(test.sourceId, laptop, AgentCardPath("bob"), test.card("bob", bob, laptop, "", Id{}), false, &bob)
	threads := map[string]AgentThreadId{}
	post := func(label string, seq uint64, minute int) {
		t.Helper()
		if _, found := threads[label]; !found {
			thread, err := NewAgentThreadId()
			if err != nil {
				t.Fatal(err)
			}
			threads[label] = thread
		}
		at(minute)
		message, data := test.message(threads[label], seq, AgentMessageFrom{MemberId: world.member, Person: true}, "thread "+label)
		test.put(test.sourceId, laptop, message.Path(), data, false, nil)
	}
	post("a", 1, 0)
	post("b", 1, 1)
	post("c", 1, 2)
	post("a", 2, 3)
	// each write the destination takes, by the card or thread it lands under, the clock a second on after it
	written := []string{}
	prefixes := []string{AgentCardPath("ana"), AgentCardPath("bob")}
	for _, label := range []string{"a", "b", "c"} {
		prefixes = append(prefixes, AgentThreadPath(threads[label]))
	}
	world.stateLock.Lock()
	world.watchers[test.destinationId] = append(world.watchers[test.destinationId], &testAgentsWatcher{
		prefixes: prefixes, changes: func(change *EvsRepoChange) {
			written = append(written, change.Paths[0])
			world.clock.Set(world.clock.Now().Add(time.Second))
		},
	})
	world.stateLock.Unlock()
	if result, err := test.merge(); err != nil || result.Written != 6 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	want := []string{
		AgentCardPath("bob"), AgentCardPath("ana"), AgentThreadPath(threads["b"]), AgentThreadPath(threads["c"]),
		AgentThreadPath(threads["a"]), AgentThreadPath(threads["a"]),
	}
	if !slices.Equal(written, want) {
		t.Fatalf("written in the order %v, wanted %v", written, want)
	}
	inbox, err := world.client(laptop).PersonInbox(world.ctx, &AgentPersonInboxArgs{})
	if err != nil {
		t.Fatal(err)
	}
	order := []string{}
	for _, thread := range inbox.Threads {
		order = append(order, thread.Thread)
	}
	if want := []string{threads["a"].String(), threads["c"].String(), threads["b"].String()}; !slices.Equal(order, want) {
		t.Fatalf("the person's inbox in the destination: %v, wanted %v", order, want)
	}
}

// A name whose every suffix up to NameSuffixMax the destination holds refuses the merge before it writes.
func TestAgentsMergeRefusesPastTheLastSuffix(t *testing.T) {
	test := newAgentsMergeTest(t)
	test.settings.NameSuffixMax = 3
	world := test.world
	ana := testConfigId("ana")
	test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", ana, world.laptop, "", Id{}), false, &ana)
	for _, name := range []AgentName{"ana", "ana-2", "ana-3"} {
		other := testConfigId("the network's " + string(name))
		test.put(test.destinationId, world.phone, AgentCardPath(name), test.card(name, other, world.phone, "", Id{}), false, &other)
	}
	paths := test.pathCount()
	if _, err := test.merge(); !errors.Is(err, ErrStorageMergeRefused) || test.pathCount() != paths {
		t.Fatalf("the merge: %v, %d paths", err, test.pathCount())
	}
}

// A name the plan found free that another write takes before the merge writes its card stops the merge as the
// destination having moved, its status not written under the other agent's name.
func TestAgentsMergeStopsWhereTheDestinationTookANameMeanwhile(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	ana, otherAna, late := testConfigId("ana"), testConfigId("the network's ana"), testConfigId("a late agent")
	test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", ana, world.laptop, "", Id{}), false, &ana)
	test.put(test.sourceId, world.laptop, "status/ana.json", test.status(AgentStateWorking, "testing"), false, &ana)
	test.put(test.destinationId, world.phone, AgentCardPath("ana"), test.card("ana", otherAna, world.phone, "", Id{}), false, &otherAna)
	lateCard := test.card("ana-2", late, world.phone, "", Id{})
	world.beforeWrite = func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.repo(test.destinationId).putAs(world.phone, AgentCardPath("ana-2"), lateCard, false, &late)
	}
	if _, err := test.merge(); !errors.Is(err, ErrStorageMergeConflict) {
		t.Fatalf("the merge: %v", err)
	}
	if test.holds("status/ana-2.json") || !bytes.Equal(test.landed(AgentCardPath("ana-2")).data, lateCard) {
		t.Fatal("the merge wrote under the late agent's name")
	}
	// a rerun plans anew: ana takes ana-3
	if _, err := test.merge(); err != nil {
		t.Fatal(err)
	}
	if card := test.landedCard("ana-3"); card.AgentId != ana || !test.holds("status/ana-3.json") {
		t.Fatalf("ana-3: %+v", card)
	}
}

func TestAgentsMergeRetryKeepsTheSuffixOfAnAlreadyCarriedCard(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	ana := testConfigId("island ana")
	anaRepo := testConfigId("island ana's repo")
	test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", ana, world.laptop, "", anaRepo), false, &ana)
	test.put(test.sourceId, world.laptop, "status/ana.json", test.status(AgentStateWorking, "checking the merge"), false, &ana)
	for _, name := range []AgentName{"ana", "ana-2"} {
		other := testConfigId("destination " + string(name))
		test.put(test.destinationId, world.phone, AgentCardPath(name), test.card(name, other, world.phone, "", Id{}), false, &other)
	}

	world.stateLock.Lock()
	world.loseAnswers = 1
	world.stateLock.Unlock()
	if _, err := test.merge(); !errors.Is(err, errTestAgentsAnswerLost) {
		t.Fatalf("the first card's write: %v", err)
	}
	test.put(test.destinationId, world.phone, AgentCardPath("ana-2"), nil, false, nil)

	if _, err := test.merge(); err != nil {
		t.Fatal(err)
	}
	if test.holds(AgentCardPath("ana-2")) || test.holds("status/ana-2.json") || !test.holds("status/ana-3.json") {
		t.Fatal("the retry copied the agent under a different suffix")
	}
	if card := test.landedCard("ana-3"); card.AgentRepo != anaRepo || card.AgentId != ana {
		t.Fatalf("the carried card: %+v", card)
	}
	if len(test.labels.asked) != 1 || test.labels.asked[0].Name != "ana-3" {
		t.Fatalf("the retry asked for a second label: %+v", test.labels.asked)
	}
}

func TestAgentsMergeRefusesInconsistentAgentRepoTargets(t *testing.T) {
	for _, testCase := range []string{"missing target", "two labels for one target"} {
		t.Run(testCase, func(t *testing.T) {
			test := newAgentsMergeTest(t)
			world := test.world
			ana, bob := testConfigId("ana"), testConfigId("bob")
			anaRepo, bobRepo := testConfigId("ana's repo"), testConfigId("bob's repo")
			test.put(test.sourceId, world.laptop, AgentCardPath("ana"), test.card("ana", ana, world.laptop, "", anaRepo), false, &ana)
			test.targets = map[Id]Id{}
			if testCase == "two labels for one target" {
				test.put(test.sourceId, world.laptop, AgentCardPath("bob"), test.card("bob", bob, world.laptop, "", bobRepo), false, &bob)
				test.targets[anaRepo], test.targets[bobRepo] = bobRepo, bobRepo
			}
			paths := test.pathCount()
			if _, err := test.merge(); !errors.Is(err, ErrStorageMergeRefused) {
				t.Fatalf("the merge: %v", err)
			}
			if len(test.labels.asked) != 0 || test.pathCount() != paths {
				t.Fatal("the merge bound labels or wrote cards with inconsistent repo targets")
			}
		})
	}
}

// An existing card can join a same-agent source only when the moving repo will be reachable from that card.
func TestAgentsMergeJoinedCardKeepsItsMovingRepoReachable(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	ana := testConfigId("ana")
	sourceRepo, destinationRepo := testConfigId("ana's source repo"), testConfigId("ana's destination repo")
	cardPath := AgentCardPath("ana")
	statusPath := agentStatusPath("ana")
	test.put(test.sourceId, world.laptop, cardPath, test.card("ana", ana, world.laptop, "", sourceRepo), false, &ana)
	test.put(test.destinationId, world.laptop, cardPath,
		test.card("ana", ana, world.laptop, "", destinationRepo), false, &ana)
	test.put(test.sourceId, world.laptop, statusPath, test.status(AgentStateWorking, "testing"), false, &ana)
	requireRefusal := func(reason string) {
		t.Helper()
		if _, err := test.merge(); !errors.Is(err, ErrStorageMergeRefused) || !strings.Contains(err.Error(), reason) {
			t.Fatalf("the joined card: %v", err)
		}
		if test.pathCount() != 1 || len(test.labels.asked) != 0 {
			t.Fatal("a refused join changed files or labels")
		}
	}
	requireRefusal("would move away")
	test.targets = map[Id]Id{sourceRepo: sourceRepo}
	requireRefusal("would move away")
	test.targets = map[Id]Id{sourceRepo: destinationRepo}
	requireRefusal("does not bind")
	world.agentRepos[destinationRepo] = world.otherMember
	world.agentRepoLabels[destinationRepo] = world.labelKey.Mac("ana")
	requireRefusal("does not bind")
	world.agentRepos[destinationRepo] = world.member
	world.agentRepoLabels[destinationRepo] = world.labelKey.Mac("other")
	requireRefusal("does not bind")
	world.agentRepoLabels[destinationRepo] = world.labelKey.Mac("ana")
	result, err := test.merge()
	if err != nil || result.Written != 1 || result.Kept != 1 || !test.holds(statusPath) {
		t.Fatalf("joining a card with the mapped target: %+v, %v", result, err)
	}
	if card := test.landedCard("ana"); card.AgentRepo != destinationRepo {
		t.Fatalf("the joined card references %s, wanted %s", card.AgentRepo, destinationRepo)
	}
}

func TestAgentsMergeRefusesARacedCardWithADifferentRepo(t *testing.T) {
	test := newAgentsMergeTest(t)
	world := test.world
	ana := testConfigId("ana")
	anaRepo, racedRepo := testConfigId("source repo"), testConfigId("raced repo")
	cardPath := AgentCardPath("ana")
	test.put(test.sourceId, world.laptop, cardPath, test.card("ana", ana, world.laptop, "", anaRepo), false, &ana)
	test.put(test.sourceId, world.laptop, "status/ana.json", test.status(AgentStateWorking, "checking the merge"), false, &ana)
	racedCard := test.card("ana", ana, world.laptop, "", racedRepo)
	world.beforeWrite = func() {
		test.put(test.destinationId, world.laptop, cardPath, racedCard, false, &ana)
	}
	if _, err := test.merge(); !errors.Is(err, ErrStorageMergeConflict) {
		t.Fatalf("the merge: %v", err)
	}
	if test.holds("status/ana.json") || !bytes.Equal(test.landed(cardPath).data, racedCard) {
		t.Fatal("the merge wrote data for the replaced repo")
	}
}

// The registry's merge for agents repos is this one, and run as the engine runs it over evs it holds every file to
// its writer through its repo client's verified state, refusing where that client reads none; with the
// judgments given, a card and a message cross two stand-in stores, the message's copy passing the inbox guard of an
// agents repo, which refuses a write without the guard's grant.
func TestAgentsMergeRunsFromTheRegistryOverEvs(t *testing.T) {
	if StorageMerges().Lookup(protocol.RepoKind_REPO_KIND_AGENTS) == nil {
		t.Fatal("no agents merge is registered")
	}
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_AGENTS)
	test.source.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENTS
	test.destination.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENTS
	driver := test.source.world.signer.sidecarId
	agents := newTestAgentCardsWorld(t)
	destinationAgents := newTestAgentCardsWorld(t)
	for _, world := range []*testAgentCardsWorld{agents, destinationAgents} {
		world.members[driver] = world.member
		world.consented[driver] = true
	}
	agents.agentsRepos[agents.member] = test.args.Source.RepoId()
	destinationAgents.agentsRepos[destinationAgents.member] = test.args.Destination.RepoId()
	fix := testConfigId("fix")
	card, err := EncodeAgentCard(&AgentCard{
		Name: "fix", AgentId: fix, SidecarId: driver, Harness: "ur-harness 1.0", Model: "local-gemma", Started: agents.now(),
	}, DefaultSkillSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.write(test.source, AgentCardPath("fix"), card)
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	message := &AgentMessage{
		Id: id, Thread: thread, Seq: 1, From: AgentMessageFrom{MemberId: agents.member, Person: true}, Kind: AgentMessageKindMessage,
		Body: "What are you doing?", Created: agents.now(),
	}
	messageData, err := EncodeAgentMessage(message, DefaultSkillSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.source.server.know(message.Path())
	test.destination.server.know(message.Path())
	zero := uint64(0)
	if _, err := test.source.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: message.Path(), Content: bytes.NewReader(messageData), IfVersion: &zero,
		inboxMessage: &evsInboxMessageGrant{path: message.Path()},
	}}}); err != nil {
		t.Fatal(err)
	}
	posted := test.posted()
	if _, err := StorageMerges().Lookup(protocol.RepoKind_REPO_KIND_AGENTS)(t.Context(), test.args); !errors.Is(err, ErrStorageMergeRefused) || test.posted() != posted {
		t.Fatalf("the registry's merge with no verified state: %v", err)
	}
	checked := map[*EvsRepo]bool{}
	authorities := map[*EvsRepo]AgentsAuthority{
		test.args.Source:      &testAgentsAuthority{world: agents},
		test.args.Destination: &testAgentsAuthority{world: destinationAgents},
	}
	merge := NewAgentsMerge(&AgentsMergeArgs{Authority: func(ctx context.Context, repo *EvsRepo) (AgentsAuthority, error) {
		checked[repo] = true
		return authorities[repo], nil
	}})
	result, err := merge.Merge(t.Context(), test.args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 2 {
		t.Fatalf("the merge: %+v", result)
	}
	if !checked[test.args.Source] || !checked[test.args.Destination] {
		t.Fatal("the merge did not check each repo's authority")
	}
	// read back through a fresh client of the merging device, which an owner-bound repo's receipt gate passes as its
	// writer, nothing the merge's client cached helping it: each copy this device's own clean push, as its source was
	readBack := func(path string, want []byte) {
		t.Helper()
		destination := test.destination
		reader := destination.world.reader(t, driver)
		reader.client.args.Gkm = destination.gkm
		reader.client.args.Transport = &evsTestTransport{handler: destination.server}
		reader.client.http.transport = wrapSidecarApiTransport(reader.client.args.Transport)
		out := &bytes.Buffer{}
		info, err := reader.client.Repo(destination.world.repoId).ReadHead(t.Context(), &EvsReadArgs{Path: path, Provenance: true}, out)
		if err != nil || !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("%s reads %q, %v; wanted %q", path, out.Bytes(), err, want)
		}
		if info.SignerSidecarId != driver || info.Provenance == nil || info.Provenance.Tainted || info.Provenance.AgentId != nil {
			t.Fatalf("%s's copy: %+v, %+v", path, info, info.Provenance)
		}
	}
	readBack(AgentCardPath("fix"), card)
	readBack(message.Path(), messageData)
	// the guard stands: a write under inbox/ with no grant is refused
	if _, err := test.destination.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: AgentThreadPath(thread) + "/" + strings.Repeat("a", 32) + ".json", Content: bytes.NewReader(messageData), IfVersion: &zero,
	}}}); !errors.Is(err, ErrEvsInboxMessagesOnly) {
		t.Fatalf("a write with no grant: %v", err)
	}
	again, err := merge.Merge(t.Context(), test.args)
	if err != nil || again.Written != 0 || again.Kept != 2 {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
	// EVS permits the source push. The agents path rule ignores it and alarms on the source repo.
	test.write(test.source, "notes/ignored.md", []byte("not eligible to write an ordinary path"))
	agents.consented[driver] = false
	var alarms []SidecarEvent
	test.args.Source.Client().args.Emit = func(event SidecarEvent) {
		if event.Kind == SidecarEventRecordAlarm {
			alarms = append(alarms, event)
		}
	}
	again, err = merge.Merge(t.Context(), test.args)
	if err != nil || again.Written != 0 || again.Kept != 2 {
		t.Fatalf("a rerun with a disallowed source author: %+v, %v", again, err)
	}
	if len(alarms) != 1 || alarms[0].RecordAlarm != SidecarRecordAlarmPathRule ||
		alarms[0].RepoId == nil || *alarms[0].RepoId != test.args.Source.RepoId() ||
		alarms[0].SidecarId == nil || *alarms[0].SidecarId != driver || alarms[0].Path != "" {
		t.Fatalf("the source path alarms: %+v", alarms)
	}
}

// On a Community island agent_list, agent_find and agent_broadcast say they cover that island alone and name it, a
// name outside a card field's grammar left out; on a hosted or network store they read as before.
func TestAgentsMergeIslandAnswersNameTheIsland(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	ctx := env.world.ctx
	laptop := env.world.laptop
	store := StorageStoreRef{Mode: StorageModeIsland, HolderId: &laptop, Name: "Pixel"}
	env.laptop.args.CurrentStore = func() StorageStoreRef { return store }
	note := (&AgentsIsland{Name: "Pixel"}).Note()
	if !strings.Contains(note, "the island on Pixel") {
		t.Fatalf("the note: %q", note)
	}
	session := &testAgentsCaller{}
	list, err := env.tools.List(ctx, session.caller("fix"), &AgentListToolArgs{}, HarnessUntrustedText)
	if err != nil {
		t.Fatal(err)
	}
	if island := list.Data.(*AgentList).Island; island == nil || island.Name != "Pixel" || !strings.HasSuffix(list.Text, note) {
		t.Fatalf("agent_list on an island: %+v, %q", island, list.Text)
	}
	found, err := env.tools.Find(ctx, session.caller("fix"), &AgentFindToolArgs{Task: "the install docs"}, HarnessUntrustedText)
	if err != nil {
		t.Fatal(err)
	}
	if found.Data.(*AgentFindResult).Island == nil || !strings.HasSuffix(found.Text, note) {
		t.Fatalf("agent_find on an island: %q", found.Text)
	}
	none, err := env.tools.Find(ctx, session.caller("fix"), &AgentFindToolArgs{Task: "zebra quantum"}, HarnessUntrustedText)
	if err != nil || !strings.HasPrefix(none.Text, "No agent's") || !strings.HasSuffix(none.Text, note) {
		t.Fatalf("agent_find with no match on an island: %q, %v", none.Text, err)
	}
	all, err := env.tools.Broadcast(ctx, session.caller("fix"), &AgentBroadcastToolArgs{Body: "Wrap up."})
	if err != nil || !strings.HasSuffix(all.Text, note) {
		t.Fatalf("agent_broadcast on an island: %q, %v", all.Text, err)
	}
	// a holder name past a card field's grammar is left out
	store.Name = "Pixel\x1b[2J"
	list, err = env.tools.List(ctx, session.caller("fix"), &AgentListToolArgs{}, HarnessUntrustedText)
	if err != nil || list.Data.(*AgentList).Island.Name != "" || !strings.Contains(list.Text, "this device's island") || strings.Contains(list.Text, "\x1b") {
		t.Fatalf("an island named outside the grammar: %q, %v", list.Text, err)
	}
	// hosted and network stores: no note
	for _, mode := range []StorageMode{StorageModeHosted, StorageModeNetwork} {
		store = StorageStoreRef{Mode: mode, Name: "indexer"}
		list, err := env.tools.List(ctx, session.caller("fix"), &AgentListToolArgs{}, HarnessUntrustedText)
		if err != nil || list.Data.(*AgentList).Island != nil || strings.Contains(list.Text, "island") {
			t.Fatalf("agent_list on %s: %q, %v", mode, list.Text, err)
		}
		found, err := env.tools.Find(ctx, session.caller("fix"), &AgentFindToolArgs{Task: "the install docs"}, HarnessUntrustedText)
		if err != nil || found.Data.(*AgentFindResult).Island != nil || strings.Contains(found.Text, "island") {
			t.Fatalf("agent_find on %s: %q, %v", mode, found.Text, err)
		}
		all, err := env.tools.Broadcast(ctx, session.caller("fix"), &AgentBroadcastToolArgs{Body: "Wrap up."})
		if err != nil || strings.Contains(all.Text, "island") {
			t.Fatalf("agent_broadcast on %s: %q, %v", mode, all.Text, err)
		}
	}
	// a client with no store wired answers as a hosted store does
	env.laptop.args.CurrentStore = nil
	if list, err := env.tools.List(ctx, session.caller("fix"), &AgentListToolArgs{}, HarnessUntrustedText); err != nil || list.Data.(*AgentList).Island != nil {
		t.Fatalf("agent_list with no store: %v", err)
	}
}

// A Team broadcast lands in the Team's inbox, no island's: its answer carries no island note, where the member's own
// broadcast from the same device names the island.
func TestAgentsMergeIslandNoteLeavesATeamBroadcastOut(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	env.a.args.CurrentStore = func() StorageStoreRef { return StorageStoreRef{Mode: StorageModeIsland, Name: "Pixel"} }
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	note := (&AgentsIsland{Name: "Pixel"}).Note()
	toTeam, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{
		Scope: AgentFindScopeTeam, Body: "check the fixtures",
	})
	if err != nil || strings.Contains(toTeam.Text, "island") {
		t.Fatalf("a Team broadcast: %q, %v", toTeam.Text, err)
	}
	mine, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{Body: "check the fixtures"})
	if err != nil || !strings.HasSuffix(mine.Text, note) {
		t.Fatalf("the member's broadcast: %q, %v", mine.Text, err)
	}
}
