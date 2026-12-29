//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The agents' cards go last, and wait for each of the agents' own repos that the destination's log may not name so far. Every other
// repo keeps its place.
func TestStorageMigrateAgentsCardsGoLast(t *testing.T) {
	repo := func(name string, kind protocol.RepoKind, step SidecarMigrationStep) *SidecarMigrationRepo {
		return &SidecarMigrationRepo{RepoId: evsTestId(name), Name: name, Kind: kind, Step: step}
	}
	cards := repo("cards", protocol.RepoKind_REPO_KIND_AGENTS, SidecarMigrationStepInventoried)
	fix := repo("fix", protocol.RepoKind_REPO_KIND_AGENT, SidecarMigrationStepInventoried)
	notes := repo("notes", protocol.RepoKind_REPO_KIND_GENERAL, SidecarMigrationStepInventoried)
	migration := &SidecarMigration{Repos: []*SidecarMigrationRepo{cards, notes, fix}}
	if ordered := storageMigrateMoveOrder(migration.Repos); !slices.Equal(ordered, []*SidecarMigrationRepo{notes, fix, cards}) {
		t.Fatalf("the order: %v", ordered)
	}
	if !slices.Equal(migration.Repos, []*SidecarMigrationRepo{cards, notes, fix}) {
		t.Fatal("the recorded order changed")
	}
	for step, waits := range map[SidecarMigrationStep]bool{
		SidecarMigrationStepNone: true, SidecarMigrationStepInventoried: true, SidecarMigrationStepRenamed: true, SidecarMigrationStepReopening: true,
		SidecarMigrationStepPlaced: false, SidecarMigrationStepCut: false, SidecarMigrationStepDelivering: false,
		SidecarMigrationStepFreed: false, SidecarMigrationStepSkipped: false,
	} {
		fix.Step = step
		if got := migration.agentsWait(cards); got != waits {
			t.Errorf("an agent's repo at %q: the cards wait %v", step, got)
		}
		if migration.agentsWait(notes) || migration.agentsWait(fix) {
			t.Errorf("another repo waits at %q", step)
		}
	}
}

// A merge that left something out doesn't free the source's cards, and says what stays.
func TestStorageMigrateAgentsLeftBehindKeepTheSource(t *testing.T) {
	if err := storageMigrateAgentsBehind(&StorageMergeResult{Written: 3}); err != nil {
		t.Fatal(err)
	}
	err := storageMigrateAgentsBehind(&StorageMergeResult{Written: 3, Behind: 2, BehindNames: []string{"fix", "review"}})
	if !errors.Is(err, ErrStorageMergeRefused) || !strings.Contains(err.Error(), "fix, review") {
		t.Fatalf("something stayed: %v", err)
	}
}

// An agent's repo gets the label of the name its card has in the destination, under that network's own key: its own name where the
// cards move as they are, the next free one where the destination's agent of that name is another. An agent without a card stays.
func TestStorageMigrateAgentLabels(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_AGENTS)
	test.source.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENTS
	test.destination.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENTS
	driver := test.source.world.signer.sidecarId
	agents, destinationAgents := newTestAgentCardsWorld(t), newTestAgentCardsWorld(t)
	for _, world := range []*testAgentCardsWorld{agents, destinationAgents} {
		world.members[driver] = world.member
		world.consented[driver] = true
	}
	agents.agentsRepos[agents.member] = test.args.Source.RepoId()
	destinationAgents.agentsRepos[destinationAgents.member] = test.args.Destination.RepoId()
	repoId := testConfigId("the agent's own repo")
	card := func(writer *evsTestWriter, agentId Id, repoId Id) {
		t.Helper()
		data, err := EncodeAgentCard(&AgentCard{
			Name: "fix", AgentId: agentId, SidecarId: driver, Harness: "ur-harness 1.0", Model: "local-gemma", AgentRepo: repoId, Started: agents.now(),
		}, DefaultSkillSettings())
		if err != nil {
			t.Fatal(err)
		}
		test.write(writer, AgentCardPath("fix"), data)
	}
	card(test.source, testConfigId("fix"), repoId)
	configRepoId := testConfigId("the destination's config")
	configKey := bytes.Repeat([]byte{7}, gkmRepoKeyByteCount)
	key, err := NewAgentRepoLabelKey(testConfigId("network"), configRepoId, &EvsRepoKey{
		repoId: configRepoId, generation: 1, repoKey: configKey, firstRepoKey: configKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	seams := &AgentsMergeArgs{
		Authority: func(ctx context.Context, repo *EvsRepo) (AgentsAuthority, error) {
			if repo.RepoId() == test.args.Destination.RepoId() {
				return &testAgentsAuthority{world: destinationAgents}, nil
			}
			return &testAgentsAuthority{world: agents}, nil
		},
		LabelKey: func(ctx context.Context, merge *StorageMergeArgs) (*AgentRepoLabelKey, error) { return key, nil },
	}
	args := func(destination *EvsRepo) *StorageMergeArgs {
		return &StorageMergeArgs{Kind: protocol.RepoKind_REPO_KIND_AGENTS, Source: test.args.Source, Destination: destination}
	}
	posted := test.posted()
	for _, c := range []struct {
		name        string
		destination *EvsRepo
		want        AgentName
	}{{name: "the cards move as they are", destination: nil, want: "fix"}, {name: "no agent of that name there", destination: test.args.Destination, want: "fix"}} {
		if label, err := storageMigrateAgentLabelOf(t.Context(), args(c.destination), seams, repoId); err != nil || !bytes.Equal(label, key.Mac(c.want)) {
			t.Errorf("%s: %x, %v", c.name, label, err)
		}
	}
	if _, err := storageMigrateAgentLabelOf(t.Context(), args(nil), seams, testConfigId("a repo no card names")); !errors.Is(err, ErrStorageMergeRefused) {
		t.Errorf("a repo that no card names: %v", err)
	}
	if test.posted() != posted {
		t.Error("asking for a label wrote")
	}
	card(test.destination, testConfigId("another fix"), Id{})
	if label, err := storageMigrateAgentLabelOf(t.Context(), args(test.args.Destination), seams, repoId); err != nil || !bytes.Equal(label, key.Mac("fix-2")) {
		t.Errorf("another agent of that name there: %x, %v", label, err)
	}
}
