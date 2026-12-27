//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An agents merge pauses before its last file, and until the resume the person removes an agent it had brought, deletes
// one file and edits another. The resume brings the file that was left and leaves the rest as the person did. It brought
// the agent and the deleted file back.
func TestAgentsMergeResumeLeavesWhatWasRemovedMeanwhile(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_AGENTS)
	test.source.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENTS
	test.destination.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENTS
	driver := test.source.world.signer.sidecarId
	sourceAgents, destinationAgents := newTestAgentCardsWorld(t), newTestAgentCardsWorld(t)
	for _, world := range []*testAgentCardsWorld{sourceAgents, destinationAgents} {
		world.members[driver] = world.member
		world.consented[driver] = true
	}
	sourceAgents.agentsRepos[sourceAgents.member] = test.args.Source.RepoId()
	destinationAgents.agentsRepos[destinationAgents.member] = test.args.Destination.RepoId()
	cards := map[AgentName][]byte{}
	for _, name := range []AgentName{"fix", "gone"} {
		card, err := EncodeAgentCard(&AgentCard{
			Name: name, AgentId: testConfigId(string(name)), SidecarId: driver, Harness: "ur-harness 1.0", Model: "local-gemma",
			Started: sourceAgents.now(),
		}, DefaultSkillSettings())
		if err != nil {
			t.Fatal(err)
		}
		cards[name] = card
		test.write(test.source, AgentCardPath(name), card)
	}
	summary, err := EncodeAgentSummary(&AgentSummary{Source: AgentSummarySourceAgent, Text: "What the removed agent did."}, DefaultSkillSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.write(test.source, AgentSummaryPath("gone"), summary)
	const deleted, edited, last = "notes/a-deleted.md", "notes/b-edited.md", "notes/z-last.md"
	for _, path := range []string{deleted, edited, last} {
		test.write(test.source, path, []byte("from the phone"))
	}
	merge := NewAgentsMerge(&AgentsMergeArgs{Authority: func(ctx context.Context, repo *EvsRepo) (AgentsAuthority, error) {
		if repo == test.args.Source {
			return &testAgentsAuthority{world: sourceAgents}, nil
		}
		return &testAgentsAuthority{world: destinationAgents}, nil
	}})
	// read through a fresh client of the merging device, which an owner-bound repo's receipt gate passes as its writer
	require := func(want map[string]string) {
		t.Helper()
		for path, content := range want {
			reader := test.destination.world.reader(t, driver)
			reader.client.args.Gkm = test.destination.gkm
			reader.client.args.Transport = &evsTestTransport{handler: test.destination.server}
			reader.client.http.transport = wrapSidecarApiTransport(reader.client.args.Transport)
			out := &bytes.Buffer{}
			_, err := reader.client.Repo(test.destination.world.repoId).ReadHead(t.Context(), &EvsReadArgs{Path: path}, out)
			if content == "" && !errors.Is(err, ErrEvsPathAbsent) || content != "" && (err != nil || out.String() != content) {
				t.Errorf("%s reads %q, %v; wanted %q", path, out, err, content)
			}
		}
	}
	test.args.BeganMillis = test.args.Destination.Client().clock.Now().UnixMilli()
	release := storageResumeTestHold(test.destination.test.client, last)
	if _, err := merge.Merge(t.Context(), test.args); !evsWriteOvertaken(err) {
		t.Fatalf("the merge held up before its last file: %v", err)
	}
	release()
	require(map[string]string{deleted: "from the phone", AgentSummaryPath("gone"): string(summary), last: ""})
	for path, content := range map[string][]byte{
		AgentCardPath("gone"): nil, AgentSummaryPath("gone"): nil, deleted: nil, edited: []byte("edited since"),
	} {
		test.write(test.destination, path, content)
	}
	result, err := merge.Merge(t.Context(), test.args)
	if err != nil || result.Written != 1 {
		t.Fatalf("the resume: %+v, %v", result, err)
	}
	require(map[string]string{
		AgentCardPath("fix"): string(cards["fix"]), AgentCardPath("gone"): "", AgentSummaryPath("gone"): "", deleted: "",
		edited: "edited since", last: "from the phone",
	})
}
