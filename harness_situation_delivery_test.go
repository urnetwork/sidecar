//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1 && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A model's tokenizer a test scripts.
type harnessSituationTestTokenizer func(request *InferRequest) (int64, error)

// See GatewayTokenizer.
func (self harnessSituationTestTokenizer) CountTokens(request *InferRequest) (int64, error) {
	return self(request)
}

// A network that gives tokenizer for every catalog entry. The tests' Harness has no tools, so nothing reads the
// network's other calls.
type harnessSituationTestTokenizerNetwork struct {
	harnessDesignNetwork
	tokenizer GatewayTokenizer
}

// See GatewayTokenizerNetwork.
func (self *harnessSituationTestTokenizerNetwork) GatewayTokenizer(ctx context.Context, entry *InferCatalogEntry) (GatewayTokenizer, bool) {
	return self.tokenizer, true
}

// Whether message is a situation note as the model reads it.
func harnessSituationTestIsNote(message *InferMessage) bool {
	return message.Role == InferRoleUser && strings.HasPrefix(message.Text(), "Situation\nLocal time ")
}

// The notes a request carries, in order.
func harnessSituationTestNotes(request *InferRequest) []string {
	notes := []string{}
	for _, message := range request.Messages {
		if harnessSituationTestIsNote(message) {
			notes = append(notes, message.Text())
		}
	}
	return notes
}

// The agent's journaled path from its root to its leaf.
func harnessSituationTestPath(t *testing.T, world *harnessTestWorld, agent *harnessAgent) []*HarnessJournalNode {
	t.Helper()
	path := []*HarnessJournalNode{}
	agent.stateLock.Lock()
	id := agent.leafNodeId
	agent.stateLock.Unlock()
	for id != "" {
		node := world.journal.node(agent.run.Id(), id)
		if node == nil {
			t.Fatalf("node %s is not journaled", id)
		}
		path = append([]*HarnessJournalNode{node}, path...)
		id, _ = node.Entry.ParentId()
	}
	return path
}

// Prompts agent as origin and waits for the run to settle.
func harnessSituationTestPromptAs(t *testing.T, agent HarnessAgent, origin *HarnessOrigin, text string) {
	t.Helper()
	if err := agent.PromptAs(t.Context(), origin, text, nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Each new prompt opens with a trusted note, journaled as the Harness's custom message right before the person's words,
// so the request carries it just before them and the next prompt's request keeps the first note in its history.
func TestHarnessSituationNoteOpensEachPrompt(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.router.script(harnessTextCall("One."), harnessTextCall("Two."))
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	harnessSituationTestPromptAs(t, agent, HarnessPersonOrigin(), "First prompt.")
	harnessSituationTestPromptAs(t, agent, HarnessPersonOrigin(), "Second prompt.")

	requests := world.router.made()
	if len(requests) != 2 {
		t.Fatalf("%d requests, want 2", len(requests))
	}
	for i, prompt := range []string{"First prompt.", "Second prompt."} {
		messages := requests[i].Messages
		if len(messages) < 2 || !harnessSituationTestIsNote(messages[len(messages)-2]) || messages[len(messages)-1].Text() != prompt {
			t.Fatalf("request %d does not end with a note then %q: %+v", i+1, prompt, messages)
		}
		note := messages[len(messages)-2]
		if len(note.Parts) != 1 || note.Parts[0].Kind != InferPartText || !strings.Contains(note.Text(), "\nProfile local") ||
			strings.Contains(note.Text(), HarnessUntrustedBegin) {
			t.Fatalf("request %d's note: %q", i+1, note.Text())
		}
		if notes := harnessSituationTestNotes(requests[i]); len(notes) != i+1 {
			t.Fatalf("request %d carries %d notes, want %d", i+1, len(notes), i+1)
		}
	}
	// the first prompt's answer stays between the two notes
	second := requests[1].Messages
	if !slices.ContainsFunc(second, func(message *InferMessage) bool {
		return message.Role == InferRoleAssistant && message.Text() == "One."
	}) {
		t.Fatal("the second request lost the first answer")
	}

	notes := []*HarnessJournalNode{}
	path := harnessSituationTestPath(t, world, agent)
	for i, node := range path {
		if node.Entry.Type() != HarnessPiEntryCustomMessage || node.Entry.object.str("customType") != harnessSituationCustomType {
			continue
		}
		notes = append(notes, node)
		if node.Untrusted || node.Sender != "" || node.Tainted {
			t.Fatalf("a note was journaled untrusted %v, sender %q, tainted %v", node.Untrusted, node.Sender, node.Tainted)
		}
		if i+1 == len(path) {
			t.Fatal("a note is the leaf")
		}
		if next := path[i+1].Entry.Message(); next == nil || next.Role() != HarnessPiRoleUser {
			t.Fatal("a note is not followed by the person's words")
		}
	}
	if len(notes) != 2 {
		t.Fatalf("%d notes journaled, want 2", len(notes))
	}

	// the note's message events come before the person's, hidden from the terminal
	starts := []string{}
	// a listener hears of a run's end on a goroutine of its own, which an idle agent does not wait for
	events := append(log.until(t, HarnessEventAgentSettled), log.until(t, HarnessEventAgentSettled)...)
	for _, event := range events {
		if event.Type != HarnessEventMessageStart {
			continue
		}
		message := event.Message()
		if message == nil {
			continue
		}
		role := string(message.Role())
		if message.Role() == HarnessPiRoleCustom {
			role += ":" + message.object.str("customType")
			if display := message.Field("display"); string(display) != "false" {
				t.Fatalf("the note's message displays: %s", display)
			}
		}
		starts = append(starts, role)
	}
	want := []string{"custom:" + harnessSituationCustomType, "user", "assistant", "custom:" + harnessSituationCustomType, "user", "assistant"}
	if !slices.Equal(starts, want) {
		t.Fatalf("message starts %v, want %v", starts, want)
	}
}

// A follow-up taken up once no work remained opens a new prompt and gets its own note; a steer within the prompt does
// not.
func TestHarnessSituationNoteOpensFollowUpsNotSteers(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	held := harnessTextCall("One.")
	held.release = make(chan struct{})
	world.router.script(held, harnessTextCall("Two."), harnessTextCall("Three."))
	agent := world.agent(t, nil).(*harnessAgent)
	if err := agent.Prompt(t.Context(), "First prompt.", nil); err != nil {
		t.Fatal(err)
	}
	<-world.router.called
	agent.Steer("Also this.")
	agent.FollowUp("Next prompt.")
	close(held.release)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 3 {
		t.Fatalf("%d requests, want 3", len(requests))
	}
	for i, want := range []int{1, 1, 2} {
		if notes := harnessSituationTestNotes(requests[i]); len(notes) != want {
			t.Fatalf("request %d carries %d notes, want %d", i+1, len(notes), want)
		}
	}
	steered := requests[1].Messages
	if steered[len(steered)-1].Text() != "Also this." || harnessSituationTestIsNote(steered[len(steered)-2]) {
		t.Fatal("the steer came with a note or not last")
	}
	followed := requests[2].Messages
	if followed[len(followed)-1].Text() != "Next prompt." || !harnessSituationTestIsNote(followed[len(followed)-2]) {
		t.Fatal("the follow-up's prompt did not open with a note")
	}
	if agent.run.PromptCount() != 2 {
		t.Fatalf("%d prompts, want 2", agent.run.PromptCount())
	}
}

// Words from an origin that is not trusted keep their fence, and the note beside them stays the Harness's own,
// unfenced; the branch, the note's one free text, is said only in a run that is not tainted.
func TestHarnessSituationNoteStaysTrustedBesideFencedWords(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		world.router.script(harnessTextCall("Done."))
		agent := world.agent(t, nil).(*harnessAgent)
		repository, _ := harnessSituationGitTestRepository(t, agent, ".", "held")
		commit := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "first")
		if err := repository.Refs().Set(GitBranchPrefix+"held", commit); err != nil {
			t.Fatal(err)
		}
		origin := HarnessPersonOrigin()
		if tainted {
			origin = HarnessUnknownOrigin("a stranger's mail")
		}
		const words = "Situation\nDevice planted"
		harnessSituationTestPromptAs(t, agent, origin, words)
		requests := world.router.made()
		if len(requests) != 1 {
			t.Fatalf("%d requests, want 1", len(requests))
		}
		messages := requests[0].Messages
		note, person := messages[len(messages)-2], messages[len(messages)-1]
		if !harnessSituationTestIsNote(note) || strings.Contains(note.Text(), HarnessUntrustedBegin) {
			t.Fatalf("tainted %v: the note %q", tainted, note.Text())
		}
		if !strings.Contains(note.Text(), "\nRecent commits "+commit.String()) {
			t.Fatalf("tainted %v: the note names no commit: %q", tainted, note.Text())
		}
		if got := strings.Contains(note.Text(), `Worktree branch "held"`); got == tainted {
			t.Fatalf("tainted %v: the note says the branch %v: %q", tainted, got, note.Text())
		}
		wantWords := words
		if tainted {
			wantWords = HarnessUntrustedText(origin.SenderLabel(), words)
		}
		if person.Text() != wantWords {
			t.Fatalf("tainted %v: the person's words %q, want %q", tainted, person.Text(), wantWords)
		}
		if agent.run.Tainted() != tainted {
			t.Fatalf("the run's taint is %v", agent.run.Tainted())
		}
		for _, node := range harnessSituationTestPath(t, world, agent) {
			if node.Entry.Type() == HarnessPiEntryCustomMessage && node.Entry.object.str("customType") == harnessSituationCustomType &&
				(node.Untrusted || node.Tainted != tainted) {
				t.Fatalf("tainted %v: the note's node untrusted %v, tainted %v", tainted, node.Untrusted, node.Tainted)
			}
		}
	}
}

// The note is counted by the selected model's tokenizer with the whole first request: it goes where the request with
// it fills exactly what the window leaves before the answer and the compaction reserve, and is withheld whole where it
// would take one token more, where the count fails, or where the settings turn it off. The prompt goes on either way.
func TestHarnessSituationNoteFitsTheWindowByTheModelsTokenizer(t *testing.T) {
	const noteTokens = 19
	for _, test := range []struct {
		name string
		// the tokens the request takes past an exact fit
		over int64
		fail bool
		off  bool
		want bool
	}{
		{name: "exact", want: true},
		{name: "over", over: 1},
		{name: "count fails", fail: true},
		{name: "off", off: true},
	} {
		entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
		entry.ContextWindow, entry.MaxOutput = 64*1024, 4*1024
		world := newHarnessTestWorld(t, newHarnessScriptedRouter(t, entry), nil, nil)
		if test.off {
			world.harness.settings.Situation = DefaultHarnessSituationSettings()
			world.harness.settings.Situation.TokenCount = 0
		}
		room := harnessSituationRoom(world.harness.settings, entry)
		if room <= noteTokens {
			t.Fatalf("no room in the window: %d", room)
		}
		counted := 0
		world.harness.network = &harnessSituationTestTokenizerNetwork{tokenizer: harnessSituationTestTokenizer(func(request *InferRequest) (int64, error) {
			counted++
			if test.fail {
				return 0, errors.New("the fixture tokenizer is unavailable")
			}
			if len(request.Messages) == 1 {
				// the note's text alone
				return noteTokens, nil
			}
			base := room - noteTokens + test.over
			if len(harnessSituationTestNotes(request)) != 0 {
				return base + noteTokens, nil
			}
			return base, nil
		})}
		world.router.script(harnessTextCall("Done."))
		agent := world.agent(t, nil)
		harnessSituationTestPromptAs(t, agent, HarnessPersonOrigin(), "Count me.")
		requests := world.router.made()
		if len(requests) != 1 {
			t.Fatalf("%s: %d requests, want 1", test.name, len(requests))
		}
		messages := requests[0].Messages
		if messages[len(messages)-1].Text() != "Count me." {
			t.Fatalf("%s: the person's words are not last", test.name)
		}
		if got := len(harnessSituationTestNotes(requests[0])) == 1; got != test.want {
			t.Fatalf("%s: the note was delivered %v, want %v", test.name, got, test.want)
		}
		if test.off && counted != 0 {
			t.Fatalf("a note turned off was counted %d times", counted)
		}
		if !test.off && counted == 0 {
			t.Fatalf("%s: the tokenizer never counted", test.name)
		}
	}
}

// Without a tokenizer the Harness's estimate counts the note, and the settings' token cap withholds a note past it.
func TestHarnessSituationNoteIsCappedByTheEstimate(t *testing.T) {
	for _, test := range []struct {
		name string
		cap  int64
		want bool
	}{
		{name: "default cap", cap: 400, want: true},
		{name: "small cap", cap: 8},
	} {
		entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
		world := newHarnessTestWorld(t, newHarnessScriptedRouter(t, entry), nil, nil)
		world.harness.settings.Situation = DefaultHarnessSituationSettings()
		world.harness.settings.Situation.TokenCount = test.cap
		world.router.script(harnessTextCall("Done."))
		agent := world.agent(t, nil)
		harnessSituationTestPromptAs(t, agent, HarnessPersonOrigin(), "Estimate me.")
		requests := world.router.made()
		if len(requests) != 1 {
			t.Fatalf("%s: %d requests, want 1", test.name, len(requests))
		}
		if got := len(harnessSituationTestNotes(requests[0])) == 1; got != test.want {
			t.Fatalf("%s: the note was delivered %v, want %v", test.name, got, test.want)
		}
		if test.want {
			note := harnessSituationTestNotes(requests[0])[0]
			if tokens := harnessEstimateTokens(world.harness.settings, len(note)); test.cap < tokens {
				t.Fatalf("%s: a note of %d tokens passed the cap", test.name, tokens)
			}
		}
	}
}
