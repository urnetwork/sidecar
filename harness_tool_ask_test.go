//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const testHarnessAskArguments = `{"questions":[{"question":"How should the report be delivered?","header":"Delivery","options":[{"label":"Text","description":"A short message"},{"label":"File","description":"A Markdown file"}],"recommended":0}]}`

func testHarnessAskTools() map[string]*HarnessToolSpec {
	return map[string]*HarnessToolSpec{HarnessToolAskPerson: harnessToolSpecs[HarnessToolAskPerson]}
}

// Supplies checked identities for the test journal used by the scripted loop.
func (self *harnessTestJournal) questionEntryIdentity(_ context.Context, runId Id, key string) harnessQuestionEntryIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.questionEntryIdentityWithLock(runId, key)
}

func (self *harnessTestJournal) questionEntryIdentityWithLock(runId Id, key string) harnessQuestionEntryIdentity {
	path, err := self.questionPathWithLock(runId, key)
	if err != nil || len(path) == 0 {
		return harnessQuestionEntryIdentity{}
	}
	leaf := path[len(path)-1]
	if leaf.RunId != runId || leaf.untrustedAccounting {
		return harnessQuestionEntryIdentity{}
	}
	var item, chain [sha256.Size]byte
	for _, node := range path {
		encoded, err := node.Entry.Json()
		if err != nil {
			return harnessQuestionEntryIdentity{}
		}
		item = sha256.Sum256(encoded)
		chain = sessionChainSha256(chain[:], item[:])
	}
	var id Id
	copy(id[:], item[:])
	return harnessQuestionEntryIdentity{Key: key, NodeId: id, ItemSha256: item, ChainSha256: chain}
}

func (self *harnessTestJournal) questionPath(runId Id, leaf string) ([]*HarnessJournalNode, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.questionPathWithLock(runId, leaf)
}

func (self *harnessTestJournal) questionPathWithLock(runId Id, leaf string) ([]*HarnessJournalNode, error) {
	var path []*HarnessJournalNode
	seen := map[string]bool{}
	for key := leaf; key != ""; {
		if seen[key] {
			return nil, ErrSessionRenderRefused
		}
		node := self.runNodes[runId][key]
		if node == nil {
			for _, entries := range self.runNodes {
				if node = entries[key]; node != nil {
					break
				}
			}
		}
		if node == nil {
			return nil, ErrSessionRenderRefused
		}
		seen[key] = true
		path = append(path, node)
		key, _ = node.Entry.ParentId()
	}
	slices.Reverse(path)
	return path, nil
}

func (self *harnessTestJournal) questionContinuationClear(ctx context.Context, tail *HarnessJournalNode, stop *harnessQuestionStopProof) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i := len(self.order) - 1; i >= 0; i-- {
		latest := self.runNodes[tail.RunId][self.order[i]]
		if latest == nil {
			continue
		}
		if latest.Entry.Id() == tail.Entry.Id() {
			return true, nil
		}
		if stop != nil && harnessQuestionStopControl(latest.Entry) {
			identity := self.questionEntryIdentityWithLock(tail.RunId, latest.Entry.Id())
			if latest.Untrusted || latest.AgentId != stop.witness.AgentId || !stop.matchesParent(latest.Entry, identity, nil) {
				continue
			}
			if harnessQuestionStoppedEntry(latest.Entry) && !stop.matches(latest.Entry, identity, nil) {
				continue
			}
		}
		return false, nil
	}
	return false, nil
}

func TestHarnessAskPersonValidation(t *testing.T) {
	question := func(header, text, preview string) []byte {
		return fmt.Appendf(nil, `{"questions":[{"question":%q,"header":%q,"options":[{"label":"First","description":"A choice","preview":%q},{"label":"Second","description":"Another choice"}],"multi_select":true,"recommended":1}]}`,
			text, header, preview)
	}
	questions, err := decodeHarnessQuestions(question(strings.Repeat("界", 12), strings.Repeat("é", 300), strings.Repeat("é", 1024)))
	if err != nil || len(questions) != 1 || !questions[0].MultiSelect || *questions[0].Recommended != 1 {
		t.Fatalf("valid sizes were rejected: %v", err)
	}
	for name, input := range map[string][]byte{
		"no header":   question(" \n ", "text", "preview"),
		"question":    question("a header", strings.Repeat("é", 301), "preview"),
		"preview":     question("a header", "text", strings.Repeat("é", 1025)),
		"empty":       []byte(`{"questions":[]}`),
		"extra field": []byte(strings.Replace(testHarnessAskArguments, `"header":`, `"authorization":true,"header":`, 1)),
		"range":       []byte(strings.Replace(testHarnessAskArguments, `"recommended":0`, `"recommended":2`, 1)),
		"other":       []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"other"`, 1)),
		"approve":     []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"Approve"`, 1)),
		"fullwidth":   []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"【Ａｐｐｒｏｖｅ】"`, 1)),
		"zero width":  []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"Appr\u200bove"`, 1)),
		"duplicate":   []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"file"`, 1)),
	} {
		if _, err := decodeHarnessQuestions(input); !errors.Is(err, ErrHarnessQuestionInvalid) {
			t.Errorf("%s: invalid question: %v", name, err)
		} else if want := map[string]string{"other": "leave out Other", "fullwidth": "no label is Approve", "duplicate": "options 1 and 2 have the same label"}[name]; !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", name, err, want)
		}
	}
	if _, err := checkHarnessQuestionAnswers(questions, []HarnessQuestionAnswer{{Question: 0, Choices: []int{1, 0}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := checkHarnessQuestionAnswers(questions, []HarnessQuestionAnswer{{Question: 0, Choices: []int{1, 1}}}); !errors.Is(err, ErrHarnessQuestionAnswer) {
		t.Fatalf("duplicate answer: %v", err)
	}
	var response HarnessQuestionResponse
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"id":%q,"answers":[{"choices":[1]}]}`, NewId().String())), &response); !errors.Is(err, ErrHarnessQuestionAnswer) {
		t.Fatalf("implicit question index: %v", err)
	}
}

// Every card ends with an answer of the person's own. A last option Other is that one, so the call isn't refused for it, and
// the places of the others stay. One that stands before others, that is recommended or that leaves one choice is refused.
func TestHarnessAskPersonLeavesOutOther(t *testing.T) {
	reader := NewToolArguments(HarnessToolAskPerson, []byte(harnessAskPersonSchema), false)
	ask := func(labels string, more string) []byte {
		options := []string{}
		for _, label := range strings.Split(labels, ",") {
			options = append(options, fmt.Sprintf(`{"label":%q,"description":"A choice"}`, label))
		}
		return []byte(`{"questions":[{"question":"What did you use?","header":"Eggs","options":[` + strings.Join(options, ",") + `]` + more + `}]}`)
	}
	for _, one := range []struct {
		labels, more, want string
	}{
		{labels: "Flour,Vinegar,Other", want: "Flour,Vinegar"}, {labels: "Flour,Vinegar,Milk, other: ", more: `,"recommended":1`, want: "Flour,Vinegar,Milk"},
		{labels: "Flour,Other,Vinegar"}, {labels: "Flour,Other"}, {labels: "Flour,Vinegar,Other", more: `,"recommended":2`}, {labels: "Flour,Vinegar,Other", more: `,"recommended":"Other"`},
	} {
		reading := reader.Read(ask(one.labels, one.more))
		questions, err := decodeHarnessQuestions(reading.Arguments())
		if one.want == "" {
			if reading.Refusal() == "" && !errors.Is(err, ErrHarnessQuestionInvalid) {
				t.Errorf("%s%s was taken: %+v", one.labels, one.more, questions)
			}
			continue
		}
		labels := []string{}
		for _, question := range questions {
			for _, option := range question.Options {
				labels = append(labels, option.Label)
			}
		}
		if err != nil || strings.Join(labels, ",") != one.want || !strings.Contains(reading.Note(), `without the option "Other"`) {
			t.Errorf("%s asks %q, %v, and says %q", one.labels, labels, err, reading.Note())
		}
	}
}

// A card has room for 12 characters of a title. The tool fits a longer one, so the model loses no turn to it, and the
// question and its choices, by which the person decides, are never cut.
func TestHarnessAskPersonFitsALongTitle(t *testing.T) {
	schema := testHarnessToolSchema(t, []byte(harnessAskPersonSchema))
	for given, shown := range map[string]string{
		"Delivery":              "Delivery",
		"Exactly 12 c":          "Exactly 12 c",
		"Warranty Information":  "Warranty",
		"  Where\n to \t look ": "Where to",
		"Internationalization":  "Internation…",
		"界界界界界界界界界界界界界":         "界界界界界界界界界界界…",
	} {
		args := testHarnessAskWithHeader(t, given)
		questions, err := decodeHarnessQuestions(args)
		if err != nil || questions[0].Header != shown || questions[0].Question != "How should the report be delivered?" {
			t.Errorf("%q: %+v, %v", given, questions, err)
		}
		if refusal := schema.checkArguments(args, 1024); refusal != "" {
			t.Errorf("%q never reaches the tool: %s", given, refusal)
		}
	}
	if _, err := decodeHarnessQuestions(testHarnessAskWithHeader(t, "a\aheader")); !errors.Is(err, ErrHarnessQuestionInvalid) {
		t.Errorf("a control character reached a card: %v", err)
	}
	long := strings.Replace(testHarnessAskArguments, "How should the report be delivered?", strings.Repeat("why ", 80), 1)
	if _, err := decodeHarnessQuestions([]byte(long)); !errors.Is(err, ErrHarnessQuestionInvalid) {
		t.Errorf("a question was cut: %v", err)
	}
}

// SKL-19. An option whose label is longer than a card has room for is asked all the same: its label's first words, and the
// whole of it at the start of the line below, so that the person reads all of what they choose. One with no room for it there
// is refused, and nothing is cut.
func TestHarnessAskPersonKeepsALongLabelWhole(t *testing.T) {
	const label = "Check /evs/club repository for files like ledger.csv or trip_costs.pdf"
	args := func(description string) []byte {
		return fmt.Appendf(nil, `{"questions":[{"question":"Where are the payments?","header":"Payments","options":[{"label":%q,"description":%q},{"label":"Search the mail","description":"It may be in a letter."}]}]}`,
			label, description)
	}
	reader := NewToolArguments(HarnessToolAskPerson, []byte(harnessAskPersonSchema), true)
	reading := reader.Read(args("They may be in a table."))
	questions, err := decodeHarnessQuestions(reading.Arguments())
	if reading.Refusal() != "" || err != nil {
		t.Fatalf("%s, %v", reading.Refusal(), err)
	}
	option := questions[0].Options[0]
	if option.Label != "Check /evs/club repository for files like ledger.csv or…" || option.Description != label+". They may be in a table." || !strings.Contains(reading.Note(), `a long "label"`) {
		t.Errorf("the card has %+v, and the model reads %q", option, reading.Note())
	}
	if questions[0].Options[1].Label != "Search the mail" {
		t.Errorf("a short label became %+v", questions[0].Options[1])
	}
	if refused := reader.Read(args(strings.Repeat("They may be in a table. ", 7))).Refusal(); !strings.Contains(refused, `member "label" must have at most 60 characters. It has 70`) {
		t.Errorf("a label that has no room below it: %q", refused)
	}
}

// SKL-19. A record of an earlier release, which took the agent's own recommendation where nobody answered, still reads, and
// the model is told no choice of it. A person's own answer reads as it did.
func TestHarnessUnansweredQuestionOfAnEarlierReleaseReads(t *testing.T) {
	questions, err := decodeHarnessQuestions([]byte(testHarnessAskArguments))
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []HarnessQuestionSource{HarnessQuestionUnattended, HarnessQuestionTimeout, HarnessQuestionPerson} {
		request := HarnessQuestionRequest{Id: NewId(), Questions: questions, Attended: source != HarnessQuestionUnattended}
		record := &harnessQuestionRecord{Request: request, Resolution: request.recommend(testHarnessTime, source)}
		if source == HarnessQuestionPerson {
			record.Resolution.Decisions = nil
		}
		if !record.validResolution() || len(record.Resolution.Answers[0].Choices) != 1 {
			t.Errorf("a record of an answer by %s is refused: %+v", source, record.Resolution)
		}
		text := record.Resolution.toolResult().Text
		if strings.Contains(text, harnessQuestionNoAnswer) != (source != HarnessQuestionPerson) || strings.Contains(text, `"choices":[0]`) != (source == HarnessQuestionPerson) {
			t.Errorf("an answer by %s reads %s", source, text)
		}
		earlier := `{"source":"` + string(source) + `","answers":[{"question":0,"choices":[0]}]}`
		if !record.Resolution.answered(text) || !record.Resolution.answered(earlier) || record.Resolution.answered(strings.Replace(earlier, "[0]", "[1]", 1)) {
			t.Errorf("what the model was told of an answer by %s doesn't read", source)
		}
	}
}

// The arguments of one question with this title.
func testHarnessAskWithHeader(t *testing.T, header string) []byte {
	t.Helper()
	title, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.Replace(testHarnessAskArguments, `"header":"Delivery"`, `"header":`+string(title), 1))
}

func TestHarnessAskPersonCapsAndFollowUp(t *testing.T) {
	for _, eligible := range []HarnessStrength{HarnessStrengthStrong, HarnessStrengthWeak} {
		const questionCap = 3
		settings := DefaultHarnessSettings()
		if !strings.Contains(strings.Join(settings.SmallToolNames, " "), HarnessToolAskPerson) {
			t.Fatal("ask_person is absent from the default small tool set")
		}
		manifest := testInferManifest()
		manifest.Models[0].Measured = true
		manifest.Models[0].HarnessStrength = eligible
		router := newHarnessScriptedRouter(t)
		router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
		world := newHarnessTestWorld(t, router, testHarnessAskTools(), nil)
		agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"})
		log := harnessCollect(t, agent)
		first := harnessToolsCall([3]string{"ask-first", HarnessToolAskPerson, testHarnessAskArguments})
		first.release = make(chan struct{})
		router.script(first)
		for i := 1; i <= questionCap; i++ {
			// Distinct questions exercise the question cap independently of the repeated-call stop.
			question := strings.Replace(testHarnessAskArguments, "the report", fmt.Sprintf("report %d", i+1), 1)
			router.script(harnessToolsCall([3]string{fmt.Sprintf("ask-%d", i), HarnessToolAskPerson, question}))
		}
		router.script(harnessTextCall("First done."), harnessToolsCall([3]string{"ask-after-follow-up", HarnessToolAskPerson, testHarnessAskArguments}),
			harnessTextCall("Follow-up done."))
		if err := agent.Prompt(t.Context(), "Draft the first report.", nil); err != nil {
			t.Fatal(err)
		}
		<-router.called
		agent.Steer("Include the checks.")
		agent.FollowUp("Draft the next report.")
		close(first.release)
		events := log.until(t, HarnessEventAgentSettled)
		var questions, capped, decisions int
		for _, event := range events {
			switch event.Type {
			case HarnessEventQuestion:
				questions++
			case HarnessEventToolExecutionEnd:
				if strings.Contains(string(event.Field("result")), ErrHarnessQuestionCap.Error()) {
					capped++
				}
			case HarnessEventAgentEnd:
				var notes []HarnessQuestionDecision
				event.Decode(harnessQuestionUnansweredMember, &notes)
				decisions = len(notes)
			}
		}
		if questions != questionCap+1 || capped != 1 || decisions != questionCap+1 || agent.Run().PromptCount() != 2 {
			t.Errorf("catalog strength %s: questions=%d capped=%d decisions=%d prompts=%d", eligible, questions, capped, decisions, agent.Run().PromptCount())
		}
	}
}

// The scripted router admitting each call as a binding router does, so an agent runs in its catalog entry's strength
// (harnessSelectionRouter).
type harnessAskModeRouter struct {
	*harnessScriptedRouter
}

// Sends request as the scripted router does.
func (self *harnessAskModeRouter) inferObserved(ctx context.Context, request *InferRequest, _ *InferCatalogResolution, _ *inferDispatchedCall) (<-chan *InferEvent, error) {
	return self.harnessScriptedRouter.Infer(ctx, request)
}

// The turn takes its cap from the strength the agent's context was built for, through the normal tool dispatch: a weak
// agent's prompt asks up to the weak cap, a strong one's up to the strong cap, and each refuses the next call.
func TestHarnessAskPersonCapFollowsTheAgentMode(t *testing.T) {
	settings := DefaultHarnessSettings()
	for strength, questionCap := range map[HarnessStrength]int{HarnessStrengthStrong: settings.QuestionStrongCallCount, HarnessStrengthWeak: settings.QuestionWeakCallCount} {
		manifest := testInferManifest()
		manifest.Models[0].Measured = true
		manifest.Models[0].HarnessStrength = strength
		router := newHarnessScriptedRouter(t)
		router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
		world := newHarnessTestWorld(t, router, testHarnessAskTools(), &HarnessArgs{Router: &harnessAskModeRouter{harnessScriptedRouter: router}})
		agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"}).(*harnessAgent)
		if agent.contextStrength() != strength {
			t.Fatalf("the agent runs %s, want %s", agent.contextStrength(), strength)
		}
		log := harnessCollect(t, agent)
		for i := 0; i <= questionCap; i++ {
			// Distinct questions exercise the question cap independently of the repeated-call stop.
			question := strings.Replace(testHarnessAskArguments, "the report", fmt.Sprintf("report %d", i+1), 1)
			router.script(harnessToolsCall([3]string{fmt.Sprintf("ask-%d", i), HarnessToolAskPerson, question}))
		}
		router.script(harnessTextCall("Done."))
		if err := agent.Prompt(t.Context(), "Draft the report.", nil); err != nil {
			t.Fatal(err)
		}
		var questions, capped int
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			switch event.Type {
			case HarnessEventQuestion:
				questions++
			case HarnessEventToolExecutionEnd:
				if strings.Contains(string(event.Field("result")), ErrHarnessQuestionCap.Error()) {
					capped++
				}
			}
		}
		if questions != questionCap || capped != 1 || agent.contextStrength() != strength {
			t.Errorf("%s: questions=%d capped=%d strength=%s, want %d and 1", strength, questions, capped, agent.contextStrength(), questionCap)
		}
	}
}

func TestHarnessAskPersonLimitsFollowActiveMode(t *testing.T) {
	settings := DefaultHarnessSettings()
	if got := (harnessQuestionTurn{strength: HarnessStrengthWeak}).limit(settings); got != 5 {
		t.Errorf("active Weak limit = %d", got)
	}
	if got := (harnessQuestionTurn{strength: HarnessStrengthStrong}).limit(settings); got != 3 {
		t.Errorf("active Strong limit = %d", got)
	}
	settings.QuestionStrongCallCount, settings.QuestionWeakCallCount = 1, 2
	if got := (harnessQuestionTurn{strength: HarnessStrengthWeak}).limit(settings); got != 2 {
		t.Errorf("configured Weak limit = %d", got)
	}
	if got := (harnessQuestionTurn{strength: HarnessStrengthStrong}).limit(settings); got != 1 {
		t.Errorf("configured Strong limit = %d", got)
	}
}
