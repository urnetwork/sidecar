//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testHarnessAskArguments = `{"questions":[{"question":"How should the report be delivered?","header":"Delivery","options":[{"label":"Text","description":"A short message"},{"label":"File","description":"A Markdown file"}],"recommended":0}]}`

func testHarnessAskTools() map[string]*HarnessToolSpec {
	return map[string]*HarnessToolSpec{HarnessToolAskPerson: harnessToolSpecs[HarnessToolAskPerson]}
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
		"header":      question(strings.Repeat("界", 13), "text", "preview"),
		"question":    question("a header", strings.Repeat("é", 301), "preview"),
		"preview":     question("a header", "text", strings.Repeat("é", 1025)),
		"empty":       []byte(`{"questions":[]}`),
		"extra field": []byte(strings.Replace(testHarnessAskArguments, `"header":`, `"authorization":true,"header":`, 1)),
		"range":       []byte(strings.Replace(testHarnessAskArguments, `"recommended":0`, `"recommended":2`, 1)),
		"other":       []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"other"`, 1)),
		"duplicate":   []byte(strings.Replace(testHarnessAskArguments, `"label":"Text"`, `"label":"file"`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeHarnessQuestions(input); !errors.Is(err, ErrHarnessQuestionInvalid) {
				t.Fatalf("invalid question: %v", err)
			}
		})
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

func TestHarnessAskPersonCapsAndFollowUp(t *testing.T) {
	for _, scenario := range []struct {
		mode HarnessMode
		cap  int
	}{
		{mode: HarnessModeGuided, cap: 3},
		{mode: HarnessModeLean, cap: 5},
	} {
		t.Run(string(scenario.mode), func(t *testing.T) {
			settings := DefaultHarnessSettings()
			if !strings.Contains(strings.Join(settings.SmallToolNames, " "), HarnessToolAskPerson) {
				t.Fatal("ask_person is absent from the default small tool set")
			}
			manifest := testInferManifest()
			manifest.Models[0].HarnessMode = scenario.mode
			router := newHarnessScriptedRouter(t)
			router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
			world := newHarnessTestWorld(t, router, testHarnessAskTools(), nil)
			agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"})
			log := harnessCollect(t, agent)
			first := harnessToolsCall([3]string{"ask-first", HarnessToolAskPerson, testHarnessAskArguments})
			first.release = make(chan struct{})
			router.script(first)
			for i := 1; i <= scenario.cap; i++ {
				router.script(harnessToolsCall([3]string{fmt.Sprintf("ask-%d", i), HarnessToolAskPerson, testHarnessAskArguments}))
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
					event.Decode("decided_for_you", &notes)
					decisions = len(notes)
				}
			}
			if questions != scenario.cap+1 || capped != 1 || decisions != scenario.cap+1 || agent.Run().PromptCount() != 2 {
				t.Fatalf("questions=%d capped=%d decisions=%d prompts=%d", questions, capped, decisions, agent.Run().PromptCount())
			}
		})
	}
}
