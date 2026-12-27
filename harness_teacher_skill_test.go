//go:build !ios_extension && !sidecar_http && !js

// A signed pack can teach a model one line per curated skill (§31.14.1).
package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// Three distinct optional skills in the signed model's pack.
func testHarnessTeacherContent() HarnessTeacherContent {
	return HarnessTeacherContent{Effort: InferEffortHigh, Workflow: "Verify the result.", Examples: []string{"Read the file.", "Run the check."}, Skills: []HarnessTeacherSkill{
		{Name: "records", WhenToRead: "when checking a CSV table", Body: "Verify rows against column names."},
		{Name: "numbers", WhenToRead: "when comparing decimal values", Body: "Round after summing."},
		{Name: "dates", WhenToRead: "when parsing dates", Body: "Look up the timestamp's time zone."},
	}}
}

// A missing situation or duplicate name fails at admission. No hidden integration may be shadowed.
func TestHarnessTeacherSkillAdmission(t *testing.T) {
	content := testHarnessTeacherContent()
	for _, bad := range []HarnessTeacherSkill{
		{Name: "records", Body: "read rows"},
		{Name: "records", WhenToRead: "records.", Body: "read rows"},
		{Name: "check-records", WhenToRead: "Check records!", Body: "read rows"},
		{Name: "records", WhenToRead: "to read\nrows", Body: "read rows"},
		{Name: "records", WhenToRead: "to check rows"},
		{Name: "dates", WhenToRead: "for rows", Body: "read rows"},
		{Name: SkillName, WhenToRead: "for rows", Body: "read rows"},
	} {
		content.Skills[0] = bad
		data, err := json.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &HarnessTeacherPack{}); err == nil {
			t.Errorf("accepted skill %#v", bad)
		}
	}
}

// Exercise a real model request and the native reader. The workflow and usage lines are visible
// at the start, but only the requested body reaches the next model call.
func TestHarnessTeacherSkillDeferred(t *testing.T) {
	content := testHarnessTeacherContent()
	data, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	var pack HarnessTeacherPack
	if err := json.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	model := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	model.HarnessStrength = HarnessStrengthStrong
	model.Amplifiers = InferAmplifiers{TeacherPack: pack}
	model.policyModel = &inferCatalogPolicyModel{provider: model.Provider, model: model.Model, kind: model.Kind, label: model.Label, defaultEffort: model.DefaultEffort, providerEffort: model.DefaultEffort, providerModelId: model.Remote.ProviderModelId, harnessStrength: model.HarnessStrength, amplifiers: model.Amplifiers}
	router := newHarnessScriptedRouter(t, model)
	tools := testSkillReadHarnessTools()
	tools["mark"] = harnessLoopTool("mark", "", HarnessToolTierWrite, func(context.Context, []byte) (*HarnessToolResult, error) {
		return &HarnessToolResult{Text: "marked", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, router, tools, nil)
	agent := world.agent(t, &HarnessAgentSpec{Tools: []string{HarnessToolSkillRead, "mark"}})
	// Keep the response open until the read completes. A deferred skill is
	// available to this admitted call before it receives the final token.
	// The second skill follows a write, so it runs only after the stream.
	first := harnessToolsCall(
		[3]string{"read", HarnessToolSkillRead, `{"name":"records"}`},
		[3]string{"mark", "mark", "{}"},
		[3]string{"after", HarnessToolSkillRead, `{"name":"numbers"}`})
	first.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(first.release) })
	defer release()
	router.script(first, harnessTextCall("Done."))
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "Check the result.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventToolExecutionEnd)
	if events[len(events)-1].fields.str("toolCallId") != "read" {
		t.Fatal("the first skill read did not complete during the stream")
	}
	release()
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	result := harnessToolResultOf(t, events, "read")
	requests := router.made()
	if len(requests) != 2 || result.IsError() || result.Text() != content.Skills[0].Body {
		t.Fatalf("%d calls, read %q", len(requests), result.Text())
	}
	late := harnessToolResultOf(t, events, "after")
	if late.IsError() || late.Text() != content.Skills[1].Body {
		t.Fatalf("post-stream skill read %q", late.Text())
	}
	for i, request := range requests {
		var text strings.Builder
		for _, message := range request.Messages {
			text.WriteString(message.Text())
		}
		for index, skill := range content.Skills {
			count := 0
			if i == 1 && index < 2 {
				count = 1
			}
			if strings.Count(text.String(), "Skill "+skill.Name+" — "+skill.WhenToRead) != 1 || strings.Count(text.String(), skill.Body) != count {
				t.Errorf("request %d skill %q appeared outside its usage line or requested read", i, skill.Name)
			}
		}
	}
	weak := &harnessAgent{strength: HarnessStrengthWeak, taught: pack}
	selection := &InferCatalogResolution{Entry: model, Effort: InferEffortHigh}
	if _, ok := weak.taughtPack(selection).skill("records"); ok {
		t.Fatal("pack reached weak without admission")
	}
	weak.controls.TeacherPack = HarnessSwitchOn
	if body, ok := weak.taughtPack(selection).skill("records"); !ok || body != content.Skills[0].Body {
		t.Fatal("admitted effort could not read the skill")
	}
	other := content
	other.Workflow = "A different workflow."
	changed, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	unseen := *model
	if err := json.Unmarshal(changed, &unseen.Amplifiers.TeacherPack); err != nil {
		t.Fatal(err)
	}
	if _, ok := weak.taughtPack(&InferCatalogResolution{Entry: &unseen, Effort: InferEffortHigh}).skill("records"); ok {
		t.Fatal("another selection exposed a pack absent from its prompt")
	}
	selection.Effort = InferEffortOff
	if _, ok := weak.taughtPack(selection).skill("records"); ok {
		t.Fatal("another effort read the pack")
	}
}
