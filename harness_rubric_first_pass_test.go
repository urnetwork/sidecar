//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The rubric's one consult on a file task's first pass.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// §42.13. The one delivery consult of a file task grades its first pass, and the run ends on that verdict without a
// second call. A later item that rewrites the graded file is graded again only where the cap has a consult left.
func TestHarnessRubricGradesFirstPass(t *testing.T) {
	const later = `"later":[{"text":"Shade it","kind":"do","why":"easier to read"}],`
	const step = `,{"id":"shade","title":"Shade it","state":"todo","pass":"later","estimate":1,"makes":["color.json"]}`
	const plan = `{"goal":"Save the color","done":"The file holds the color","first_pass":["color"],"estimate":5,"deadline":"40 minutes",LATER"steps":[{"id":"color","title":"Save the color","state":"doing","makes":["color.json"],"estimate":5}STEP]}`
	for _, test := range []struct {
		later    bool
		consults int
		reviews  int
		graded   bool
	}{
		{later: false, consults: 1, reviews: 1, graded: true},
		{later: true, consults: 5, reviews: 2, graded: true},
		{later: true, consults: 1, reviews: 1, graded: false},
	} {
		settings := DefaultHarnessSettings()
		settings.MentorConsultCount = test.consults
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh), testInferRemoteEntry("engy", "mentor", ComputeLabelA1, InferEffortHigh))
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
			"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		}, &HarnessArgs{Settings: settings})
		// a trailing work report waits for the clock before the agent can close
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Mentor: "engy-mentor-high"}).(*harnessAgent)
		text := strings.NewReplacer("LATER", "", "STEP", "").Replace(plan)
		if test.later {
			text = strings.NewReplacer("LATER", later, "STEP", step).Replace(plan)
		}
		router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, text}),
			harnessToolsCall([3]string{"write", "write", `{"path":"color.json","content":"{\"color\":\"blue\"}"}`}),
			harnessToolsCall([3]string{"done", AgentToolWorkPlan, strings.Replace(text, `"state":"doing"`, `"state":"done"`, 1)}),
			harnessTextCall(testRubricAnswer("blue", "requested color", true)),
			harnessTextCall("The color is saved."),
		)
		calls := 5
		if test.later {
			router.script(harnessToolsCall([3]string{"shade", "write", `{"path":"color.json","content":"{\"color\":\"navy\"}"}`}), harnessTextCall("The shade is saved."))
			calls += 2
			if test.reviews > 1 {
				router.script(harnessTextCall(testRubricAnswer("navy", "requested color", true)))
				calls++
			}
		}
		log := harnessCollect(t, agent)
		harnessPromptIdle(t, agent, "Save the requested color in color.json in 40 minutes.")
		var check, detail string
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.Type == HarnessEventAgentEnd {
				event.Decode("check", &check)
				event.Decode("checkDetail", &detail)
			}
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		made := router.made()
		if len(made) != calls || check != "passed" || strings.Contains(detail, "verified 6 criteria") != test.graded {
			t.Fatalf("%+v: %d calls, ended %q, %q", test, len(made), check, detail)
		}
		data, _ := json.Marshal(made[3].Messages)
		if len(made[3].Tools) != 0 || !strings.Contains(string(data), "Return only a JSON array") || !strings.Contains(string(data), "files parse (color.json)") {
			t.Errorf("%+v: the first pass was graded with %s", test, data)
		}
		for i, result := range agent.delivery.results {
			if strings.Contains(result.Review, "verified 6 criteria") != (i < test.reviews) {
				t.Errorf("%+v: delivery %d has the review %q", test, i, result.Review)
			}
		}
	}
}
