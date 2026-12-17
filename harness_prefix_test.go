//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The prefix contract on the device's side (DESIGN-SECOND-PASS.md entry 25 §50.4; D-CACHE-4 to D-CACHE-6,
// D-CACHE-22): CACHE-1's, CACHE-3's and CACHE-18's holds as the Harness's own tests, through the Sidecar's router, the
// signed-policy fixture and the session journal. Each request is compared as the Chat Completions half writes it
// (infer_provider_openai.go), block by block in the order its prefix runs, each block's bytes as sent, never a parse of
// their shape.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A salt line of the salt's form, for comparing two runs' heads apart from their salts.
const harnessPrefixTestSaltLine = "[ur:0000000000000000000000000000000000000000000000000000000000000000]"

// The blocks of request as the Chat Completions half writes them, each one's bytes as sent, in the order its prefix
// runs: the system message, the salt's line first, then the tools, then the other messages; and how many of them the
// head holds. saltLine "" keeps the request's own salt; another writes that one in its place, so two runs' heads compare
// apart from their salts. The request must carry a salt's line.
func harnessPrefixBlocks(t *testing.T, request *InferRequest, saltLine string) ([][]byte, int) {
	t.Helper()
	ownLine, cut := inferCacheSaltRequestCut(request)
	if ownLine == "" {
		t.Fatal("the request's system text does not start with a salt's line")
	}
	if saltLine == "" {
		saltLine = ownLine
	}
	body, err := inferOpenAiBodyOf(&InferProviderRequestArgs{Call: &InferCall{Request: cut, Entry: &InferCatalogEntry{MaxOutput: 4096}},
		ProviderModelId: "test/model", CacheSaltLine: saltLine})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := body.encode()
	if err != nil {
		t.Fatal(err)
	}
	sent := &struct {
		Messages []json.RawMessage `json:"messages"`
		Tools    []json.RawMessage `json:"tools"`
	}{}
	if err := json.Unmarshal(encoded, sent); err != nil || len(sent.Messages) == 0 {
		t.Fatalf("the body does not read back: %v", err)
	}
	blocks := [][]byte{sent.Messages[0]}
	for _, tool := range sent.Tools {
		blocks = append(blocks, tool)
	}
	head := len(blocks)
	for _, message := range sent.Messages[1:] {
		blocks = append(blocks, message)
	}
	return blocks, head
}

// How many leading blocks of earlier later repeats byte for byte.
func harnessPrefixSharedCount(earlier [][]byte, later [][]byte) int {
	count := 0
	for count < len(earlier) && count < len(later) && bytes.Equal(earlier[count], later[count]) {
		count += 1
	}
	return count
}

// The index of the first block of blocks holding text, -1 for none.
func harnessPrefixIndex(blocks [][]byte, text string) int {
	for i, block := range blocks {
		if bytes.Contains(block, []byte(text)) {
			return i
		}
	}
	return -1
}

// Requires later to start with every block of earlier, naming the first that differs.
func harnessPrefixRequireStarts(t *testing.T, name string, earlier [][]byte, later [][]byte) {
	t.Helper()
	if shared := harnessPrefixSharedCount(earlier, later); shared != len(earlier) {
		got := []byte("(none)")
		if shared < len(later) {
			got = later[shared]
		}
		t.Fatalf("%s: block %d of %d moved:\n was %s\n now %s", name, shared, len(earlier), earlier[shared], got)
	}
}

// A strong agent on the fixture's TEE model with instructions of its own, its calls answered from script.
func harnessPrefixAgent(t *testing.T, world *harnessStrengthTestWorld, instructions string) *harnessAgent {
	t.Helper()
	started, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessStrengthTestStrongModel, Budget: &HarnessBudget{Id: NewId()},
		Instructions: instructions})
	if err != nil {
		t.Fatal(err)
	}
	return started.(*harnessAgent)
}

// CACHE-1 on the device: turn by turn, each request starts with the bytes of the one before, the meter's lines as they
// were written; the head holds nothing that varies; two agents on one model and profile send the same head, apart from
// each run's salt, and differ from the first message on, which opens with each agent's instructions; and a request
// rendered after the clock and the zone moved still starts with the bytes sent before.
func TestHarnessPrefixEachRequestStartsWithTheLast(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	script := newHarnessToolsLoadScript(world)
	world.check.tee.script = world.check.direct.script
	clock := world.harness.clock.(*harnessTestClock)
	agent := harnessPrefixAgent(t, world, "Fix the failing test, and touch nothing else.")

	script.push([][3]string{{"c1", "ls", `{"path":"."}`}},
		[][3]string{{"c2", "ls", `{}`}, {"c3", "find", `{"pattern":"*.go"}`}},
		"The test reads a file that is not there.")
	world.prompt(t, agent, "Why does the test fail?")
	// a wait, as for an approval, then another prompt on another day
	clock.Advance(40 * time.Minute)
	script.push([][3]string{{"c4", "grep", `{"pattern":"fixture"}`}}, "Fixed.")
	world.prompt(t, agent, "Fix it.")
	// rendered under another clock and zone, the run's next request starts with what was sent
	clock.Advance(400 * 24 * time.Hour)
	t.Setenv("TZ", "Asia/Tokyo")
	local := time.Local
	time.Local = time.FixedZone("JST", 9*60*60)
	t.Cleanup(func() { time.Local = local })
	script.push("Done.")
	world.prompt(t, agent, "Is it done?")

	calls := world.check.tee.called()
	if len(calls) != 6 {
		t.Fatalf("%d calls", len(calls))
	}
	requests := [][][]byte{}
	head := 0
	for i, call := range calls {
		blocks, callHead := harnessPrefixBlocks(t, call.Request, "")
		if 0 < i {
			harnessPrefixRequireStarts(t, fmt.Sprintf("request %d", i+1), requests[i-1], blocks)
			if callHead != head {
				t.Fatalf("request %d's head is %d blocks, the first's %d", i+1, callHead, head)
			}
		}
		requests = append(requests, blocks)
		head = callHead
	}
	last := requests[len(requests)-1]
	// the meter ends each batch's last result and stays as written (D-HARN-30)
	meters := 0
	for _, block := range last[head:] {
		meters += bytes.Count(block, []byte(harnessMeterLinePrefix))
	}
	if meters != 3 {
		t.Fatalf("%d meter lines in the last request", meters)
	}
	// nothing that varies in the head: no clock, run, agent or budget id, meter or reminder (§50.4 rule 4)
	headBytes := bytes.Join(last[:head], nil)
	for _, varying := range []string{agent.run.Id().String(), agent.id.String(), agent.spec.Budget.Id.String(), "2026-11-24", "2027-12-",
		harnessMeterLinePrefix, "Fix the failing test", "Situation"} {
		if bytes.Contains(headBytes, []byte(varying)) {
			t.Fatalf("the head holds %q", varying)
		}
	}
	// the agent's instructions open its first message, after the head (Q-CACHE-3)
	if opening := harnessPrefixIndex(last, "Fix the failing test, and touch nothing else."); opening != head {
		t.Fatalf("the instructions are block %d, the head ends at %d", opening, head)
	}

	// another agent on the same model and profile, with other instructions
	other := harnessPrefixAgent(t, world, "Write the release notes.")
	script.push("Noted.")
	world.prompt(t, other, "Start.")
	calls = world.check.tee.called()
	mine, mineHead := harnessPrefixBlocks(t, calls[0].Request, harnessPrefixTestSaltLine)
	theirs, theirHead := harnessPrefixBlocks(t, calls[len(calls)-1].Request, harnessPrefixTestSaltLine)
	if mineHead != theirHead || harnessPrefixSharedCount(mine, theirs) != mineHead {
		t.Fatalf("the two agents' heads differ: %d and %d blocks, %d shared", mineHead, theirHead, harnessPrefixSharedCount(mine, theirs))
	}
	if !bytes.Contains(theirs[theirHead], []byte("Write the release notes.")) {
		t.Fatalf("the other agent's first message: %s", theirs[theirHead])
	}
}

// CACHE-18 and CACHE-3 on the device: a compaction's summary call is a fork of the agent's own request, the request
// the agent's next call would send plus one message holding the instruction; its summary is then appended after the
// head, the agent's opening and any earlier summary, whose bytes stay as they were; and once the summaries pass a
// quarter of the working budget, the next compaction folds them into one.
func TestHarnessPrefixCompactionForksAndAppends(t *testing.T) {
	world := newHarnessStrengthTestWorld(t)
	script := newHarnessToolsLoadScript(world)
	world.check.tee.script = world.check.direct.script
	agent := harnessPrefixAgent(t, world, "Keep the build green.")
	resolution, err := world.harness.modelEntry(t.Context(), harnessStrengthTestStrongModel)
	if err != nil {
		t.Fatal(err)
	}
	settings := world.harness.settings
	workingBudget, _ := harnessCompactionThresholds(settings, resolution.Entry.ContextWindow)
	// each summary takes about a sixth of the working budget: one stays under the default quarter, two pass it
	summaryText := func(name string) string {
		size := int(workingBudget) * settings.TokenEstimateByteCount / 6
		return name + ": " + strings.Repeat("the build was red and is green again; ", size/40)
	}
	if settings.CompactionSummaryMergeFraction != 0.25 {
		t.Fatalf("the merge fraction is %v", settings.CompactionSummaryMergeFraction)
	}

	// the summary call forks the agent's request: the call before it, its answer, then the instruction
	compactAndCheck := func(name string, summary string, instruction string) [][]byte {
		t.Helper()
		before := world.check.tee.called()
		previous, _ := harnessPrefixBlocks(t, before[len(before)-1].Request, "")
		script.push(summary)
		if err := agent.Compact(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		after := world.check.tee.called()
		if len(after) != len(before)+1 {
			t.Fatalf("%s: %d calls for one compaction", name, len(after)-len(before))
		}
		fork, _ := harnessPrefixBlocks(t, after[len(after)-1].Request, "")
		harnessPrefixRequireStarts(t, name+"'s fork", previous, fork)
		if len(fork) != len(previous)+2 || !bytes.Contains(fork[len(fork)-2], []byte(`"role":"assistant"`)) ||
			!bytes.Contains(fork[len(fork)-1], []byte(harnessCompactionInstruction)) ||
			!bytes.Contains(fork[len(fork)-1], []byte(instruction)) {
			t.Fatalf("%s: the fork adds %d blocks to the agent's request, the last %s", name, len(fork)-len(previous), fork[len(fork)-1])
		}
		return fork
	}
	nextRequest := func(prompt string, answer string) ([][]byte, int) {
		t.Helper()
		script.push(answer)
		world.prompt(t, agent, prompt)
		calls := world.check.tee.called()
		return harnessPrefixBlocks(t, calls[len(calls)-1].Request, "")
	}

	script.push([][3]string{{"c1", "ls", `{"path":"."}`}}, "The build is red.")
	world.prompt(t, agent, "Look at the build.")
	first, head := harnessPrefixBlocks(t, world.check.tee.called()[0].Request, "")

	one := summaryText("Summary one")
	compactAndCheck("the first compaction", one, harnessCompactionInstruction)
	afterOne, headOne := nextRequest("Go on.", "Going on.")
	// the head and the opening as they were, then the summary, then the new prompt
	if headOne != head || harnessPrefixSharedCount(first, afterOne) != head+1 {
		t.Fatalf("after the first compaction %d blocks of the head and opening stay", harnessPrefixSharedCount(first, afterOne))
	}
	summaryOne := harnessPrefixIndex(afterOne, "Summary one: ")
	if summaryOne != head+1 || harnessPrefixIndex(afterOne, `"tool_call_id":"c1"`) != -1 {
		t.Fatalf("the first summary is block %d, the head and opening %d", summaryOne, head+1)
	}

	two := summaryText("Summary two")
	compactAndCheck("the second compaction", two, harnessCompactionAppendInstruction)
	afterTwo, _ := nextRequest("And on.", "On.")
	// the first summary's bytes stay where they were, and the second follows it
	if shared := harnessPrefixSharedCount(afterOne, afterTwo); shared != summaryOne+1 {
		t.Fatalf("after the second compaction %d blocks stay, through the first summary's %d", shared, summaryOne+1)
	}
	if harnessPrefixIndex(afterTwo, "Summary two: ") != summaryOne+1 {
		t.Fatal("the second summary does not follow the first")
	}

	// the two summaries pass a quarter of the working budget: the third compaction folds them into one
	compactAndCheck("the third compaction", summaryText("Merged"), harnessCompactionMergeInstruction)
	afterThree, _ := nextRequest("Finish.", "Finished.")
	if harnessPrefixSharedCount(afterTwo, afterThree) != head+1 || harnessPrefixIndex(afterThree, "Merged: ") != head+1 ||
		harnessPrefixIndex(afterThree, "Summary one: ") != -1 || harnessPrefixIndex(afterThree, "Summary two: ") != -1 {
		t.Fatal("the merged summary does not take the two summaries' place after the head and opening")
	}
}

// The release test's scripted run (entry 25 §50.4's release test, D-CACHE-7; CACHE-2 and CACHE-3 on the device): 20
// requests of a weak run with one clearing (context_edit) and one compaction, each equal to the one before up to its
// last planned break. The clearing keeps every block before the result it drops; the compaction keeps the head, then
// its summary; every other request starts with every block of the one before, the summary's fork included.
func TestHarnessPrefixScriptedRunBreaksOnlyWherePlanned(t *testing.T) {
	world := newHarnessContextEditWorld(t)
	script := newHarnessToolsLoadScript(world)
	agent := world.agent(t, harnessStrengthTestWeakModel)
	ls := func(id string) [][3]string { return [][3]string{{id, "ls", `{"path":"."}`}} }
	fetch := func(id string) [][3]string { return [][3]string{{id, "web_fetch", `{}`}} }

	script.push(fetch("f1"), ls("l1"), fetch("f2"), [][3]string{{"e1", harnessToolContextEdit, `{"op":"drop","ids":["f1"]}`}}, ls("l2"),
		"Read both.")
	world.prompt(t, agent, "Read the changelog and the notes.")
	script.push(ls("l3"), ls("l4"), fetch("f3"), "Looked.")
	world.prompt(t, agent, "Look at the files.")
	script.push("Summary: the changelog and the notes were read, and the files listed.")
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	script.push(ls("l5"), ls("l6"), fetch("f4"), ls("l7"), "Going on.")
	world.prompt(t, agent, "Go on.")
	script.push(ls("l8"), ls("l9"), ls("l10"), "Finished.")
	world.prompt(t, agent, "Finish.")

	calls := world.check.direct.called()
	if len(calls) != 20 {
		t.Fatalf("%d requests", len(calls))
	}
	requests, head := [][][]byte{}, 0
	for i, call := range calls {
		blocks, callHead := harnessPrefixBlocks(t, call.Request, "")
		if i == 0 {
			head = callHead
		}
		if callHead != head {
			t.Fatalf("request %d's head is %d blocks, the first's %d", i+1, callHead, head)
		}
		requests = append(requests, blocks)
	}
	for i := 1; i < len(requests); i += 1 {
		earlier, later := requests[i-1], requests[i]
		shared := harnessPrefixSharedCount(earlier, later)
		switch i + 1 {
		case 5:
			// the clearing: every block before f1's result, which is dropped to a stub
			dropped, stub := harnessPrefixIndex(earlier, `"tool_call_id":"f1"`), harnessPrefixIndex(later, `"tool_call_id":"f1"`)
			if dropped < head || shared != dropped || stub != dropped || bytes.Contains(later[stub], []byte("removed Gamma")) {
				t.Fatalf("the clearing kept %d blocks, f1's result is block %d", shared, dropped)
			}
		case 12:
			// the compaction: the head, then the summary
			if shared != head || harnessPrefixIndex(later, "Summary: the changelog") != head {
				t.Fatalf("the compaction kept %d blocks of a %d-block head", shared, head)
			}
		default:
			harnessPrefixRequireStarts(t, fmt.Sprintf("request %d", i+1), earlier, later)
		}
	}
}
