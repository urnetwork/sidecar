//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose web_fetch gives fetch's pages, and that has every other tool that names says. A long one leaves no room
// for the whole set.
func newTestHarnessFetchWorld(t *testing.T, fetch *testWebFetchWorld, settings *HarnessSettings, names ...string) *harnessTestWorld {
	t.Helper()
	shell, network, _ := newTestHarnessShell()
	tools := map[string]*HarnessToolSpec{WebFetchToolName: fetch.spec, HarnessToolUrBash: shell.spec(),
		"long": harnessTestSpec(&harnessTestTool{name: "long", description: strings.Repeat("Reads much. ", 8*1024), tier: HarnessToolTierRead}, true, HarnessProfileLocal)}
	for _, name := range names {
		if tools[name] == nil {
			tools[name] = harnessTestSpec(&harnessTestTool{name: name, tier: HarnessToolTierRead}, true, HarnessProfileLocal)
		}
	}
	world := newHarnessTestWorld(t, testHarnessLocalRouter(t), tools, &HarnessArgs{Network: network, Settings: settings, Gate: fetch.gate, Approvals: fetch.approvals})
	fetch.gate.runs = world.runs
	return world
}

func testHarnessLastRead(t *testing.T, world *harnessTestWorld) string {
	t.Helper()
	made := world.router.made()
	encoded, err := json.Marshal(made[len(made)-1])
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// An agent on a model of this device has seven tools and web_fetch isn't one, and reads a page with ur fetch all the same:
// by web_fetch's rules, with its taint, its marks and its card.
func TestShellFetchForAnAgentWithSevenTools(t *testing.T) {
	seven := []string{"ask_person", "edit", "git", "read", HarnessToolResultRead, HarnessToolUrBash, "write"}
	fetch := newTestWebFetchWorld(t, nil)
	fetch.page("https://docs.example/wicks", "A wick is five fingers long.")
	fetch.page("https://docs.example/own?d=1", "What the person allowed.")
	settings := DefaultHarnessSettings()
	settings.EndFactsCount, settings.GuardAnswerCount = 0, 0
	settings.LocalOnlyToolNames = seven
	world := newTestHarnessFetchWorld(t, fetch, settings, seven...)
	agent := world.agent(t, &HarnessAgentSpec{Model: testHarnessLocalModel})
	runId := agent.(*harnessAgent).run.Id()
	log := harnessCollect(t, agent)

	world.router.script(harnessToolsCall(shellCall("a", "fetch https://docs.example/wicks")), harnessTextCall("Five fingers."))
	harnessPromptIdle(t, agent, "how long is a wick?")
	harnessAwaitIdle(t, agent)
	names := []string{}
	for _, tool := range world.router.made()[0].Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, seven) {
		t.Errorf("the agent's tools are %v", names)
	}
	if said := testHarnessLastRead(t, world); !strings.Contains(said, "A wick is five fingers long.") || !strings.Contains(said, HarnessUntrustedEnd) {
		t.Errorf("the model reads %s", said)
	}
	if !world.runs.Tainted(runId) || len(fetch.fetcher.asked()) != 1 {
		t.Errorf("tainted %v, after %v", world.runs.Tainted(runId), fetch.fetcher.asked())
	}
	if presentations, _ := fetch.gate.counts(); presentations != 0 {
		t.Errorf("%d cards for a page that nothing was told to", presentations)
	}

	// an address of its own, now that it has read what others wrote
	world.router.script(harnessToolsCall(shellCall("b", "fetch https://docs.example/own?d=1; listeners")), harnessTextCall("waiting"), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "and the other?")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	if view.ToolName != WebFetchToolName || view.CallId != "b" || len(fetch.fetcher.asked()) != 1 {
		t.Errorf("what waits is %s of the call %s, after %v", view.ToolName, view.CallId, fetch.fetcher.asked())
	}
	harnessAwaitIdle(t, agent)
	fetch.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	log.until(t, HarnessEventCallResumed)
	// its answer is a message of its own, which comes after that
	log.until(t, HarnessEventAgentSettled)
	if said := testHarnessLastRead(t, world); !strings.Contains(said, "What the person allowed.") || len(fetch.fetcher.asked()) != 2 {
		t.Errorf("after the yes and %v the model reads %s", fetch.fetcher.asked(), said)
	}
}

// What a script gets: the page whole and without marks as it is, a part where one is asked for, and one line where there is
// no page.
func TestShellFetchPrints(t *testing.T) {
	fetch := newTestWebFetchWorld(t, func(settings *FetchSettings) { settings.RunFetchMaxCount = 8 })
	fetch.personSays("read https://docs.example/long and https://docs.example/none")
	long := strings.Repeat("a line of many\n", 8*1024) + "the last line"
	page := fetch.page("https://docs.example/long", long)
	page.Links = []*FetchLink{{Text: "On wicks", Url: "https://docs.example/wicks"}}
	world := newTestHarnessFetchWorld(t, fetch, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	run := func(words ...string) (*HarnessScriptAnswer, bool) {
		t.Helper()
		outer := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: HarnessToolUrBash, Arguments: []byte("{}")})
		answer, untrusted, err := agent.shellCommand(context.Background(), outer, words, nil)
		if err != nil {
			t.Fatalf("%v: %v", words, err)
		}
		return answer, untrusted
	}

	whole, untrusted := run("fetch", "https://docs.example/long")
	if whole.Stdout != FetchRenderTerminal(page) || !strings.HasSuffix(whole.Stdout, "the last line\n") || whole.Stderr != "" || whole.Status != 0 || !untrusted {
		t.Errorf("a page of %d bytes is %d, %q, %d, untrusted %v", len(long), len(whole.Stdout), whole.Stderr, whole.Status, untrusted)
	}
	for _, words := range [][]string{{"--parts", "links,outline"}, {"--parts=links", "--parts", "outline"}} {
		parts, _ := run(append([]string{"fetch", "https://docs.example/long"}, words...)...)
		if !strings.Contains(parts.Stdout, "[On wicks](https://docs.example/wicks)") || !strings.Contains(parts.Stdout, "- Top (at 0)") ||
			strings.Contains(parts.Stdout, "a line of many") || strings.Contains(parts.Stdout, HarnessUntrustedBegin) || strings.Contains(parts.Stdout, HarnessUntrustedEnd) {
			t.Errorf("%v: %q", words, parts.Stdout)
		}
	}
	if window, _ := run("fetch", "https://docs.example/long", "--start", "15", "--max-chars", "1000"); !strings.Contains(window.Stdout, "characters 15 to 1015 of") || !strings.Contains(window.Stdout, "next_start 1015") {
		t.Errorf("a window is %.200q", window.Stdout)
	}
	if rest, _ := run("fetch", "https://docs.example/long", "--start", "15"); !strings.HasSuffix(rest.Stdout, "the last line\n") {
		t.Errorf("the rest is %d bytes", len(rest.Stdout))
	}
	encoded, _ := run("fetch", "--json", "https://docs.example/long")
	decoded := &FetchedPage{}
	if err := json.Unmarshal([]byte(encoded.Stdout), decoded); err != nil || decoded.Text != long {
		t.Errorf("as JSON: %d bytes of text, %v", len(decoded.Text), err)
	}

	for name, test := range map[string]struct {
		words []string
		said  string
	}{
		"no page":              {[]string{"fetch", "https://docs.example/none"}, "no such page in this test"},
		"no address":           {[]string{"fetch"}, "curl"},
		"an option of curl's":  {[]string{"fetch", "-o", "a.txt", "https://docs.example/long"}, "curl"},
		"a part there is none": {[]string{"fetch", "https://docs.example/long", "--parts", "pictures"}, "text"},
	} {
		if answer, _ := run(test.words...); answer.Status == 0 || answer.Stdout != "" || !strings.Contains(answer.Stderr, test.said) {
			t.Errorf("%s: %+v", name, answer)
		}
	}

	if !slices.Contains(harnessShellCommandNames(), harnessFetchCommand) {
		t.Error("a script has no fetch without ur before it")
	}
	help, _ := run("help")
	if lines := strings.Split(help.Stdout, "\n"); !slices.ContainsFunc(lines, func(line string) bool {
		return strings.Contains(line, "fetch <url>") && strings.Contains(line, "a page's text")
	}) ||
		!slices.Contains(lines, harnessCurlHelp) {
		t.Errorf("the help is %s", help.Stdout)
	}
}

// Without web_fetch there is no curl either, and the refusal says so and what to do.
func TestShellFetchWithoutTheWeb(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil).(*harnessAgent)
	outer := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "s", Name: HarnessToolUrBash, Arguments: []byte("{}")})
	for _, words := range [][]string{{"fetch", "https://docs.example/a"}, {"help"}} {
		answer, _, err := agent.shellCommand(context.Background(), outer, words, nil)
		if err != nil {
			t.Fatal(err)
		}
		if words[0] == "help" && strings.Contains(answer.Stdout, "fetch") || words[0] != "help" && (answer.Status == 0 || answer.Stderr != harnessFetchNoWeb) {
			t.Errorf("%v: %+v", words, answer)
		}
	}
}

// Each reason that there is no page is one line, which says what works instead.
func TestShellFetchRefusal(t *testing.T) {
	for said, err := range map[string]error{
		"(robots.txt). Look for another source": &FetchError{Code: FetchCodeRobotsDisallowed, Message: "disallowed"},
		"Try again in a few minutes":            &FetchError{Code: FetchCodeRobotsUnavailable, Message: "not read"},
		"Try again in 2s, or put sleep":         &FetchError{Code: FetchCodeRateLimited, RetryAfter: 2 * time.Second},
		"Go on with what you have":              &FetchError{Code: FetchCodeRateLimited, Message: "past the run's 8 fetches"},
		"Run the command again":                 ErrWebFetchAskAgain,
		"Don't send it in another way":          ErrHarnessApprovalRefused,
		"nobody is here to allow this":          ErrHarnessApprovalUnavailable,
		"that address is private":               &FetchError{Code: FetchCodeUrlRefused, Message: "that address is private"},
		"something else":                        errors.New("something else"),
	} {
		if text := harnessFetchRefusal(err); !strings.Contains(text, said) || strings.Contains(text, "\n") || strings.Contains(text, WebFetchToolName) {
			t.Errorf("%v is %q", err, text)
		}
	}
}

// To the one ur tool of a weak run, web_fetch stays a typed tool: the command neither runs there nor stands for it in a
// text.
func TestUrToolLeavesFetchToWebFetch(t *testing.T) {
	fetch := newTestWebFetchWorld(t, nil)
	world := newTestHarnessFetchWorld(t, fetch, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.strength = HarnessStrengthWeak
	input, err := json.Marshal(map[string]string{"command": "fetch https://docs.example/a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.urInvocation(context.Background(), harnessToolSpecs[harnessToolUr], input); err == nil || !strings.Contains(err.Error(), WebFetchToolName) {
		t.Errorf("ur fetch answers %v", err)
	}
	if text := harnessWeakSkill("Read it with `web_fetch`."); !strings.Contains(text, WebFetchToolName) {
		t.Errorf("the text became %q", text)
	}
	if usage := HarnessCommandHelp([]string{harnessFetchCommand}); usage != "" {
		t.Errorf("a terminal's own ur fetch is said to be %q", usage)
	}
}
