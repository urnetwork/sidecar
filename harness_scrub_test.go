//go:build !ios_extension && !sidecar_http && !js

// The live check on an agent's real route (DESIGN-COMPUTE §37.8; SCRUB-2, SCRUB-6): a prompt through Harness.Prompt
// and a tool's result reach the scripted model with the person's redacted value and ur's API key as markers, an asked
// token as written and noted against the model it went to, and the run's fills holding the markers' values. Synthetic
// values only.

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A Harness with the person's list: the model reads only markers for what the list redacts, across a prompt, a tool
// call and its result.
func TestHarnessLiveCheckModelSeesOnlyMarkers(t *testing.T) {
	list := newTestRedactionList(t, nil, 21)
	codename := "proj-" + testScrubToken("", "abcdefghijklmnopqrstuvwxyz", 12, 31)
	if _, err := list.Redact([]byte(codename)); err != nil {
		t.Fatal(err)
	}
	urKey := testScrubToken("urn_", testScrubUpper, 52, 32)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 33)
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "found " + codename + " with key " + urKey, Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Redactions: func() *RedactionList { return list }})
	router.script(harnessToolsCall([3]string{"call_1", "lookup", `{"q":"status"}`}), harnessTextCall("Done."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "deployer"})
	log := harnessCollect(t, agent)
	prompt := "Deploy " + codename + " using " + urKey + " and push with " + pat
	if err := agent.Prompt(context.Background(), prompt, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	requests := router.made()
	if len(requests) != 2 {
		t.Fatalf("%d requests", len(requests))
	}
	for i, request := range requests {
		encoded, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		text := string(encoded)
		if strings.Contains(text, codename) || strings.Contains(text, urKey) {
			t.Fatalf("request %d holds a redacted value: %s", i, text)
		}
		if !strings.Contains(text, "[REDACTED:redact:") || !strings.Contains(text, "[REDACTED:urn-api-key:") {
			t.Fatalf("request %d holds no marker: %s", i, text)
		}
		// asked, not yet answered: it goes as written (CO-75)
		if !strings.Contains(text, pat) {
			t.Fatalf("request %d lost the asked token", i)
		}
	}
	last := requests[1].Messages[len(requests[1].Messages)-1]
	if last.Role != InferRoleTool || !strings.HasPrefix(last.Text(), "found [REDACTED:redact:") {
		t.Fatalf("the tool's result reached the model as %q", last.Text())
	}
	if fills := agent.Run().ScrubFills(); fills.Count() != 2 {
		t.Fatalf("fills %d", fills.Count())
	}
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range view.Entries {
		if entry.Rule != "github-pat" {
			continue
		}
		found = true
		if entry.State != RedactionStateAsked || len(entry.SentTo) != 1 || entry.SentTo[0].Provider != "engy" ||
			entry.SentTo[0].RunId == nil || *entry.SentTo[0].RunId != agent.Run().Id() {
			t.Fatalf("the asked token's entry: %+v", entry)
		}
	}
	if !found || len(view.Asks) != 1 || view.Asks[0].RunId == nil || *view.Asks[0].RunId != agent.Run().Id() {
		t.Fatalf("asks %+v", view.Asks)
	}
}

// The session journal seals a prompt and a tool's result before any model reads them, so it meets most new values
// first. The question it opens is still the run's, which its card and its thread need, and a second run's meeting joins
// it (DESIGN-COMPUTE §37.7; SCRUB-3).
func TestHarnessScrubAsksInTheRunThatMetTheValue(t *testing.T) {
	pasted := testScrubToken("ghp_", testScrubAlnum, 36, 81)
	read := testScrubToken("ghp_", testScrubAlnum, 36, 82)
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "found " + read, Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessRecordTestWorld(t, router, tools)
	list := newTestRedactionList(t, nil, 80)
	world.sessions.redactor.SetList(list, func() bool { return true })
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	world.harness.liveCheck = check
	runIds := []Id{}
	for _, name := range []string{"fix-login", "tests-2"} {
		router.script(harnessToolsCall([3]string{"call_1", "lookup", `{"q":"status"}`}), harnessTextCall("Done."))
		agent := world.agent(t, &HarnessAgentSpec{Name: name})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(context.Background(), "Push with "+pasted, nil); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		runIds = append(runIds, agent.Run().Id())
	}
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Asks) != 1 {
		t.Fatalf("%d questions, want the first run's one", len(view.Asks))
	}
	ask := view.Asks[0]
	if ask.RunId == nil || *ask.RunId != runIds[0] || len(ask.EntryIds) != 2 {
		t.Fatalf("the question %+v is not run %s's about both values", ask, runIds[0])
	}
	if len(view.Entries) != 2 {
		t.Fatalf("%d entries for two values", len(view.Entries))
	}
	for _, entry := range view.Entries {
		if entry.FirstSeenRunId == nil || *entry.FirstSeenRunId != runIds[0] || entry.FirstSeenPlace != sessionRedactPlace ||
			!slices.Equal(entry.SeenAgainRunIds, runIds[1:]) {
			t.Fatalf("the entry says %+v, not first in %s's session and again in %s", entry, runIds[0], runIds[1])
		}
	}
}

// With no list, as on a tagged sidecar, the model still never reads ur's own formats.
func TestHarnessLiveCheckWithoutAListKeepsUrFormats(t *testing.T) {
	urKey := testScrubToken("urn_", testScrubUpper, 52, 34)
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "plain"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "the key is "+urKey, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	encoded, _ := json.Marshal(router.made())
	if strings.Contains(string(encoded), urKey) || !strings.Contains(string(encoded), "[REDACTED:urn-api-key:") {
		t.Fatalf("%s", encoded)
	}
}

// The fetcher's copy, the cache, the model text, and the details all have
// different lifetimes. Only the single outbound hop gets the filled URL.
func TestScrubWebFetchOnlyFillsOwnService(t *testing.T) {
	world := newTestWebFetchWorld(t, nil)
	value := testScrubToken("ghp_", testScrubAlnum, 36, 61)
	marker := "[REDACTED:github-pat:1234abcd]"
	world.run.ScrubFills().add(marker, []byte(value), "github-pat", []string{"api.git.example"})
	const base = "https://api.git.example/user?token="
	encoded := base64.StdEncoding.EncodeToString([]byte("x=" + value))
	world.fetcher.fetch = func(ctx context.Context, rawUrl string) (*FetchedPage, error) {
		if rawUrl != base+value || ctx.Value(fetchFilledRequest{}) == nil {
			return nil, errors.New("expected a private single-hop fetch")
		}
		page := testWebFetchPage(rawUrl, "echo "+encoded+" "+value)
		page.Links = []*FetchLink{{Url: rawUrl}}
		return page, nil
	}
	result, err := world.call(`{"url":"` + base + marker + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	page, ok := world.tool.cache.Get(world.run.Id(), base+marker)
	if !ok {
		t.Fatal("missing cached page")
	}
	data, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{result.Text, string(result.Details), string(data)} {
		if strings.Contains(text, value) || strings.Contains(text, encoded) || !strings.Contains(text, marker) {
			t.Fatal("raw value in the page projection or missing marker")
		}
	}
}

// A tainted run sends a redacted value to its own service only with its person's approval, whether or not the run may
// fetch the URL without one: nothing goes before it, the one request after it is filled, and the page and the result
// hold the marker. Any other host gets the marker as written, and the run says why.
func TestScrubWebFetchTaintedFillAsks(t *testing.T) {
	world := newTestWebFetchWorld(t, nil)
	value := testScrubToken("ghp_", testScrubAlnum, 36, 62)
	const marker = "[REDACTED:github-pat:1234abcd]"
	world.run.ScrubFills().add(marker, []byte(value), "github-pat", DefaultScrubSettings().KindServiceHosts["github-pat"])
	own := "https://" + DefaultScrubSettings().KindServiceHosts["github-pat"][0] + "/user?token=" + marker + "&v=1"
	// the person's own URL, which a tainted run fetches without approval where it carries no value
	world.personSays("look at " + own)
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	filled := strings.Replace(own, marker, value, 1)
	world.page(filled, "signed in with "+value)
	args := `{"url":"` + own + `"}`
	if tier := world.tool.RunTier(world.newCall(), []byte(args)); tier != HarnessToolTierOutward {
		t.Fatalf("a tainted run's fill: %s", tier)
	}
	request, err := world.tool.Outward(context.Background(), world.newCall(), []byte(args))
	if err != nil {
		t.Fatal(err)
	}
	if action := request.Action.Action; action.GetUrl() != own || !slices.Contains(action.GetAuto().GetRules(), uint32(SafetyRuleSecret)) {
		t.Fatalf("the action %v", action)
	}
	done := make(chan error, 1)
	results := make(chan *HarnessToolResult, 1)
	go func() {
		result, err := world.call(args)
		results <- result
		done <- err
	}()
	if pending := world.emitter.next(t); pending.Type != HarnessEventApprovalPending {
		t.Fatalf("emitted %s", pending.Type)
	}
	if asked := world.fetcher.asked(); len(asked) != 0 {
		t.Fatalf("%d fetches before a decision", len(asked))
	}
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the approved call did not end")
	}
	result := <-results
	if asked := world.fetcher.asked(); !slices.Equal(asked, []string{filled}) {
		t.Fatalf("the approved call made %d fetches, or not the filled one", len(asked))
	}
	if !strings.Contains(result.Text, "signed in with "+marker) || strings.Contains(result.Text, value) || strings.Contains(result.Text, "kept back") ||
		strings.Contains(string(result.Details), value) {
		t.Fatal("the approved result holds the value, or not its marker")
	}
	// the page is held now: reading it again sends nothing and asks nobody
	if tier := world.tool.RunTier(world.newCall(), []byte(args)); tier != HarnessToolTierRead {
		t.Errorf("the page the run holds: %s", tier)
	}

	other := "https://example.com/a?token=" + marker + "&v=1"
	world.personSays("and at " + other)
	world.page(other, "another page")
	otherArgs := `{"url":"` + other + `"}`
	if tier := world.tool.RunTier(world.newCall(), []byte(otherArgs)); tier != HarnessToolTierRead {
		t.Fatalf("a call that carries no value: %s", tier)
	}
	result, err = world.call(otherArgs)
	if err != nil || !strings.Contains(result.Text, marker+" kept back from example.com: not its service") {
		t.Fatalf("the refusal the person sees: %v", err)
	}
	if asked := world.fetcher.asked(); !slices.Equal(asked, []string{filled, other}) {
		t.Fatalf("another host was sent %d requests, or not the marker as written", len(asked)-1)
	}
	// the run's coverage counts each request once, whatever was asked or read again (§37.22)
	if file, err := world.runs.Get(world.run.Id()); err != nil || file.Private == nil || file.Private.Fills != 1 || file.Private.FillsKeptBack != 1 {
		t.Fatalf("the run counts %+v, %v, want one value sent and one kept back", file.Private, err)
	}
}

// A listed value split at every possible delta boundary stays out of the
// rendered stream, and the final text precedes the termination event.
func TestScrubStreamBoundaries(t *testing.T) {
	value := "private-fixture"
	list := newTestRedactionList(t, nil, 49)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for split := 1; split < len(value); split++ {
		var out strings.Builder
		stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) {
			if event.Kind == InferEventEnd && !strings.HasSuffix(out.String(), " done") {
				t.Fatal("tail came after end")
			}
			out.WriteString(event.Text)
		}}
		stream.accept(&InferEvent{Kind: InferEventText, Text: "echo " + value[:split]})
		stream.accept(&InferEvent{Kind: InferEventText, Text: value[split:] + " done"})
		stream.accept(&InferEvent{Kind: InferEventEnd})
		if !strings.HasPrefix(out.String(), "echo [REDACTED:redact:") || strings.Contains(out.String(), value) {
			t.Fatalf("split %d leaked", split)
		}
	}
}

// A raw length alone cannot cover an encoded spelling or a mandatory
// credential the model supplied for the first time. Check every boundary
// against the same one-piece projection in text and reasoning.
func TestScrubStreamEncodedAndMandatory(t *testing.T) {
	value := "session phrase"
	list := newTestRedactionList(t, nil, 56)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	percent, escaped, entities, wide := "", "", "", ""
	for _, b := range []byte(value) {
		percent += fmt.Sprintf("%%%02X", b)
		escaped += fmt.Sprintf("\\u%04x", b)
		entities += fmt.Sprintf("&#%d;", b)
		wide += string(b) + "\x00"
	}
	key := testScrubToken("urn_", testScrubUpper, 52, 57)
	pem := "-----BEGIN PRIVATE KEY-----\n" + testScrubToken("", testScrubB64, 78, 58) + "\n-----END PRIVATE KEY-----"
	for name, spelling := range map[string]string{
		"hex":              hex.EncodeToString([]byte(value)),
		"percent":          percent,
		"escapes":          escaped,
		"entities":         entities,
		"utf16":            wide,
		"base64":           base64.StdEncoding.EncodeToString([]byte(value)),
		"nested":           base64.StdEncoding.EncodeToString([]byte(percent)),
		"mandatory":        key,
		"mandatory-oauth":  testScrubToken("ur_sk_", testScrubAlnum, 32, 63),
		"mandatory-key":    testScrubToken("ur-authkey-", testScrubAlnum, 78, 64),
		"mandatory-invite": testScrubToken("ur-invite-", testScrubInvite, 26, 65) + testScrubToken("-", testScrubInvite, 52, 66),
		"mandatory-base64": base64.StdEncoding.EncodeToString([]byte("x=" + key)),
		"pem":              pem,
	} {
		active := list
		if strings.HasPrefix(name, "mandatory") || name == "pem" {
			active = nil
		}
		check, err := NewScrubLiveCheck(func() *RedactionList { return active }, nil, rand.Reader)
		if err != nil {
			t.Fatal(name, err)
		}
		text := "echo " + spelling + " done"
		want := check.RedactText(text, nil, nil, nil)
		if !strings.Contains(want, "[REDACTED:") {
			t.Fatal(name, "test spelling has no match")
		}
		for _, kind := range []InferEventKind{InferEventText, InferEventReasoning} {
			for split := 1; split < len(text); split++ {
				var out strings.Builder
				stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) {
					if event.Kind == InferEventEnd && out.String() != want {
						t.Fatalf("%s event %v unsafe at split %d of %d", name, kind, split, len(text))
					}
					if event.Kind != kind && event.Kind != InferEventEnd {
						t.Fatal(name, "wrong event kind")
					}
					out.WriteString(event.Text)
				}}
				stream.accept(&InferEvent{Kind: kind, Text: text[:split]})
				stream.accept(&InferEvent{Kind: kind, Text: text[split:]})
				stream.accept(&InferEvent{Kind: InferEventEnd})
			}
		}
	}
}

// The checked open owns its exact typed request. A clean scan preserves that
// identity. A changed scan has its own bytes and leaves the original alone.
func TestScrubCheckedRequestIdentity(t *testing.T) {
	world := newTestHarnessResponseWorld(t)
	prepared := world.prepare(t)
	request := prepared.request
	if world.agent.liveCheckRequest(request, prepared.selection) != request {
		t.Fatal("the live check replaced the untouched request")
	}
	last := request.Messages[len(request.Messages)-1]
	original := last.Parts[0].Text
	key := testScrubToken("ur_sk_", testScrubAlnum, 32, 59)
	last.Parts[0].Text = original + " " + key
	projected := world.agent.liveCheckRequest(request, prepared.selection)
	if projected == request || !strings.Contains(last.Text(), key) || strings.Contains(projected.Messages[len(projected.Messages)-1].Text(), key) {
		t.Fatal("a changed request lost separation")
	}
}

// Hiding an incomplete block must not suppress the next event kind. Ordinary
// word boundaries stream promptly and unchanged deltas keep their framing.
func TestScrubStreamScopeAndLimit(t *testing.T) {
	settings := DefaultScrubSettings()
	settings.StreamHoldByteCount = 12
	var list *RedactionList
	check, err := NewScrubLiveCheck(func() *RedactionList { return list }, settings, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var events []InferEvent
	stream := &harnessScrubStream{check: check, receive: func(event *InferEvent) { events = append(events, *event) }}
	text := func(value string) { stream.accept(&InferEvent{Kind: InferEventText, Text: value}) }
	text("u")
	text("r")
	text(" urn_")
	if len(events) != 2 || events[0].Text != "u" || events[1].Text != "r" {
		t.Fatal("a safe boundary changed the preceding frames")
	}
	text("123456789")
	text("still hidden")
	stream.accept(&InferEvent{Kind: InferEventReasoning, Text: "New thought"})
	stream.accept(&InferEvent{Kind: InferEventEnd})
	if len(events) != 5 || events[2].Text != "[REDACTED]" || events[3].Kind != InferEventReasoning ||
		events[3].Text != "New thought" || events[4].Kind != InferEventEnd {
		t.Fatal("unsafe output after a size limit or a missing terminal event")
	}
	list = newTestRedactionList(t, nil, 64)
	text("prior owner")
	list = nil
	stream.flush()
	if len(events) != 6 || events[5].Text != "[REDACTED]" {
		t.Fatal("a pending block survived the owner change")
	}
}
