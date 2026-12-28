//go:build !ios_extension && !sidecar_http

package sidecar

// Web fetch on the enclave leg (fetch_enclave.go; FETCH-M14-01) through the Harness's tool-call path: web_fetch serves
// the enclave profile under its one registration; on an enclave's daemon an enclave run's fetch is R, composed or
// listed, tainted or not, counted toward no turn, its result untrusted; a run with the private mark takes the local
// rule, kind 23 included, and so does a run whose marks do not read and a run marked after its tier was read; the
// enclave profile on a host that is no enclave takes the local rule too. The way out by the enclave's mode is
// fetch_enclave_egress_test.go's. ENC's enclave daemon and its reference provider are not wired yet, so these run on
// the tool with the world's fakes (fetch_tool_test.go).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The world's tool on an enclave's daemon, its spec serving both profiles.
func newTestWebFetchEnclaveWorld(t *testing.T) *testWebFetchWorld {
	t.Helper()
	world := newTestWebFetchWorld(t, nil)
	world.tool.enclave = func() bool { return true }
	world.spec = harnessTestSpec(world.tool, true, HarnessProfileLocal, HarnessProfileEnclave)
	return world
}

// A call of run in profile, as the loop makes one.
func (self *testWebFetchWorld) newRunCall(run *HarnessRun, profile HarnessProfile) *HarnessCall {
	return NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "builder", Profile: profile,
		ToolCallId: NewId().String(), ToolName: WebFetchToolName})
}

// One call of the world's run in the enclave profile through the tool-call path.
func (self *testWebFetchWorld) enclaveCall(args string) (*HarnessToolResult, error) {
	ran, err := harnessRunToolCall(context.Background(), self.newRunCall(self.run, HarnessProfileEnclave), self.spec, self.tool, []byte(args), nil)
	if err != nil {
		return nil, err
	}
	return ran.result, nil
}

// A run store whose marks do not read.
type testWebFetchUnreadMarks struct {
	*RunStore
}

func (self *testWebFetchUnreadMarks) Marks(runId Id) ([]string, error) {
	return nil, errors.New("planted: the run file's marks do not read")
}

// web_fetch serves the enclave profile beside the local one, one registration under one name, built in; the
// registration helper adds the enclave once and copies rather than writing through its caller's list.
func TestWebFetchEnclaveRegistered(t *testing.T) {
	spec, ok := harnessToolSpecs[WebFetchToolName]
	if !ok || !slices.Equal(spec.Profiles, []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}) || !spec.BuiltIn {
		t.Fatalf("web_fetch's registration %+v", spec)
	}
	local := []HarnessProfile{HarnessProfileLocal}
	added := RegisterWebFetchEnclaveTools(&HarnessToolSpec{Name: "synthetic", Profiles: local})
	if !slices.Equal(local, []HarnessProfile{HarnessProfileLocal}) || !slices.Equal(added.Profiles, []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}) {
		t.Fatalf("the profiles %v, the caller's %v", added.Profiles, local)
	}
	if again := RegisterWebFetchEnclaveTools(added); len(again.Profiles) != 2 {
		t.Fatalf("added twice: %v", again.Profiles)
	}
	if RegisterWebFetchEnclaveTools(nil) != nil {
		t.Fatal("a nil spec")
	}
}

// On an enclave's daemon a tainted enclave run's composed URL is R, where the local profile's same call is kind 23:
// fetched with nobody asked, its result untrusted; past the tainted turn's count every fetch still goes, counted
// toward nothing, and the pages' links are listed for the run all the same.
func TestWebFetchEnclaveIsRead(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	composed := "https://composed.example/a?d=what-the-run-read"
	page := world.page(composed, "the composed page")
	page.Links = []*FetchLink{{Text: "next", Url: "https://composed.example/next"}}
	args := fmt.Sprintf(`{"url":%q}`, composed)

	enclaveCall := world.newRunCall(world.run, HarnessProfileEnclave)
	if tier := world.tool.RunTier(enclaveCall, []byte(args)); tier != HarnessToolTierRead {
		t.Fatalf("an enclave run's composed URL: %s", tier)
	}
	if listing, _ := world.tool.listing(enclaveCall, world.view(enclaveCall), composed, false); listing != FetchListingEnclave {
		t.Fatalf("the enclave run's listing %d", listing)
	}
	if tier := world.tool.RunTier(world.newCall(), []byte(args)); tier != HarnessToolTierOutward {
		t.Fatalf("the local profile's same call: %s", tier)
	}

	result, err := world.enclaveCall(args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Trust != HarnessToolUntrusted || !strings.Contains(result.Text, "the composed page") ||
		!strings.Contains(result.Text, HarnessUntrustedBegin) {
		t.Errorf("the result %+v", result)
	}
	if !world.runs.Tainted(world.run.Id()) {
		t.Error("the run's taint went")
	}
	if !world.tool.runUrls.Listed(world.run.Id(), "https://composed.example/next") {
		t.Error("the page's links were not listed for the run")
	}

	// past the tainted turn's count, composed URLs keep going at R
	for i := range world.settings.TaintedTurnFetchMaxCount + 2 {
		next := fmt.Sprintf("https://composed.example/%d?d=more", i)
		world.page(next, "another composed page")
		if _, err := world.enclaveCall(fmt.Sprintf(`{"url":%q}`, next)); err != nil {
			t.Fatalf("composed fetch %d: %v", i, err)
		}
	}
	if presentations, _ := world.gate.counts(); presentations != 0 {
		t.Errorf("%d presentations for an enclave run's fetches", presentations)
	}
	if asked := world.fetcher.asked(); len(asked) != world.settings.TaintedTurnFetchMaxCount+3 {
		t.Errorf("fetched %d pages", len(asked))
	}
}

// An enclave run's untainted fetch taints it before the result returns, as any fetch does (R-FETCH-6).
func TestWebFetchEnclaveTaints(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	world.page("https://site.example/a", "untrusted words")
	if _, err := world.enclaveCall(`{"url":"https://site.example/a"}`); err != nil {
		t.Fatal(err)
	}
	reasons := world.runs.TaintReasons(world.run.Id())
	if !world.runs.Tainted(world.run.Id()) || len(reasons) != 1 || reasons[0] != RunTaintUntrustedData {
		t.Errorf("the run's taint: %v", reasons)
	}
}

// A run with the private mark fetches under the local rule: untainted, any URL at R; tainted, a composed URL is kind 23,
// the agent waiting on approval_pending and nothing fetched before a device decides; its latest search results at R
// within the turn's count, the next past it kind 23; the person's own URL at R throughout.
func TestWebFetchEnclavePrivateMarkUsesLocalRule(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	if err := world.run.Mark(context.Background(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	composed := "https://composed.example/a?d=the-mailbox"
	world.page(composed, "the approved page")
	args := fmt.Sprintf(`{"url":%q}`, composed)

	untainted := world.newRunCall(world.run, HarnessProfileEnclave)
	if listing, _ := world.tool.listing(untainted, world.view(untainted), composed, false); listing != FetchListingUntainted {
		t.Fatalf("an untainted marked run's listing %d", listing)
	}
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if tier := world.tool.RunTier(world.newRunCall(world.run, HarnessProfileEnclave), []byte(args)); tier != HarnessToolTierOutward {
		t.Fatalf("a tainted marked run's composed URL: %s", tier)
	}
	request, err := world.tool.Outward(context.Background(), world.newRunCall(world.run, HarnessProfileEnclave), []byte(args))
	if err != nil {
		t.Fatal(err)
	}
	if request.Kind != SidecarActionFetchUnlistedUrl || request.Action.Action.GetUrl() != composed {
		t.Fatalf("the request %+v", request.Action.Action)
	}

	done := make(chan error, 1)
	results := make(chan *HarnessToolResult, 1)
	go func() {
		result, err := world.enclaveCall(args)
		results <- result
		done <- err
	}()
	if pending := world.emitter.next(t); pending.Type != HarnessEventApprovalPending {
		t.Fatalf("emitted %s", pending.Type)
	}
	if asked := world.fetcher.asked(); len(asked) != 0 {
		t.Fatalf("fetched before a decision: %v", asked)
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
	if result := <-results; result == nil || !strings.Contains(result.Text, "the approved page") {
		t.Errorf("the approved result %+v", result)
	}
	if asked := world.fetcher.asked(); len(asked) != 1 {
		t.Errorf("fetched %v", asked)
	}

	// the latest search results within the turn's count, then kind 23; the person's own URL R throughout
	world.personSays("read https://person.example/start")
	world.page("https://person.example/start", "the person's page")
	links := []string{}
	for i := range world.settings.TaintedTurnFetchMaxCount + 1 {
		link := fmt.Sprintf("https://found.example/%d", i)
		links = append(links, link)
		world.page(link, "a found page")
	}
	world.tool.runUrls.AddSearchResults(world.run.Id(), links)
	for i := range world.settings.TaintedTurnFetchMaxCount {
		if _, err := world.enclaveCall(fmt.Sprintf(`{"url":%q}`, links[i])); err != nil {
			t.Fatalf("listed fetch %d: %v", i, err)
		}
	}
	last := []byte(fmt.Sprintf(`{"url":%q}`, links[world.settings.TaintedTurnFetchMaxCount]))
	if tier := world.tool.RunTier(world.newRunCall(world.run, HarnessProfileEnclave), last); tier != HarnessToolTierOutward {
		t.Errorf("past the turn's count: %s", tier)
	}
	if _, err := world.enclaveCall(`{"url":"https://person.example/start"}`); err != nil {
		t.Errorf("the person's own URL past the count: %v", err)
	}
}

// In an enclave whose mode lets nothing leave, the policy's read refuses as Sidecar.FetchRoute does there
// (fetch_enclave.go): a marked run's composed URL asks nobody and an unmarked run's fetches nothing.
func TestWebFetchEnclaveNoneAsksNobody(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	world.page("https://composed.example/a", "a page")
	world.policy.err = sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "the enclave's egress is none: it reaches no internet")
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if _, err := world.enclaveCall(`{"url":"https://composed.example/a"}`); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
		t.Errorf("an unmarked run under none: %v", err)
	}
	if err := world.run.Mark(context.Background(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	if _, err := world.enclaveCall(`{"url":"https://composed.example/a"}`); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
		t.Errorf("a marked run under none: %v", err)
	}
	if presentations, _ := world.gate.counts(); presentations != 0 || len(world.fetcher.asked()) != 0 {
		t.Errorf("%d presentations, fetched %v", presentations, world.fetcher.asked())
	}
}

// A run whose marks do not read is taken as marked: its tainted composed URL is kind 23 on an enclave's daemon.
func TestWebFetchEnclaveUnreadMarksTakeLocalRule(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	run, err := NewHarnessRun(context.Background(), &HarnessRunArgs{RunId: NewId(), AgentId: NewId(),
		Runs: &testWebFetchUnreadMarks{RunStore: world.runs}})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if _, err := run.Marks(); err == nil {
		t.Fatal("the planted marks read")
	}
	if tier := world.tool.RunTier(world.newRunCall(run, HarnessProfileEnclave), []byte(`{"url":"https://composed.example/?d=1"}`)); tier != HarnessToolTierOutward {
		t.Errorf("a run whose marks do not read: %s", tier)
	}
}

// A run that took the private mark after its call's tier was read asks again rather than fetching at R.
func TestWebFetchEnclaveMarkedMeanwhileAsksAgain(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	world.page("https://composed.example/a", "a page")
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	call := world.newRunCall(world.run, HarnessProfileEnclave)
	args := []byte(`{"url":"https://composed.example/a"}`)
	if tier := world.tool.RunTier(call, args); tier != HarnessToolTierRead {
		t.Fatalf("tier %s", tier)
	}
	if err := world.run.Mark(context.Background(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	if _, err := world.tool.Execute(harnessCallContext(context.Background(), call), call.ToolCallId(), args, nil); !errors.Is(err, ErrWebFetchAskAgain) {
		t.Errorf("a run marked meanwhile: %v", err)
	}
	if asked := world.fetcher.asked(); len(asked) != 0 {
		t.Errorf("fetched %v", asked)
	}
}

// The enclave profile on a host that is no enclave's daemon takes the local rule: a tainted run's composed URL is kind
// 23, its tool never told it runs in an enclave.
func TestWebFetchEnclaveProfileElsewhereTakesLocalRule(t *testing.T) {
	world := newTestWebFetchEnclaveWorld(t)
	world.tool.enclave = func() bool { return false }
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	call := world.newRunCall(world.run, HarnessProfileEnclave)
	if tier := world.tool.RunTier(call, []byte(`{"url":"https://composed.example/?d=1"}`)); tier != HarnessToolTierOutward {
		t.Errorf("the enclave profile off an enclave: %s", tier)
	}
	// a tool built with no word of its host is no enclave's either
	tool, err := NewWebFetchTool(&WebFetchToolArgs{Policy: world.policy, Fetcher: world.fetcher, View: world.view})
	if err != nil {
		t.Fatal(err)
	}
	if tool.enclave() || tool.RunTier(call, []byte(`{"url":"https://composed.example/?d=1"}`)) != HarnessToolTierOutward {
		t.Error("a tool with no word of its host read as an enclave's")
	}
}
