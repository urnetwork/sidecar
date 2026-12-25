//go:build !ios_extension && !sidecar_http && !js

// Automatic failure reports (support_auto.go): what goes, under which grant, how often, and what a person reads of it.
// The grants stand in a real harness config over a vault in memory; the service is support_client_test.go's fake.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The person's grants in their harness config, as every device of theirs reads them.
type testSupportAuto struct {
	config *MemberHarnessConfig
	key    *SupportAgentRefKey
	self   Id
	agents map[string]Id

	stateLock sync.Mutex
	reads     int
	err       error
	// the registrations this device ended
	revoked []Id
}

// The grants as the config holds them, or the error, each read counted.
func (self *testSupportAuto) SupportAutoGrants(ctx context.Context) ([]*SupportAutoGrant, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads += 1
	if self.err != nil {
		return nil, self.err
	}
	read, err := self.config.Read(ctx)
	if err != nil {
		return nil, err
	}
	return supportAutoGrantsOf(read)
}

// Changes the grants in the config.
func (self *testSupportAuto) ChangeSupportAutoGrants(ctx context.Context, change func(grants []*SupportAutoGrant) []*SupportAutoGrant) error {
	return changeSupportAutoGrants(ctx, self.config, change)
}

// The key the test set.
func (self *testSupportAuto) SupportAgentRefKey(ctx context.Context) (*SupportAgentRefKey, error) {
	return self.key, nil
}

// The agent by its name.
func (self *testSupportAuto) SupportAutoAgent(name string) (Id, error) {
	agentId, ok := self.agents[name]
	if !ok {
		return Id{}, ErrSupportAutoAgent
	}
	return agentId, nil
}

// Whether the test revoked the agent.
func (self *testSupportAuto) SupportAutoAgentRevoked(agentId Id) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.revoked, agentId), nil
}

// The one agent the enclave runs.
func (self *testSupportAuto) SupportAutoSelf() (Id, error) {
	return self.self, nil
}

// Revokes the agent.
func (self *testSupportAuto) revoke(agentId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.revoked = append(self.revoked, agentId)
}

// The reads so far.
func (self *testSupportAuto) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

// Has reads fail with err, nil for none.
func (self *testSupportAuto) setErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

var testSupportReleaseBot = Id{0x07, 0x01}

// A support world whose person keeps their grants in configWorld's vault, a new one where it is nil, on a device of its
// own.
func newTestSupportAutoWorld(t *testing.T, configWorld *testMemberConfigWorld) (*testSupportWorld, *testSupportAuto, *testMemberConfigWorld) {
	t.Helper()
	if configWorld == nil {
		configWorld = newTestMemberConfigWorld(t)
	}
	key, err := newSupportAgentRefKey(Id{0x4e}, bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	world := newTestSupportWorld(t)
	auto := &testSupportAuto{
		config: configWorld.store, key: key, self: Id{0x51},
		agents: map[string]Id{"release-bot": testSupportReleaseBot, "docs-bot": {0x07, 0x02}},
	}
	sources := *world.client.currentSources().SupportSources
	sources.Auto = auto
	world.client.SetSources(&sources)
	world.client.bundleHost = &SupportLogBundleHost{Version: "2026.11.24-1abc"}
	return world, auto, configWorld
}

// Sets automatic reports, which must succeed.
func (self *testSupportWorld) setAuto(args *SupportAutoSetArgs) *SupportAutoView {
	self.t.Helper()
	view, err := self.client.SetAutomaticReports(self.t.Context(), args)
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The codes posted, in order.
func (self *testSupportWorld) postedCodes() []string {
	codes := []string{}
	for _, post := range self.service.snapshot() {
		body := &SupportReportBody{}
		if json.Unmarshal(post.raw, body) == nil && body.Report != nil {
			codes = append(codes, body.Report.Component+"."+body.Report.Code)
		}
	}
	return codes
}

// A report by the agent name, as its harness sends one.
func (self *testSupportWorld) agentReport(name string, code string) (*SupportSendResult, error) {
	agentId, _ := self.client.currentSources().Auto.SupportAutoAgent(name)
	return self.client.Report(self.t.Context(), &SupportReportArgs{
		Surface: SupportSurfaceCliHarness, Sender: &SupportSender{AgentName: name, AgentId: &agentId, Where: "ur support report"}, Code: code,
	})
}

// Off until the person turns it on; then a failure of sidecar's own sends its code and nothing else, which the person
// can read before it goes, in their conversation and in their vault.
func TestSupportAutomaticReportSendsAFailuresCode(t *testing.T) {
	world, auto, _ := newTestSupportAutoWorld(t, nil)
	world.pass()
	if auto.readCount() != 0 {
		t.Fatal("a device with no failure asked the vault for a grant")
	}
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if view, err := world.client.AutomaticReports(t.Context()); err != nil || view.On || len(view.Agents) != 0 || !view.Network || view.DefaultDays != 30 || view.MaxDays != 90 {
		t.Fatalf("before the person turned it on: %+v, %v", view, err)
	}
	world.clock.advance(time.Minute)
	view := world.setAuto(&SupportAutoSetArgs{On: true})
	now := world.clock.Now()
	if !view.On || view.GrantedMillis != now.Unix()*1000 || view.ExpiresMillis != now.Add(30*24*time.Hour).Unix()*1000 {
		t.Fatalf("turned on: %+v", view)
	}
	world.pass()
	if codes := world.postedCodes(); len(codes) != 0 {
		t.Fatalf("a failure before the grant went: %v", codes)
	}

	for range 3 {
		world.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	}
	// what is no failure of sidecar's, or is support's own, sends nothing
	world.log.Event(SupportLogCodeSupportTokenFailed, SupportLogFieldPostResult(SupportLogPostResultUnauthorized))
	world.log.Event(SupportLogCodeSupportMessageGivenUp, SupportLogFieldAttempts(9))
	preview, err := world.client.PreviewAutomaticReports(t.Context(), "app.failed")
	if err != nil || len(preview.Reports) != 1 {
		t.Fatalf("the preview: %+v, %v", preview, err)
	}
	world.pass()
	posts := world.service.snapshot()
	if codes := world.postedCodes(); !slices.Equal(codes, []string{"app.failed"}) || posts[0].tier != string(SupportTierAuto) || posts[0].approved != SupportApprovedNone {
		t.Fatalf("posted %v, %+v", codes, posts)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(posts[0].raw, &fields); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"client", "client_ref", "disclosure", "product", "report", "sender", "tier", "v"}) {
		t.Fatalf("the report's members: %v", names)
	}
	if sender := string(fields["sender"]); !regexp.MustCompile(`^\{"agent":"a_[0-9a-f]{32}"\}$`).MatchString(sender) {
		t.Fatalf("the sender: %s", sender)
	}
	body := &SupportReportBody{}
	if err := json.Unmarshal(posts[0].raw, body); err != nil {
		t.Fatal(err)
	}
	if body.Report.Occurrences != "2-9" || body.Report.Severity != "failed" || body.Client.Version != "2026.11.24-1abc" {
		t.Fatalf("the report: %+v, %+v", body.Report, body.Client)
	}
	// the preview showed these bytes, but for the client_ref
	body.ClientRef = ""
	sent, _ := json.Marshal(body)
	shown, _ := json.Marshal(preview.Reports[0])
	if !bytes.Equal(sent, shown) {
		t.Fatalf("shown %s\nsent  %s", shown, sent)
	}

	// the person reads it after, and it took none of their messages' limits
	read, err := world.client.Read(t.Context(), &SupportReadArgs{Entry: "100171"})
	if err != nil || len(read.Messages) != 1 || read.Messages[0].From != SupportSenderAutomatic || !strings.Contains(read.Messages[0].Text, "app.failed") {
		t.Fatalf("the conversation: %+v, %v", read, err)
	}
	drafts := testSupportDraftsOf(world.supportDrafts(), supportDirectionSent)
	if len(drafts) != 1 || !supportAgentRefPattern().MatchString(drafts[0].GetAgentLabel()) || len(drafts[0].GetBodySha256()) != 32 {
		t.Fatalf("the vault's entry: %v", drafts)
	}
	state, err := world.client.loadState()
	if err != nil || len(state.Sends) != 0 || len(state.Waiting) != 0 || len(state.Items) != 1 || len(state.Items[0].Agents) != 0 {
		t.Fatalf("the state: %+v, %v", state, err)
	}
}

// One code goes once a day with what came meanwhile counted, and no more once support closed its item, until ur's
// version changes.
func TestSupportAutomaticReportRepeatsOnceADay(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	world.setAuto(&SupportAutoSetArgs{On: true})
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	world.clock.advance(time.Hour)
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	world.pass()
	if codes := world.postedCodes(); len(codes) != 1 {
		t.Fatalf("within the day: %v", codes)
	}
	world.clock.advance(23 * time.Hour)
	world.pass()
	posts := world.service.snapshot()
	if len(posts) != 2 || !bytes.Contains(posts[1].raw, []byte(`"occurrences":"2-9"`)) {
		t.Fatalf("a day later: %v", world.postedCodes())
	}
	// nothing new: nothing goes
	world.clock.advance(25 * time.Hour)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 2 {
		t.Fatalf("with no new failure: %v", codes)
	}

	world.service.addEvent(&SupportServiceEvent{Entry: "100172", Seq: 2, Type: "status", Status: "fixed", FixedIn: "2026.11.30-1", Final: true, By: "support"})
	world.pass()
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	world.clock.advance(25 * time.Hour)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 2 {
		t.Fatalf("once support closed its item: %v", codes)
	}
	world.client.bundleHost = &SupportLogBundleHost{Version: "2026.12.1-1abc"}
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 3 {
		t.Fatalf("from a new version: %v", codes)
	}
}

// The grant ends at its expiry, as the person turns it off on any device, an agent's as their agents' support goes off;
// what waits then is dropped, and while the vault cannot say, nothing goes.
func TestSupportAutomaticReportsNeedTheGrantAsTheyLeave(t *testing.T) {
	phone, _, configWorld := newTestSupportAutoWorld(t, nil)
	laptop, laptopAuto, _ := newTestSupportAutoWorld(t, configWorld)
	outboxCount := func() int {
		items, err := laptop.client.outboxItems()
		if err != nil {
			t.Fatal(err)
		}
		return len(slices.DeleteFunc(items, func(item *supportOutboxItem) bool { return item.State != supportOutboxPending }))
	}
	phone.setAuto(&SupportAutoSetArgs{On: true, Days: 2})
	laptop.service.failNext = 1
	laptop.log.Event(SupportLogCodeStorageOpenFailed)
	laptop.pass()
	if outboxCount() != 1 {
		t.Fatal("the report the service could not take does not wait")
	}
	laptop.clock.advance(time.Hour)
	laptopAuto.setErr(errors.New("the vault is away"))
	laptop.pass()
	if len(laptop.service.snapshot()) != 0 || outboxCount() != 1 {
		t.Fatalf("with the vault away: %d posted, %d waiting", len(laptop.service.snapshot()), outboxCount())
	}
	laptopAuto.setErr(nil)
	if view := phone.setAuto(&SupportAutoSetArgs{}); view.On {
		t.Fatalf("turned off: %+v", view)
	}
	laptop.pass()
	if len(laptop.service.snapshot()) != 0 || outboxCount() != 0 {
		t.Fatalf("turned off on the phone: %d posted, %d waiting", len(laptop.service.snapshot()), outboxCount())
	}

	// past its end
	phone.clock.advance(time.Hour)
	phone.setAuto(&SupportAutoSetArgs{On: true, Days: 2})
	laptop.clock.advance(48 * time.Hour)
	laptop.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	laptop.pass()
	if len(laptop.service.snapshot()) != 0 {
		t.Fatalf("past the grant's end: %v", laptop.postedCodes())
	}
	if view, err := laptop.client.AutomaticReports(t.Context()); err != nil || view.On {
		t.Fatalf("past the grant's end: %+v, %v", view, err)
	}
	for _, days := range []int{-1, 91} {
		if _, err := phone.client.SetAutomaticReports(t.Context(), &SupportAutoSetArgs{On: true, Days: days}); !errors.Is(err, ErrSupportAutoDays) {
			t.Errorf("%d days: %v", days, err)
		}
	}
	// a grant written longer than the most ends at the most
	if err := changeSupportAutoGrants(t.Context(), configWorld.store, func([]*SupportAutoGrant) []*SupportAutoGrant {
		return []*SupportAutoGrant{{GrantedSeconds: 1000, ExpiresSeconds: 1 << 40}}
	}); err != nil {
		t.Fatal(err)
	}
	if view, err := laptop.client.AutomaticReports(t.Context()); err != nil || view.On {
		t.Fatalf("a grant with no end: %+v, %v", view, err)
	}
}

// An agent's report names the harness that ran it and its version, in the schema's own form and nothing else of its run:
// a name or a version of another form is left out, and the report still goes.
func TestSupportAgentReportNamesItsHarness(t *testing.T) {
	world, auto, _ := newTestSupportAutoWorld(t, nil)
	world.setAuto(&SupportAutoSetArgs{On: true})
	world.log.Event(SupportLogCodeStorageOpenFailed)
	agentId, err := auto.SupportAutoAgent("release-bot")
	if err != nil {
		t.Fatal(err)
	}
	run := &RunFile{RunId: NewId(), Harness: "claude", HarnessVersion: "2.1.334", Worktree: "/work/private", SessionIds: []string{"private session"}}
	if _, err := world.client.Report(t.Context(), &SupportReportArgs{
		Surface: SupportSurfaceCliHarness, Sender: &SupportSender{AgentName: "release-bot", AgentId: &agentId, Where: "ur support report"},
		Code: "storage.open_failed", Run: run,
	}); err != nil {
		t.Fatal(err)
	}
	world.pass()
	named := 0
	for _, post := range world.service.snapshot() {
		body := &SupportReportBody{}
		if err := json.Unmarshal(post.raw, body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(post.raw, []byte("private")) || bytes.Contains(post.raw, []byte(run.RunId.String())) {
			t.Fatalf("a report says more of the run: %s", post.raw)
		}
		if body.Client.Harness == "claude" && body.Client.HarnessVersion == "2.1.334" {
			named += 1
		} else if body.Client.Harness != "" || body.Client.HarnessVersion != "" {
			t.Fatalf("a report names the harness as %+v", body.Client)
		}
	}
	if named != 1 {
		t.Fatalf("%d reports name the harness, want the agent's alone", named)
	}

	for _, other := range []struct {
		run              *RunFile
		harness, version string
	}{
		{},
		{run: &RunFile{Harness: "codex"}, harness: "codex"},
		{run: &RunFile{Harness: "codex", HarnessVersion: "0.80.0 (dana's build)"}, harness: "codex"},
		{run: &RunFile{Harness: "Dana's harness", HarnessVersion: "1.2.3"}},
	} {
		client := world.client.reportClient("2026.11.24-1abc", other.run)
		if client.Harness != other.harness || client.HarnessVersion != other.version || client.Version != "2026.11.24-1abc" {
			t.Errorf("the run %+v is named as %+v", other.run, client)
		}
	}
}

// The automatic reports that wait to be posted.
func (self *testSupportWorld) waitingAutomatic() []string {
	self.t.Helper()
	items, err := self.client.outboxItems()
	if err != nil {
		self.t.Fatal(err)
	}
	codes := []string{}
	for _, item := range items {
		if item.Auto != nil && item.State == supportOutboxPending {
			codes = append(codes, item.Auto.Code)
		}
	}
	return codes
}

// A crash between the outbox and the state, on either side of the post, neither sends a failure twice nor forgets that
// support closed its item.
func TestSupportAutomaticReportGoesOnceAcrossACrash(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	world.setAutoOnly(t)
	world.service.failNext = 1
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	forget := func(change func(state *supportState)) {
		t.Helper()
		// what this process knew goes with it
		world.client.autoRun = supportAutoRun{}
		if err := world.client.changeState(func(state *supportState) error {
			if len(state.AutoReports) != 1 {
				t.Fatalf("the state counts %d reports", len(state.AutoReports))
			}
			change(state)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// it ended once the outbox took the report and before the state counted it
	forget(func(state *supportState) { state.AutoReports = nil })
	world.pass()
	if waiting := world.waitingAutomatic(); !slices.Equal(waiting, []string{"storage.open_failed"}) {
		t.Fatalf("after a crash the outbox holds %v", waiting)
	}
	world.clock.advance(time.Minute)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 1 {
		t.Fatalf("posted %v", codes)
	}
	// and once the outbox kept the service's answer and before the state noted the item
	forget(func(state *supportState) { state.AutoReports[0].Entry = "" })
	world.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 2, Type: "status", Status: "closed", Final: true, By: "support"})
	world.pass()
	world.clock.advance(25 * time.Hour)
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 1 {
		t.Fatalf("once support closed the item: %v", codes)
	}
}

// The person's off holds from the next report on, though the pass that sends them has begun; a grant given again covers
// nothing that waited from before it; and a report no pass could send within the window goes no more.
func TestSupportAutomaticReportsStopWithTheGrant(t *testing.T) {
	phone, _, configWorld := newTestSupportAutoWorld(t, nil)
	laptop, _, _ := newTestSupportAutoWorld(t, configWorld)
	laptop.setAutoOnly(t)
	laptop.service.failNext = 2
	laptop.log.Event(SupportLogCodeStorageOpenFailed)
	laptop.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	laptop.pass()
	if waiting := laptop.waitingAutomatic(); len(waiting) != 2 {
		t.Fatalf("waiting %v", waiting)
	}
	laptop.clock.advance(time.Minute)
	laptop.service.onEntry = func() {
		if _, err := phone.client.SetAutomaticReports(context.Background(), &SupportAutoSetArgs{}); err != nil {
			t.Error(err)
		}
	}
	laptop.pass()
	if codes, waiting := laptop.postedCodes(), laptop.waitingAutomatic(); len(codes) != 1 || len(waiting) != 0 {
		t.Fatalf("turned off as the first went: posted %v, waiting %v", codes, waiting)
	}
	laptop.service.onEntry = nil

	again, _, _ := newTestSupportAutoWorld(t, nil)
	again.setAutoOnly(t)
	again.service.failNext = 1
	again.log.Event(SupportLogCodeStorageOpenFailed)
	again.pass()
	again.setAuto(&SupportAutoSetArgs{})
	again.clock.advance(time.Minute)
	again.setAutoOnly(t)
	again.pass()
	if codes, waiting := again.postedCodes(), again.waitingAutomatic(); len(codes) != 0 || len(waiting) != 0 {
		t.Fatalf("off and on again: posted %v, waiting %v", codes, waiting)
	}

	held, _, _ := newTestSupportAutoWorld(t, nil)
	held.setAutoOnly(t)
	held.service.failNext = 1
	held.log.Event(SupportLogCodeStorageOpenFailed)
	held.pass()
	held.sources.network = &SupportNetworkSettings{Egress: SupportEgressOff, Agents: true}
	held.clock.advance(6 * 24 * time.Hour)
	held.pass()
	if waiting := held.waitingAutomatic(); len(waiting) != 1 {
		t.Fatalf("held by the network within the window: %v", waiting)
	}
	held.sources.network = nil
	held.clock.advance(24 * time.Hour)
	held.pass()
	if codes, waiting := held.postedCodes(), held.waitingAutomatic(); len(codes) != 0 || len(waiting) != 0 {
		t.Fatalf("past the window: posted %v, waiting %v", codes, waiting)
	}
}

// AgentRevoke ends an agent's reach at once: what waits is dropped, a session still open under the ended registration
// is refused, under its own grant and the network's, and the settings show its grant no more.
func TestSupportAutomaticReportsEndWithTheAgentsRegistration(t *testing.T) {
	world, auto, configWorld := newTestSupportAutoWorld(t, nil)
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.setAuto(&SupportAutoSetArgs{On: true, Agent: "release-bot"})
	world.setAuto(&SupportAutoSetArgs{On: true, Agent: "docs-bot"})
	if _, err := world.agentReport("release-bot", "storage.open_failed"); err != nil {
		t.Fatal(err)
	}
	auto.revoke(testSupportReleaseBot)
	world.pass()
	if codes, waiting := world.postedCodes(), world.waitingAutomatic(); len(codes) != 0 || len(waiting) != 0 {
		t.Fatalf("a revoked agent's report: posted %v, waiting %v", codes, waiting)
	}
	if view, err := world.client.AutomaticReports(t.Context()); err != nil || len(view.Agents) != 1 || view.Agents[0].Agent != "docs-bot" {
		t.Fatalf("the settings: %+v, %v", view, err)
	}
	world.clock.advance(25 * time.Hour)
	if _, err := world.agentReport("release-bot", "storage.open_failed"); SupportRefusalOf(err) != SupportRefusalGrantRequired {
		t.Fatalf("under its own grant: %v", err)
	}
	world.setAutoOnly(t)
	if _, err := world.agentReport("release-bot", "storage.open_failed"); SupportRefusalOf(err) != SupportRefusalGrantRequired {
		t.Fatalf("under the network's grant: %v", err)
	}
	if _, err := world.agentReport("docs-bot", "storage.open_failed"); err != nil {
		t.Fatalf("another agent: %v", err)
	}
	// the person's next change takes the ended agent's grant out of their vault
	read, err := configWorld.store.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if grants, err := supportAutoGrantsOf(read); err != nil || len(grants) != 2 || slices.ContainsFunc(grants, func(grant *SupportAutoGrant) bool {
		return grant.AgentId != nil && *grant.AgentId == testSupportReleaseBot
	}) {
		t.Fatalf("the vault's grants: %+v, %v", grants, err)
	}

	// the daemon's own source reads the registration AgentRevoke ended
	sidecar, _, _ := newAgentTestSidecar(t)
	source := &memberSupportAutoSource{sidecar: sidecar}
	agentId, err := sidecar.ResolveAgentId("builder")
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err := source.SupportAutoAgentRevoked(agentId); err != nil || revoked {
		t.Fatalf("a standing registration: %v, %v", revoked, err)
	}
	if err := sidecar.AgentRevoke(agentId); err != nil {
		t.Fatal(err)
	}
	if revoked, err := source.SupportAutoAgentRevoked(agentId); err != nil || !revoked {
		t.Fatalf("an ended registration: %v, %v", revoked, err)
	}
}

// A repeat the service joins to a final item stops the code, though that item stands in another member's conversation
// and no event of it reaches this device.
func TestSupportAutomaticReportStopsAtAFinalAnswer(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	world.setAutoOnly(t)
	world.service.entryAnswer = map[string]any{"id": "100090", "status": "fixed", "fixed_in": "2026.11.30-1", "final": true, "coalesced": true}
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if stubs, err := world.client.List(nil); err != nil || len(stubs) != 1 || !stubs[0].Final || stubs[0].FixedIn != "2026.11.30-1" {
		t.Fatalf("the item: %+v, %v", stubs, err)
	}
	for range 2 {
		world.clock.advance(25 * time.Hour)
		world.log.Event(SupportLogCodeStorageOpenFailed)
		world.pass()
	}
	if codes := world.postedCodes(); len(codes) != 1 {
		t.Fatalf("after the service said the item is final: %v", codes)
	}
}

// While the network's grant stands the preview shows what it would send, no failure from before it.
func TestSupportAutomaticPreviewShowsWhatTheGrantCovers(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	shown := func() []string {
		t.Helper()
		preview, err := world.client.PreviewAutomaticReports(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		codes := []string{}
		for _, report := range preview.Reports {
			codes = append(codes, report.Report.Component+"."+report.Report.Code+" "+report.Report.Occurrences)
		}
		slices.Sort(codes)
		return codes
	}
	if codes := shown(); !slices.Equal(codes, []string{"app.failed 1", "storage.open_failed 1"}) {
		t.Fatalf("while it is off: %v", codes)
	}
	world.clock.advance(time.Minute)
	world.setAutoOnly(t)
	world.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	if codes := shown(); !slices.Equal(codes, []string{"app.failed 1"}) {
		t.Fatalf("under the grant: %v", codes)
	}
}

// An agent's report goes under the network's grant or its own, by its registration, as the network and the person let
// their agents write; its name reaches the person's vault and conversation and never the service.
func TestSupportAgentReportNeedsAGrantThatCoversIt(t *testing.T) {
	world, _, configWorld := newTestSupportAutoWorld(t, nil)
	world.log.Event(SupportLogCodeSupportTokenFailed, SupportLogFieldPostResult(SupportLogPostResultUnauthorized))
	const code = "support.token_failed"
	refused := func(when string, name string, want SupportRefusal) {
		t.Helper()
		if _, err := world.agentReport(name, code); SupportRefusalOf(err) != want {
			t.Fatalf("%s: %v, want %s", when, err, want)
		}
	}
	refused("with no grant", "release-bot", SupportRefusalGrantRequired)
	if _, err := world.client.SetAutomaticReports(t.Context(), &SupportAutoSetArgs{On: true, Agent: "unknown"}); !errors.Is(err, ErrSupportAutoAgent) {
		t.Fatalf("an agent not registered here: %v", err)
	}
	if view := world.setAuto(&SupportAutoSetArgs{On: true, Agent: "release-bot"}); view.On || len(view.Agents) != 1 || view.Agents[0].Agent != "release-bot" {
		t.Fatalf("the agent's own grant: %+v", view)
	}
	refused("another agent under it", "docs-bot", SupportRefusalGrantRequired)
	// it is no grant for sidecar's own failures
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 0 {
		t.Fatalf("sidecar's own under an agent's grant: %v", codes)
	}

	for _, network := range []*SupportNetworkSettings{
		{Egress: SupportEgressPersons, Agents: true}, {Egress: SupportEgressOff, Agents: true}, {Egress: SupportEgressOn}, {Egress: "other", Agents: true},
	} {
		world.sources.network = network
		refused("the network's "+network.Egress, "release-bot", SupportRefusalSupportOff)
	}
	world.sources.network = &SupportNetworkSettings{Egress: SupportEgressAutoOnly, Agents: true}
	world.sources.acknowledged = 1
	refused("an older disclosure", "release-bot", SupportRefusalDisclosureRequired)
	world.sources.acknowledged = 2
	if _, err := world.agentReport("release-bot", "support.disclosure"); SupportRefusalOf(err) != SupportRefusalNotFound {
		t.Fatalf("a code the log does not hold: %v", err)
	}
	result, err := world.agentReport("release-bot", code)
	if err != nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("the agent's report: %+v, %v", result, err)
	}
	refused("again the same day", "release-bot", SupportRefusalRateLimited)
	world.pass()
	posts := world.service.snapshot()
	if len(posts) != 1 || bytes.Contains(posts[0].raw, []byte("release-bot")) || bytes.Contains(posts[0].raw, []byte("ur support report")) ||
		!bytes.Contains(posts[0].raw, []byte(`"agent":"`+world.client.currentSources().Auto.(*testSupportAuto).key.Agent(&testSupportReleaseBot, "release-bot")+`"`)) {
		t.Fatalf("posted %s", posts[0].raw)
	}
	if drafts := testSupportDraftsOf(world.supportDrafts(), supportDirectionSent); len(drafts) != 1 || drafts[0].GetAgentLabel() != "release-bot" {
		t.Fatalf("the vault's entry: %v", drafts)
	}
	if stubs, err := world.client.List(&SupportListArgs{AgentName: "release-bot"}); err != nil || len(stubs) != 1 || !slices.Equal(stubs[0].Senders, []string{"release-bot"}) {
		t.Fatalf("the agent's items: %+v, %v", stubs, err)
	}

	// the person turns their agents' support off: refused, and the agent's own grant is gone with it
	if _, err := changeSupportPersonKey(t.Context(), configWorld.store, supportPersonChangeOf(&SupportPersonKey{})); err != nil {
		t.Fatal(err)
	}
	if err := world.client.SetPersonKey(&SupportPersonKey{}); err != nil {
		t.Fatal(err)
	}
	world.setAutoOnly(t)
	refused("with the person's agents off", "docs-bot", SupportRefusalSupportOff)
	if err := world.client.SetPersonKey(&SupportPersonKey{Agents: true}); err != nil {
		t.Fatal(err)
	}
	if view, err := world.client.AutomaticReports(t.Context()); err != nil || len(view.Agents) != 0 || !view.On {
		t.Fatalf("the agent's grant after its person turned agents off: %+v, %v", view, err)
	}
	// the network's grant covers each agent
	if _, err := world.agentReport("docs-bot", code); err != nil {
		t.Fatalf("under the network's grant: %v", err)
	}
}

// The network's grant turned on.
func (self *testSupportWorld) setAutoOnly(t *testing.T) {
	t.Helper()
	if view := self.setAuto(&SupportAutoSetArgs{On: true}); !view.On {
		t.Fatalf("the network's grant: %+v", view)
	}
}

// Five new codes a day for one sender and the network's bound across them, a repeat beside them; the waiting reports'
// own bound drops the oldest; and three refusals in a row stop a sender until ur starts again.
func TestSupportAutomaticReportLimits(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	world.setAutoOnly(t)
	codes := []SupportLogCode{
		SupportLogCodeStorageOpenFailed, SupportLogCodeStorageDirectorySyncFailed, SupportLogCodeCalendarWriteNotDone, SupportLogCodeConfigForkStopped,
		SupportLogCodeConnectionsRefreshRejected, SupportLogCodeConnectionsRefreshSuspended, SupportLogCodeEnclaveDaemonFailed,
	}
	for _, code := range codes {
		world.log.Event(code)
	}
	world.pass()
	if posted := world.postedCodes(); len(posted) != 5 {
		t.Fatalf("the first day: %v", posted)
	}
	// another sender's repeat of a code counts against no limit; the network's bound is across senders
	world.client.settings.AutoNetworkDayMaxCount = 5
	if _, err := world.agentReport("release-bot", world.postedCodes()[0]); err != nil {
		t.Fatalf("a repeat by another sender: %v", err)
	}
	missing := ""
	for _, code := range codes {
		if !slices.Contains(world.postedCodes(), code.String()) {
			missing = code.String()
		}
	}
	if _, err := world.agentReport("release-bot", missing); SupportRefusalOf(err) != SupportRefusalRateLimited {
		t.Fatalf("a new code past the network's bound: %v", err)
	}
	world.client.settings.AutoNetworkDayMaxCount = 20
	world.clock.advance(24*time.Hour + time.Second)
	world.pass()
	if posted := world.postedCodes(); len(posted) != 8 || !slices.Contains(posted, missing) {
		t.Fatalf("the next day: %v", posted)
	}

	refusing, _, _ := newTestSupportAutoWorld(t, nil)
	refusing.setAutoOnly(t)
	refusing.service.refuseStatus = http.StatusTooManyRequests
	for _, code := range codes[:5] {
		refusing.log.Event(code)
		refusing.pass()
	}
	refusing.clock.advance(25 * time.Hour)
	refusing.pass()
	if refusing.service.refusedCount != 3 {
		t.Fatalf("%d posts were refused, not 3", refusing.service.refusedCount)
	}
	for _, item := range func() []*SupportItemStub {
		stubs, err := refusing.client.List(nil)
		if err != nil {
			t.Fatal(err)
		}
		return stubs
	}() {
		if 0 < len(item.NotSent) {
			t.Fatalf("the person was shown a report as not sent: %+v", item)
		}
	}

	bounded, _, _ := newTestSupportAutoWorld(t, nil)
	bounded.setAutoOnly(t)
	bounded.client.settings.AutoOutboxMaxCount = 2
	bounded.service.failNext = 100
	for _, code := range codes[:4] {
		bounded.log.Event(code)
		bounded.clock.advance(time.Second)
		bounded.pass()
	}
	items, err := bounded.client.outboxItems()
	if err != nil {
		t.Fatal(err)
	}
	waiting := []string{}
	for _, item := range items {
		waiting = append(waiting, item.Auto.Code)
	}
	if !slices.Equal(waiting, []string{codes[2].String(), codes[3].String()}) {
		t.Fatalf("waiting %v", waiting)
	}
}

// The grants beside the harness config's other keys: each change keeps every other byte, a value of another shape lets
// nothing go, only an approval-capable device changes them, and a sidecar with no vault holds and takes none.
func TestSupportAutomaticGrantsInTheHarnessConfig(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	grants := func() []*SupportAutoGrant {
		t.Helper()
		read, err := world.store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		grants, err := supportAutoGrantsOf(read)
		if err != nil {
			t.Fatal(err)
		}
		return grants
	}
	world.vault.put(world.phone, []byte(`{"version":1,"claims":{"default":"auto"},"support":{"agents":true,"agent_logs":false}}`))
	if held := grants(); held != nil {
		t.Fatalf("before any: %v", held)
	}
	agentId := testSupportReleaseBot
	if err := changeSupportAutoGrants(t.Context(), world.store, func(held []*SupportAutoGrant) []*SupportAutoGrant {
		return append(held, &SupportAutoGrant{GrantedSeconds: 10, ExpiresSeconds: 20}, &SupportAutoGrant{AgentId: &agentId, Agent: "release-bot", GrantedSeconds: 10, ExpiresSeconds: 20})
	}); err != nil {
		t.Fatal(err)
	}
	read, err := world.store.Read(t.Context())
	if err != nil || !bytes.Contains(read.Bytes(), []byte(`"claims":{"default":"auto"}`)) || !bytes.Contains(read.Bytes(), []byte(`"support":{"agents":true,"agent_logs":false}`)) {
		t.Fatalf("the config: %s, %v", read.Bytes(), err)
	}
	if held := grants(); len(held) != 2 || held[1].AgentId == nil || *held[1].AgentId != agentId {
		t.Fatalf("the grants: %+v", held)
	}
	// logs off keeps the agents' grants; agents off ends them, and leaves the network's
	if _, err := changeSupportPersonKey(t.Context(), world.store, supportPersonChangeOf(&SupportPersonKey{Agents: true})); err != nil || len(grants()) != 2 {
		t.Fatalf("logs off: %v, %v", grants(), err)
	}
	if _, err := changeSupportPersonKey(t.Context(), world.store, supportPersonChangeOf(&SupportPersonKey{AgentLogs: true})); err != nil {
		t.Fatal(err)
	}
	if held := grants(); len(held) != 1 || held[0].AgentId != nil {
		t.Fatalf("agents off: %+v", held)
	}

	// a switch the person did not name stays as the file has it; where the file's key does not read, only both write it
	off, on := false, true
	if key, err := changeSupportPersonKey(t.Context(), world.store, &SupportPersonChange{AgentLogs: &off}); err != nil || *key != (SupportPersonKey{}) {
		t.Fatalf("logs off with the agents off: %+v, %v", key, err)
	}
	if key, err := changeSupportPersonKey(t.Context(), world.store, &SupportPersonChange{Agents: &on}); err != nil || *key != (SupportPersonKey{Agents: true}) {
		t.Fatalf("agents on with the logs off: %+v, %v", key, err)
	}
	world.vault.put(world.phone, []byte(`{"version":1,"support":"off"}`))
	if key, err := changeSupportPersonKey(t.Context(), world.store, &SupportPersonChange{Agents: &off}); err == nil {
		t.Fatalf("one switch over a key that does not read: %+v", key)
	}
	if key, err := changeSupportPersonKey(t.Context(), world.store, &SupportPersonChange{Agents: &off, AgentLogs: &on}); err != nil || *key != (SupportPersonKey{AgentLogs: true}) {
		t.Fatalf("both switches over a key that does not read: %+v, %v", key, err)
	}

	keep := func(held []*SupportAutoGrant) []*SupportAutoGrant { return held }
	if err := changeSupportAutoGrants(t.Context(), world.storeOf(t, world.readOnly), keep); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Fatalf("a device that cannot approve: %v", err)
	}
	for _, value := range []string{`"on"`, `{"grants":[null]}`, `{"grants":[],"always":true}`, `{"grants":[{"granted":"now"}]}`} {
		world.vault.put(world.phone, []byte(`{"version":1,"support_auto":`+value+`}`))
		read, err := world.store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if held, err := supportAutoGrantsOf(read); err == nil {
			t.Errorf("%s: %+v", value, held)
		}
	}
}

// An agents' enclave's container, whose daemon reads its person's harness config.
type testSupportEnclaveContainer struct {
	HarnessContainer
	config *MemberHarnessConfig
}

// The person's config as it is now.
func (self *testSupportEnclaveContainer) sponsorConfig(ctx context.Context) (*MemberHarnessConfigRead, error) {
	return self.config.Read(ctx)
}

// An agents' enclave reads its person's support key and takes no grant from the same file, so nothing it runs reports
// by itself.
func TestSupportAutomaticGrantsAreNoEnclaves(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version":1,"support":{"agents":true,"agent_logs":false},"support_auto":{"grants":[{"granted":10,"expires":20}]}}`))
	settings := DefaultSidecarSettings()
	settings.Harness.container = &testSupportEnclaveContainer{config: world.store}
	enclave := &Sidecar{settings: settings}
	if key, err := (&memberSupportPersonSource{sidecar: enclave}).SupportPerson(t.Context()); err != nil || key == nil || !key.Agents {
		t.Fatalf("the enclave's read of the support key: %+v, %v", key, err)
	}
	if grants, err := (&memberSupportAutoSource{sidecar: enclave}).SupportAutoGrants(t.Context()); err != nil || len(grants) != 0 {
		t.Fatalf("the enclave took %d grants, %v", len(grants), err)
	}
}

// A sender's reference: QD-2080's form, the same on every device of the network, and another for another network, agent
// or class.
func TestSupportAgentRef(t *testing.T) {
	vectors, networkId, configRepoId, configKey := testAgentRepoLabelWorld(t, 7)
	key, err := NewSupportAgentRefKey(networkId, configRepoId, configKey)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, firstKey := testAgentRepoLabelWorld(t, 1)
	first, err := NewSupportAgentRefKey(networkId, configRepoId, firstKey)
	if err != nil {
		t.Fatal(err)
	}
	agentId := testSupportReleaseBot
	ref := key.Agent(&agentId, "release-bot")
	if !supportAgentRefPattern().MatchString(ref) || ref != first.Agent(&agentId, "renamed") {
		t.Fatalf("%s at generation 7, %s at 1", ref, first.Agent(&agentId, "renamed"))
	}
	other, err := NewSupportAgentRefKey(Id{0x99}, configRepoId, configKey)
	if err != nil {
		t.Fatal(err)
	}
	refs := []string{ref, other.Agent(&agentId, ""), key.Agent(&Id{0x08}, ""), key.Agent(nil, "release-bot"), key.Sidecar(agentId)}
	for i, one := range refs {
		if slices.Contains(refs[i+1:], one) {
			t.Fatalf("two senders share %s", one)
		}
	}
	labelKey, err := NewAgentRepoLabelKey(networkId, configRepoId, configKey)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(labelKey.key, key.key) {
		t.Fatal("the reference's key is the agent repo label's")
	}
	if _, err := NewSupportAgentRefKey(networkId, Id{0x99}, configKey); !errors.Is(err, ErrSupportAgentRefKey) {
		t.Fatalf("another repo's key: %v", err)
	}
	if _, err := newSupportAgentRefKey(networkId, []byte(vectors.KRef)[:31]); !errors.Is(err, ErrSupportAgentRefKey) {
		t.Fatalf("a short K_ref: %v", err)
	}
}

// Another device of the person's shows an automatic report by its code, from no agent, and wakes no agent's inbox.
func TestSupportAutomaticReportOnAnotherDevice(t *testing.T) {
	world, auto, _ := newTestSupportAutoWorld(t, nil)
	updates := []*SupportUpdate{}
	world.client.AddListener(func(update *SupportUpdate) { updates = append(updates, update) })
	world.service.addEvent(&SupportServiceEvent{Entry: "100200", Seq: 1, Type: "submitted", Status: "received", By: "customer",
		Agent: auto.key.Agent(&testSupportReleaseBot, ""), Tier: SupportTierAuto, ClientRef: strings.Repeat("ab", 16),
		Report: &SupportReportFields{Registry: 1, Component: "app", Code: "failed", Severity: "failed", Occurrences: "2-9", FirstSeenDay: "2026-11-24"}})
	world.service.addEvent(&SupportServiceEvent{Entry: "100200", Seq: 2, Type: "note", Status: "in_progress", By: "support", Note: "We see it."})
	world.pass()
	stubs, err := world.client.List(nil)
	if err != nil || len(stubs) != 1 || !slices.Equal(stubs[0].Senders, []string{SupportSenderAutomatic}) {
		t.Fatalf("the list: %+v, %v", stubs, err)
	}
	const said = "enumerated report app.failed (failed): 2-9 occurrences since 2026-11-24"
	if read, err := world.client.Read(t.Context(), &SupportReadArgs{Entry: "100200"}); err != nil || len(read.Messages) != 2 || read.Messages[0].Text != said ||
		read.Messages[0].From != SupportSenderAutomatic {
		t.Fatalf("the report on this device: %+v, %v", read, err)
	}
	if drafts := testSupportDraftsOf(world.supportDrafts(), supportDirectionReceived); len(drafts) != 2 || drafts[0].GetText() != said {
		t.Fatalf("the vault's entries: %v", drafts)
	}
	for _, update := range updates {
		if len(update.Agents) != 0 {
			t.Fatalf("an update names agents: %+v", update)
		}
	}
	if len(updates) != 2 {
		t.Fatalf("%d updates", len(updates))
	}
}
