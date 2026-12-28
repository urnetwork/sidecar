//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

// The calendar tools over MCP (tools_calendar.go; MAILCAL-M13-11), the parts every leg runs: the daemon's catalog
// registers the four at §15.2's tiers with §23.8's arguments, and a link reached through a connection answers
// disclosure_required, naming the id, its summary line and the fix, nothing read, sent or tainted. The fixtures here,
// a network whose calendar core and disclosure check are real and whose gate is a fake, serve
// tools_calendar_testhooks_test.go too, which reaches computetest.FakeCalendarServer through the root's
// sidecar_testhooks seam for an opened link's secret.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The summary line of the fixture's connect:google, a test's words.
const testMcpCalendarGoogleSummary = "Your agents use your Google account through a connection only your own devices hold"

// The member's links (sidecar.CalendarToolLinks): opener makes an opened link with its secret, the sidecar_testhooks
// seam's, nil opening none.
type testMcpCalendarLinks struct {
	stateLock sync.Mutex
	entries   []*sidecar.CalendarLinkEntry
	secrets   map[sidecar.Id][]byte
	opener    func(repoId sidecar.Id, link *sidecar.CalendarLink, secret []byte) *sidecar.CalendarLinkOpened
	opened    int
}

func (self *testMcpCalendarLinks) List(ctx context.Context) ([]*sidecar.CalendarLinkEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.entries), nil
}

func (self *testMcpCalendarLinks) Open(ctx context.Context, repoId sidecar.Id) (*sidecar.CalendarLinkOpened, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.entries {
		if entry.RepoId == repoId && self.opener != nil {
			self.opened += 1
			return self.opener(repoId, entry.Link.Clone(), self.secrets[repoId]), nil
		}
	}
	return nil, sidecar.ErrCalendarLinkNotFound
}

// Keeps link as the member's, with secret.
func (self *testMcpCalendarLinks) add(link *sidecar.CalendarLink, secret string) sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoId := sidecar.NewId()
	if link.Saved == nil {
		link.Saved = &sidecar.CalendarLinkSaved{SidecarId: sidecar.NewId(), AtMs: 1}
	}
	self.entries = append(self.entries, &sidecar.CalendarLinkEntry{RepoId: repoId, Link: link, Version: 1})
	self.secrets[repoId] = []byte(secret)
	return repoId
}

// How many links a call opened.
func (self *testMcpCalendarLinks) openedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.opened
}

// The member's google link, as MAILCAL-M13-12 will read one.
func testMcpCalendarGoogleLink(label string) *sidecar.CalendarLink {
	connectionId := sidecar.NewId()
	return &sidecar.CalendarLink{
		Format:     1,
		Label:      label,
		Form:       sidecar.CalendarLinkFormGoogle,
		Connection: &connectionId,
		Calendar:   &sidecar.CalendarLinkCalendar{Id: "primary", Name: "Work"},
		Salt:       make([]byte, 16),
		Writable:   true,
		TimeZone:   "Europe/Berlin",
		Egress:     sidecar.AclComputeEgressAuto,
	}
}

// §5.4's gate as the calendar tools file through it: each action kept, pending under one id per action until the
// test decides it, then answered with what the real gate answers an approved kind 25 until MAILCAL-M13-07, a refusal
// before the Reserve.
type testMcpCalendarGate struct {
	stateLock sync.Mutex
	actions   []*sidecar.SidecarAction
	// the pending request's id, by the action's canonical bytes
	actionApprovalIds map[string]sidecar.Id
	approved          bool
}

func (self *testMcpCalendarGate) Authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.actions = append(self.actions, action)
	if self.approved {
		return sidecar.ErrApprovalNoLookup
	}
	approvalId, ok := self.actionApprovalIds[string(action.Canonical)]
	if !ok {
		approvalId = sidecar.NewId()
		self.actionApprovalIds[string(action.Canonical)] = approvalId
	}
	return &sidecar.ApprovalPendingError{ApprovalId: approvalId}
}

// The actions filed so far.
func (self *testMcpCalendarGate) filed() []*sidecar.SidecarAction {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.actions)
}

// The distinct requests filed so far.
func (self *testMcpCalendarGate) requestCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.actionApprovalIds)
}

// A tool network whose Sidecar has the calendar core, a disclosure check and the gate.
type testMcpCalendarNetwork struct {
	*fakeMcpToolNetwork
	tools *sidecar.CalendarTools
	check *sidecar.ComputeDisclosureCheck
	gate  *testMcpCalendarGate
}

func (self *testMcpCalendarNetwork) CalendarTools() (*sidecar.CalendarTools, error) {
	return self.tools, nil
}

func (self *testMcpCalendarNetwork) ComputeDisclosureCheck() (*sidecar.ComputeDisclosureCheck, error) {
	if self.check == nil {
		return nil, sidecar.ErrComputeComponentUnavailable
	}
	return self.check, nil
}

func (self *testMcpCalendarNetwork) Authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	return self.gate.Authorize(ctx, action, decision)
}

// The newest verified policy, carrying connect:google at version 2.
type testMcpCalendarDisclosureSource struct{}

func (self *testMcpCalendarDisclosureSource) Newest() *sidecar.ComputePolicy {
	return &sidecar.ComputePolicy{
		Version: 3,
		Disclosures: []*sidecar.ComputePolicyDisclosure{{
			Id:      "connect:google",
			Version: 2,
			Locales: []*sidecar.ComputePolicyDisclosureText{{
				Locale:  "en",
				Summary: testMcpCalendarGoogleSummary,
				Exposed: []string{"Google sees your account and everything your agents read and write there."},
				Private: []string{"Your sign-in happens in your own browser and returns to this device."},
			}},
		}},
	}
}

// The judgments a member's harness config reads at: a member device holding no vault yet, or a tagged sidecar.
type testMcpCalendarAuthority struct {
	member   bool
	memberId sidecar.Id
}

func (self *testMcpCalendarAuthority) Member(sidecarId sidecar.Id) (sidecar.Id, bool) {
	return self.memberId, self.member
}

func (self *testMcpCalendarAuthority) Vault(memberId sidecar.Id) (sidecar.Id, bool) {
	return sidecar.Id{}, false
}

func (self *testMcpCalendarAuthority) ConfigWriter(sidecarId sidecar.Id, memberId sidecar.Id) bool {
	return false
}

func (self *testMcpCalendarAuthority) FormerConfigWriter(sidecarId sidecar.Id, memberId sidecar.Id, authPosition uint64) bool {
	return false
}

func (self *testMcpCalendarAuthority) Removed(sidecarId sidecar.Id) bool {
	return false
}

func (self *testMcpCalendarAuthority) ApprovalCapable(sidecarId sidecar.Id) bool {
	return false
}

func (self *testMcpCalendarAuthority) Browser(sidecarId sidecar.Id) bool {
	return false
}

func (self *testMcpCalendarAuthority) PresenceKey(keyId []byte, sidecarId sidecar.Id, memberId sidecar.Id, at time.Time) *bridge.KeyRow {
	return nil
}

func (self *testMcpCalendarAuthority) NetworkId() sidecar.Id {
	return sidecar.Id{}
}

func (self *testMcpCalendarAuthority) Unconsented(sidecarId sidecar.Id, memberId sidecar.Id) bool {
	return false
}

// The root's disclosure check over the fixture's policy, nothing acknowledged: the person's scope on a member device,
// the network's on a tagged sidecar.
func newTestMcpCalendarDisclosureCheck(t *testing.T, member bool) *sidecar.ComputeDisclosureCheck {
	t.Helper()
	registry, err := sidecar.NewComputeDisclosureRegistry(&sidecar.ComputeDisclosureRegistryArgs{Source: &testMcpCalendarDisclosureSource{}})
	if err != nil {
		t.Fatal(err)
	}
	sidecarId := sidecar.NewId()
	authority := &testMcpCalendarAuthority{member: member, memberId: sidecar.NewId()}
	config, err := sidecar.NewMemberHarnessConfig(&sidecar.MemberHarnessConfigArgs{
		Self:      func() (sidecar.Id, error) { return sidecarId, nil },
		Authority: func() (sidecar.MemberHarnessConfigAuthority, error) { return authority, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	acks, err := sidecar.NewComputeDisclosureAcks(&sidecar.ComputeDisclosureAcksArgs{
		Store:    func() (*sidecar.MemberHarnessConfig, error) { return config, nil },
		Registry: registry,
	})
	if err != nil {
		t.Fatal(err)
	}
	check, err := sidecar.NewComputeDisclosureCheck(&sidecar.ComputeDisclosureCheckArgs{Registry: registry, Acks: acks})
	if err != nil {
		t.Fatal(err)
	}
	return check
}

// The env, the calendar tools registered, its network's core over links and transport, its check over the fixture.
type testMcpCalendarEnv struct {
	*testToolEnv
	links           *testMcpCalendarLinks
	gate            *testMcpCalendarGate
	calendarNetwork *testMcpCalendarNetwork
	policy          *sidecar.ComputeRoutePolicy
}

func newTestMcpCalendarEnv(t *testing.T, transport func() (*sidecar.CalendarTransport, error)) *testMcpCalendarEnv {
	t.Helper()
	env := &testMcpCalendarEnv{
		testToolEnv: newTestToolEnvWith(t, addCalendarTools),
		links:       &testMcpCalendarLinks{secrets: map[sidecar.Id][]byte{}},
		gate:        &testMcpCalendarGate{actionApprovalIds: map[string]sidecar.Id{}},
		policy:      &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto},
	}
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return env.links, nil },
		Transport: transport,
		Policy:    func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return env.policy, nil },
		Clock:     env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.calendarNetwork = &testMcpCalendarNetwork{fakeMcpToolNetwork: env.tools, tools: tools, check: newTestMcpCalendarDisclosureCheck(t, true),
		gate: env.gate}
	env.daemon.hostNetwork(env.networkId, env.calendarNetwork)
	return env
}

// A call of tool at 2025-06-18 on a fresh session of the env's harness.
func (self *testMcpCalendarEnv) call(tool string, arguments map[string]any) *testMcpResponse {
	self.t.Helper()
	return self.callTool(self.conn("2025-06-18"), "2025-06-18", tool, arguments)
}

// No transport: every test that uses it is refused before a link is opened.
func testMcpCalendarNoTransport() (*sidecar.CalendarTransport, error) {
	return nil, errors.New("this test reaches no calendar")
}

// The daemon's catalog holds the four tools at §15.2's tiers, the writes outward with no uses, each with §23.8's
// arguments and the network beside them; and calendar_add's schema takes no key it does not name.
func TestMcpCatalogCalendarRegistered(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	catalog := NewDaemonMcpCatalog(server, nil)
	if err := checkMcpCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	tiers := map[string]McpTier{}
	tools := map[string]*mcpCatalogTool{}
	for _, tool := range catalog.sorted() {
		tiers[tool.tool.Name] = tool.tier
		tools[tool.tool.Name] = tool
	}
	want := map[string]McpTier{
		sidecar.CalendarToolList:   McpTierRead,
		sidecar.CalendarToolAdd:    McpTierOutward,
		sidecar.CalendarToolUpdate: McpTierOutward,
		sidecar.CalendarToolDelete: McpTierOutward,
	}
	for name, tier := range want {
		tool, ok := tools[name]
		if !ok || tiers[name] != tier || tool.multiUse || tool.mayAct {
			t.Fatalf("%s: registered %v, tier %v", name, ok, tiers[name])
		}
	}
	if !slices.Contains(McpOutwardToolNames(), sidecar.CalendarToolAdd) || slices.Contains(McpOutwardToolNames(), sidecar.CalendarToolList) {
		t.Errorf("the ask rules' outward tools: %v", McpOutwardToolNames())
	}
	schemaOf := func(name string) map[string]any {
		encoded, err := json.Marshal(tools[name].tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		schema := map[string]any{}
		if err := json.Unmarshal(encoded, &schema); err != nil {
			t.Fatal(err)
		}
		return schema
	}
	list := schemaOf(sidecar.CalendarToolList)
	properties, _ := list["properties"].(map[string]any)
	for _, key := range []string{"start", "end", "calendar", "query", mcpNetworkArgumentName} {
		if _, ok := properties[key]; !ok {
			t.Errorf("calendar_list takes no %s", key)
		}
	}
	if required, _ := list["required"].([]any); !slices.Contains(required, any("start")) || !slices.Contains(required, any("end")) {
		t.Errorf("calendar_list's required: %v", list["required"])
	}
	add := schemaOf(sidecar.CalendarToolAdd)
	events, _ := add["properties"].(map[string]any)["events"].(map[string]any)
	item, _ := events["items"].(map[string]any)
	itemProperties, _ := item["properties"].(map[string]any)
	for _, key := range []string{"title", "start", "end", "time_zone", "location", "description", "recurrence", "reminders", "attendees", "source"} {
		if _, ok := itemProperties[key]; !ok {
			t.Errorf("calendar_add's event takes no %s", key)
		}
	}
	if required, _ := item["required"].([]any); !slices.Contains(required, any("title")) || !slices.Contains(required, any("start")) {
		t.Errorf("calendar_add's event's required: %v", item["required"])
	}
	for _, name := range []string{sidecar.CalendarToolUpdate, sidecar.CalendarToolDelete} {
		if !strings.Contains(tools[name].tool.Description, "approval_pending") {
			t.Errorf("%s's description says nothing of the approval", name)
		}
	}
}

// A google link at a version of connect:google the person has not acknowledged: calendar_list over every calendar or
// that one, and a write to it, answer disclosure_required naming the id, its summary line and `ur disclosures ack`,
// with --network on a tagged sidecar; nothing is opened, filed or tainted, and no MCP call acknowledges.
func TestMcpCalendarDisclosureRequired(t *testing.T) {
	env := newTestMcpCalendarEnv(t, testMcpCalendarNoTransport)
	env.links.add(testMcpCalendarGoogleLink("work"), "")
	start := env.clock.Now().UTC()
	window := map[string]any{"start": start.Format("2006-01-02T15:04:05Z07:00"), "end": start.AddDate(0, 0, 7).Format("2006-01-02T15:04:05Z07:00")}
	refused := func(response *testMcpResponse, network bool) {
		t.Helper()
		if response.Error == nil || response.Error.Code != McpCodeRefused {
			t.Fatalf("the answer %s %+v", response.Result, response.Error)
		}
		message := response.Error.Message
		if !strings.HasPrefix(message, "disclosure_required: connect:google is not acknowledged") ||
			!strings.Contains(message, testMcpCalendarGoogleSummary) || !strings.Contains(message, "ur disclosures ack connect:google") ||
			strings.Contains(message, "--network") != network || !strings.Contains(message, "Nothing was sent") {
			t.Fatalf("the refusal %q", message)
		}
	}
	refused(env.call(sidecar.CalendarToolList, window), false)
	refused(env.call(sidecar.CalendarToolList, map[string]any{"start": window["start"], "end": window["end"], "calendar": "work"}), false)
	refused(env.call(sidecar.CalendarToolAdd, map[string]any{"calendar": "work",
		"events": []any{map[string]any{"title": "Offsite", "start": "2030-01-02T09:00:00+01:00"}}}), false)

	env.calendarNetwork.check = newTestMcpCalendarDisclosureCheck(t, false)
	refused(env.call(sidecar.CalendarToolDelete, map[string]any{"calendar": "work", "items": []any{map[string]any{"uid": "eeeeeeeeeeeeeeee5555555555555555@uid.calendar.example"}}}), true)

	if env.links.openedCount() != 0 || len(env.gate.filed()) != 0 {
		t.Fatalf("%d links opened, %d actions filed", env.links.openedCount(), len(env.gate.filed()))
	}
	runs, _ := env.network.Runs()
	if runs.Tainted(env.runId) {
		t.Error("a refused call tainted its run")
	}

	// a network that holds no check refuses the link closed
	env.calendarNetwork.check = nil
	response := env.call(sidecar.CalendarToolList, window)
	if response.Error == nil || !strings.HasPrefix(response.Error.Message, "disclosure_required:") {
		t.Fatalf("no check: %s %+v", response.Result, response.Error)
	}
}

// The network's calendar route off refuses all four, nothing read or filed.
func TestMcpCalendarOffByPolicy(t *testing.T) {
	env := newTestMcpCalendarEnv(t, testMcpCalendarNoTransport)
	env.links.add(testMcpCalendarGoogleLink("work"), "")
	env.policy.Enabled = false
	start := env.clock.Now().UTC()
	for tool, arguments := range map[string]map[string]any{
		sidecar.CalendarToolList: {"start": start.Format("2006-01-02T15:04:05Z07:00"), "end": start.AddDate(0, 0, 1).Format("2006-01-02T15:04:05Z07:00")},
		sidecar.CalendarToolAdd:  {"events": []any{map[string]any{"title": "Offsite", "start": "2030-01-02T09:00:00+01:00"}}},
	} {
		response := env.call(tool, arguments)
		if response.Error == nil || !strings.HasPrefix(response.Error.Message, "calendar_off:") {
			t.Errorf("%s: %s %+v", tool, response.Result, response.Error)
		}
	}
	if env.links.openedCount() != 0 || len(env.gate.filed()) != 0 {
		t.Fatalf("%d links opened, %d actions filed", env.links.openedCount(), len(env.gate.filed()))
	}
}
