//go:build !ios_extension && !sidecar_http

// Kinds 28's and 29's cards for approvers (PROG-M13-12; QD-1675): the body read back under its tool and shown whole,
// every line derived from it again, domains in punycode with the internationalized ones named, each disclosure a
// standing approval acknowledges by id from this device's source, and the meaning from the body, never the requester's
// title; neither kind ever reaches the classifier; and kind 29's Lookup registered with its Sidecar.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Disclosure summary lines by id, as an approver's device renders them from the newest verified policy.
type testDeviceActionDisclosures map[string]string

// The line for id, or an error for an id the policy does not carry.
func (self testDeviceActionDisclosures) ApprovalDisclosureLine(id string) (string, error) {
	line, ok := self[id]
	if !ok {
		return "", errors.New("no such disclosure")
	}
	return line, nil
}

// A standing approval with every part of its scope filled, one agent on a none-labeled provider.
func testStandingApproval() *ProgramStandingApproval {
	return &ProgramStandingApproval{
		Format: programActionFormat,
		Schedule: ProgramStandingSchedule{
			ProgramId:         testConfigId("standing program"),
			ProgramEntryId:    testConfigId("standing version"),
			Name:              "Morning digest",
			ManifestSha256:    ProgramSha256(sha256.Sum256([]byte("standing manifest"))),
			Trigger:           "weekly mon,tue,wed,thu,fri 07:00",
			Zone:              "Europe/Lisbon",
			RunnerSidecarId:   testConfigId("standing runner"),
			RunnerName:        "Laptop",
			CatchUpMinutes:    30,
			PauseLimitMinutes: 1440,
			ScheduleId:        testConfigId("standing schedule"),
		},
		Agents: []*ProgramStandingAgent{
			{Name: "entry", Model: "example/model-a", Label: "A1"},
			{Name: "helper", Model: "other/model-b", Label: "none", DisclosureId: "inference:other", DisclosureVersion: 3},
		},
		Tools: []string{"calendar.write", "fetch", "mail.send"},
		Scope: ProgramStandingScope{
			MailRecipients: []string{"ops@example.com", "team@xn--bcher-kva.example"},
			MailDomains:    []string{"example.org"},
			Calendars: []*ProgramStandingCalendar{{
				Link: testConfigId("standing calendar link"), Target: ProgramSha256(sha256.Sum256([]byte("team calendar"))), Label: "Team",
			}},
			Connections: []*ProgramStandingConnection{{Label: "Tracker", Methods: []string{"GET", "POST"}}},
			FetchHosts:  []string{"status.example.com"},
		},
		RunBudget:   ProgramStandingBudget{Period: approvalComputeBudgetPeriodRun, Amount: 2_000_000_000},
		MonthBudget: ProgramStandingBudget{Period: approvalComputeBudgetPeriodMonth, Amount: 40_000_000_000},
	}
}

// A share of part of a program, with its history, to the team, its link's host internationalized.
func testShareApproval() *ProgramShareApproval {
	return &ProgramShareApproval{
		Format:         programActionFormat,
		ProgramId:      testConfigId("shared program"),
		Name:           "Morning digest",
		ManifestSha256: ProgramSha256(sha256.Sum256([]byte("shared manifest"))),
		Piece:          ProgramSharePieceGoal,
		Goal:           "Summarize the inbox",
		History:        true,
		Description:    "A digest\nof the morning",
		Counts:         []*ProgramShareCount{{Category: "agents", Count: 2}, {Category: "messages", Count: 14}},
		Removed:        3,
		Audience:       ProgramShareAudienceTeam,
		Link:           "https://xn--bcher-kva.example/abcd2345",
		ShareId:        "abcd2345",
		AgentxSha256:   ProgramSha256(sha256.Sum256([]byte("agentx file"))),
	}
}

// The request filing stored, as an approver's device parses it: the person's own act, with no run or agent.
func testDeviceActionRequest(t *testing.T, stored *StoredCanonicalAction) *StoredApprovalRequest {
	t.Helper()
	approvalId := Id(bytes.Repeat([]byte{0x29}, recordIdByteCount))
	actionId := ApprovalActionId(approvalId, stored.Bytes)
	payloadSha256 := ApprovalPayloadSha256(stored.Bytes)
	summary := "Schedule program Morning digest"
	if uint32(SidecarActionThreadsFinish) <= stored.Action.GetKind() {
		summary = stored.Action.GetDeviceAction().GetTitle()
	}
	request, err := ParseStoredApprovalRequest(testRecordStored(t, &protocol.ApprovalRequest{
		ApprovalId:         approvalId[:],
		ActionId:           actionId[:],
		CanonicalAction:    stored.Bytes,
		PayloadSha256:      payloadSha256[:],
		Summary:            summary,
		Risk:               uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
		RequesterSidecarId: bytes.Repeat([]byte{0x55}, recordIdByteCount),
		Approvers:          [][]byte{bytes.Repeat([]byte{0x66}, recordIdByteCount)},
		NotAfterMillis:     1762387200000,
		Version:            1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// The render's fields by name.
func testDeviceActionFields(render *ApprovalRender) map[string]string {
	fields := map[string]string{}
	for _, field := range render.Fields {
		fields[field.Name] = field.Value
	}
	return fields
}

// action as stored, refusing to fail.
func testDeviceActionStored(t *testing.T, action *protocol.CanonicalAction) *StoredCanonicalAction {
	t.Helper()
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func TestStandingApprovalRendersScopeWhole(t *testing.T) {
	approval := testStandingApproval()
	stored, err := NewProgramScheduleAction(approval, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := testDeviceActionRequest(t, stored)
	disclosures := testDeviceActionDisclosures{"inference:other": "Other runs the model outside any enclave‮"}
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Disclosures: disclosures})
	if render.Unshown || len(render.Compute.Withheld) != 0 {
		t.Fatalf("the standing approval's card was withheld: %v", approvalNoteTexts(render.Compute.Withheld))
	}
	fields := testDeviceActionFields(render)
	wantLines := []string{
		"Program Morning digest (" + approval.Schedule.ProgramId.String() + ") at version " + approval.Schedule.ProgramEntryId.String() +
			", manifest SHA-256 " + approval.Schedule.ManifestSha256.String(),
		"Runs weekly mon,tue,wed,thu,fri 07:00 in time zone Europe/Lisbon, schedule " + approval.Schedule.ScheduleId.String(),
		"Runner Laptop (" + approval.Schedule.RunnerSidecarId.String() + ")",
		"Catch-up window 30 minutes, pause limit 1440 minutes",
		"Agent entry: model example/model-a, label A1",
		"Agent helper: model other/model-b, label none, acknowledging disclosure inference:other version 3 for these runs alone",
		"Tools: calendar.write, fetch, mail.send",
		"Mail to: ops@example.com, team@xn--bcher-kva.example",
		"Mail to any address at: example.org",
		"Calendars: Team (link " + approval.Scope.Calendars[0].Link.String() + ", calendar " + approval.Scope.Calendars[0].Target.String() + ")",
		"Connections: Tracker (GET POST)",
		"Fetch from hosts: status.example.com",
		"Budget $2.00 a run and $40.00 a month",
	}
	if lines := approval.Lines(); !slices.Equal(lines, wantLines) {
		t.Fatalf("the lines %q", lines)
	}
	for i, line := range wantLines {
		if got := fields[testDeviceActionLineField(i)]; got != line {
			t.Errorf("line %d shown as %q, want %q", i, got, line)
		}
	}
	if got := fields["disclosure[0]"]; got != "inference:other version 3: Other runs the model outside any enclave\\u{202E}" {
		t.Errorf("the disclosure field %q", got)
	}
	if !slices.Contains(approvalNoteTexts(render.Compute.Flags), "a mail recipient's domain xn--bcher-kva.example is an internationalized name, shown in punycode") {
		t.Errorf("the internationalized domain was not named: %q", approvalNoteTexts(render.Compute.Flags))
	}
	wantMeaning := "Give program Morning digest standing approval: it runs weekly mon,tue,wed,thu,fri 07:00 in time zone Europe/Lisbon on Laptop" +
		" with no one asked, its agents held to the tools, outward scope and budgets below, until the program changes"
	if render.Meaning != wantMeaning {
		t.Errorf("the meaning %q", render.Meaning)
	}
	// the body itself, whole, as its own section
	body := stored.Action.GetDeviceAction().GetBody()
	if len(render.Compute.Sections) != 1 || strings.Join(render.Compute.Sections[0].Lines, "\n") != string(body) {
		t.Errorf("the body's section %+v", render.Compute.Sections)
	}

	// a disclosure this device cannot render, or no source at all, takes no approval
	for _, source := range []ApprovalComputeDisclosureLines{nil, testDeviceActionDisclosures{}} {
		withheld := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Disclosures: source})
		if !withheld.Unshown || len(withheld.Compute.Withheld) == 0 {
			t.Errorf("a card whose disclosure did not render took approval: %v", approvalNoteTexts(withheld.Compute.Withheld))
		}
	}
}

// The field name of the device action's line i.
func testDeviceActionLineField(i int) string {
	return fmt.Sprintf("device_action.lines[%d]", i)
}

// A card whose lines are not its body's, or whose body is not one this device reads, takes no approval: the
// requester's lines and a body in another form never stand in for what the body holds.
func TestDeviceActionCardWithholdsWhatItsBodyDoesNotHold(t *testing.T) {
	approval := testStandingApproval()
	body, err := approval.Body(nil)
	if err != nil {
		t.Fatal(err)
	}
	disclosures := testDeviceActionDisclosures{"inference:other": "Other runs the model outside any enclave"}
	render := func(lines []string, body []byte) *ApprovalRender {
		digest := sha256.Sum256(body)
		stored := testDeviceActionStored(t, &protocol.CanonicalAction{
			Kind:    uint32(SidecarActionProgramSchedule),
			Version: canonicalActionVersionCompute,
			DeviceAction: &protocol.DeviceActionFields{
				Tool: ProgramScheduleTool, Target: approval.Schedule.ProgramId.String(), Title: "Schedule program Morning digest",
				Lines: lines, Body: body, BodySha256: digest[:],
			},
		})
		return RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored), Disclosures: disclosures})
	}
	if shown := render(approval.Lines(), body); shown.Unshown {
		t.Fatalf("the card as built was withheld: %v", approvalNoteTexts(shown.Compute.Withheld))
	}
	// Even matching lines and a matching digest cannot make a malformed schedule approvable.
	for _, fields := range [][2]string{{"every 25h", "UTC"}, {"daily 07:00", "america/new_york"}} {
		invalid := *approval
		invalid.Schedule.Trigger, invalid.Schedule.Zone = fields[0], fields[1]
		if _, err := NewProgramScheduleAction(&invalid, nil); !errors.Is(err, ErrProgramTriggerInvalid) {
			t.Fatalf("built an invalid trigger: %v", err)
		}
		raw, err := programActionCanonical(invalid.normalized())
		if err != nil {
			t.Fatal(err)
		}
		if shown := render(invalid.Lines(), raw); !shown.Unshown ||
			!slices.Contains(approvalNoteTexts(shown.Compute.Withheld), "its body is not a standing approval this device reads") {
			t.Errorf("an invalid trigger or zone took approval: %v", approvalNoteTexts(shown.Compute.Withheld))
		}
	}
	lines := approval.Lines()
	lines[len(lines)-1] = "Budget $0.01 a run and $0.10 a month"
	if shown := render(lines, body); !shown.Unshown || !slices.Contains(approvalNoteTexts(shown.Compute.Withheld), "its lines differ from what its body holds") {
		t.Errorf("lines its body does not hold took approval: %v", approvalNoteTexts(shown.Compute.Withheld))
	}
	if shown := render(approval.Lines(), append(bytes.Clone(body), ' ')); !shown.Unshown ||
		!slices.Contains(approvalNoteTexts(shown.Compute.Withheld), "its body is not a standing approval this device reads") {
		t.Errorf("a body not in its canonical form took approval: %v", approvalNoteTexts(shown.Compute.Withheld))
	}
	unknown := bytes.Replace(body, []byte(`{"agents"`), []byte(`{"after":1,"agents"`), 1)
	if bytes.Equal(unknown, body) {
		t.Fatal("the body does not open with its agents")
	}
	if shown := render(approval.Lines(), unknown); !shown.Unshown {
		t.Error("a body with a member no standing approval has took approval")
	}
	// another tool on kind 29 is the generic card alone, its meaning the daemon's words for the kind
	digest := sha256.Sum256([]byte("exact"))
	generic := testDeviceActionStored(t, &protocol.CanonicalAction{
		Kind: uint32(SidecarActionProgramSchedule), Version: canonicalActionVersionCompute,
		DeviceAction: &protocol.DeviceActionFields{Tool: "program", Target: "x", Title: "Run it now", Body: []byte("exact"), BodySha256: digest[:]},
	})
	if shown := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, generic)}); shown.Meaning != "Give a program schedule standing approval" {
		t.Errorf("another tool's meaning %q", shown.Meaning)
	}
}

func TestKind28CardShowsCountsAndRemoved(t *testing.T) {
	share := testShareApproval()
	stored, err := NewProgramShareAction(share, nil)
	if err != nil {
		t.Fatal(err)
	}
	device := stored.Action.GetDeviceAction()
	if SidecarActionKind(stored.Action.GetKind()) != SidecarActionProgramShare || device.GetTool() != ProgramShareTool ||
		device.GetTarget() != share.ProgramId.String() || device.GetTitle() != "Share program Morning digest" {
		t.Fatalf("the action %v", stored.Action)
	}
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
	if render.Unshown || len(render.Compute.Withheld) != 0 {
		t.Fatalf("the share's card was withheld: %v", approvalNoteTexts(render.Compute.Withheld))
	}
	wantLines := []string{
		"Program Morning digest (" + share.ProgramId.String() + "), manifest SHA-256 " + share.ManifestSha256.String(),
		"Shares the part of the program for the goal: Summarize the inbox",
		"With the program's history",
		"Description: A digest\nof the morning",
		"Holds: agents 2, messages 14",
		"Shown as [removed]: 3",
		"Anyone with the link sees the name, the description, the number of agents, when it was shared and the network's name",
		"Only the network's members, signed in, see the graph and the file",
		"Link: https://xn--bcher-kva.example/abcd2345",
		"File SHA-256: " + share.AgentxSha256.String(),
	}
	if !slices.Equal(device.GetLines(), wantLines) {
		t.Fatalf("the lines %q", device.GetLines())
	}
	fields := testDeviceActionFields(render)
	for i, line := range wantLines {
		want := strings.ReplaceAll(line, "\n", "\\u{000A}")
		if got := fields[testDeviceActionLineField(i)]; got != want {
			t.Errorf("line %d shown as %q, want %q", i, got, want)
		}
	}
	if !slices.Contains(approvalNoteTexts(render.Compute.Flags), "the link's host xn--bcher-kva.example is an internationalized name, shown in punycode") {
		t.Errorf("the link's internationalized host was not named: %q", approvalNoteTexts(render.Compute.Flags))
	}
	if want := "Share a part of program Morning digest with the network's members, with its history, frozen as it is now, at https://xn--bcher-kva.example/abcd2345"; render.Meaning != want {
		t.Errorf("the meaning %q", render.Meaning)
	}
	// the whole program, without its history, to anyone signed in
	whole := testShareApproval()
	whole.Piece = ProgramSharePieceWhole
	whole.Goal = ""
	whole.History = false
	whole.Audience = ProgramShareAudienceAnyone
	whole.Counts = nil
	whole.Removed = 0
	stored, err = NewProgramShareAction(whole, nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := stored.Action.GetDeviceAction().GetLines()
	for _, want := range []string{"Shares the whole program", "Without the program's history", "Holds: none", "Shown as [removed]: 0",
		"Anyone with the link sees the name, the description, the number of agents, when it was shared and the network's name",
		"Anyone signed in with a URnetwork account, in any network, sees the graph and the file",
		"They read the program's name, description, id, source and the date it was made, each agent's name, role, model, tools, budget and " +
			"full instructions, the first prompt, what its inputs ask, its time limits and the steps of its plan",
		"The file is shared as written. Names, addresses, folder names and notes in it are not removed"} {
		if !slices.Contains(lines, want) {
			t.Errorf("the whole share's lines lack %q: %q", want, lines)
		}
	}
	if slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "history too") }) {
		t.Errorf("a share without its history says that strangers read it: %q", lines)
	}
	// the history has a line of its own, with how many sessions and files another network's account reads
	whole.History = true
	whole.Counts = []*ProgramShareCount{{Category: "agents", Count: 2}, {Category: "files", Count: 1}, {Category: "sessions", Count: 12}}
	if stored, err = NewProgramShareAction(whole, nil); err != nil {
		t.Fatal(err)
	}
	if lines := stored.Action.GetDeviceAction().GetLines(); !slices.Contains(lines, "They read its history too: 12 sessions and 1 file") {
		t.Errorf("the history has no line of its own: %q", lines)
	}
	if len(share.StrangerLines()) != 0 {
		t.Errorf("a share with the members says what strangers read: %q", share.StrangerLines())
	}
	// a share the body's rules refuse is never built
	for _, broken := range []func(share *ProgramShareApproval){
		func(share *ProgramShareApproval) { share.Link = "http://xn--bcher-kva.example/abcd2345" },
		func(share *ProgramShareApproval) { share.Link = "https://xn--bcher-kva.example/abcd2345?x=1" },
		func(share *ProgramShareApproval) {
			share.ShareId = "ABCD2345"
			share.Link = "https://xn--bcher-kva.example/ABCD2345"
		},
		func(share *ProgramShareApproval) { share.Goal = "" },
		func(share *ProgramShareApproval) {
			share.Counts = []*ProgramShareCount{{Category: "messages", Count: 1}, {Category: "agents", Count: 1}}
		},
		func(share *ProgramShareApproval) { share.Audience = 3 },
	} {
		refused := testShareApproval()
		broken(refused)
		if _, err := NewProgramShareAction(refused, nil); !errors.Is(err, ErrProgramActionInvalid) {
			t.Errorf("a broken share was built: %v", err)
		}
	}
}

func TestKinds28And29NeverClassifier(t *testing.T) {
	for _, kind := range []SidecarActionKind{SidecarActionProgramShare, SidecarActionProgramSchedule} {
		if approvalAutoKind(kind) || slices.Contains(aclComputeApprovalKindsAll, kind) {
			t.Errorf("kind %d is one the classifier decides", kind)
		}
		if ApprovalAutoAllowed(&ComputePolicyView{}, &AclLocalPolicy{}, kind, nil) {
			t.Errorf("kind %d allowed an automatic decision", kind)
		}
		// the classifier's input, the action's auto fields, cannot even be carried
		action := testDeviceAction(kind, []byte("exact"))
		action.Auto = &protocol.AutoFields{Basis: approvalComputeAutoBasisTaint}
		if _, err := NewCanonicalAction(action); err == nil {
			t.Errorf("kind %d carried auto fields", kind)
		}
	}
	schedule, err := NewProgramScheduleAction(testStandingApproval(), nil)
	if err != nil {
		t.Fatal(err)
	}
	share, err := NewProgramShareAction(testShareApproval(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, stored := range []*StoredCanonicalAction{schedule, share} {
		if approvalAsksAuto(stored, true) {
			t.Errorf("kind %d asks the classifier in a tainted run", stored.Action.GetKind())
		}
		// a channel-4 decision never spends on either kind
		decision := &StoredApprovalDecision{Decision: &protocol.ApprovalDecision{
			Version: approvalDecisionVersionAuto, Auto: true, AutoVerdict: &protocol.AutoVerdict{},
		}}
		if refusal := spendAutoRules(decision, stored); refusal == nil || refusal.Code != SpendRefusalAuto {
			t.Errorf("kind %d took a channel-4 decision: %v", stored.Action.GetKind(), refusal)
		}
	}
}

// The component registers on the compute legs, registers kind 29's Lookup with its Sidecar as it constructs and
// removes it as it closes, and a Sidecar that has not started answers none, never a nil one.
func TestProgramStandingLookupRegistered(t *testing.T) {
	var registration *sidecarComputeRegistration
	for _, registered := range sidecarComputeRegistrations {
		if registered.name == programStandingComponentName {
			registration = registered
		}
	}
	if registration == nil {
		t.Fatal("the standing approvals' component is not registered")
	}
	if standing, err := (&Sidecar{}).ProgramStanding(); standing != nil || !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Errorf("a Sidecar not started gave %v, %v", standing, err)
	}
	sidecar, _, _ := newIdentityTestSidecar(t)
	if sidecar.effectLookup(SidecarActionProgramSchedule) != nil {
		t.Fatal("a lookup before the component constructed")
	}
	component, err := registration.construct(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	if sidecar.effectLookup(SidecarActionProgramSchedule) == nil {
		t.Fatal("kind 29's Lookup was not registered")
	}
	registration.close(component)
	if sidecar.effectLookup(SidecarActionProgramSchedule) != nil {
		t.Error("kind 29's Lookup outlived its component")
	}
}
