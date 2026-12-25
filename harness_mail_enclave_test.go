//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func init() {
	registerSupportLogCanaryDriver("mail_enclave", func(t *testing.T, log *SupportLog) {
		testEnclaveMailCalendarCanary(t, log, HarnessToolMailList, SupportLogCodeMailEnclaveAccessRefused)
	})
	registerSupportLogCanaryDriver("calendar_enclave", func(t *testing.T, log *SupportLog) {
		testEnclaveMailCalendarCanary(t, log, CalendarToolList, SupportLogCodeCalendarEnclaveAccessRefused)
	})
}

// Drives private input through the native refusal path and checks that only the field-free event was written.
func testEnclaveMailCalendarCanary(t *testing.T, log *SupportLog, name string, code SupportLogCode) {
	t.Helper()
	hosted := &Sidecar{settings: testDefaultSettings()}
	hosted.settings.SupportLog = log
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: hosted}}
	spec := harnessToolSpecs[name]
	tool, err := spec.New(harness)
	if err != nil {
		t.Fatal(err)
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, &HarnessRunArgs{
		RunId: Id(testSupportLogCanaryIds[0]), AgentId: Id(testSupportLogCanaryIds[1]),
	})
	before, _ := log.Occurrences(code)
	for _, canary := range testSupportLogCanaryStrings {
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileEnclave, ToolName: name,
			ToolCallId: canary, AgentName: canary})
		if _, err := harnessRunToolCall(t.Context(), call, spec, tool, []byte(canary), nil); !errors.Is(err, errHarnessMailCalendarEnclave) {
			t.Fatalf("the canary's tool reached private data: %v", err)
		}
	}
	after, _ := log.Occurrences(code)
	if after-before != len(testSupportLogCanaryStrings) {
		t.Fatalf("wrote %d %s refusals", after-before, name)
	}
}

// The fixture's daemon follows a verified config log with a signed sponsor admission. The feature is enabled in
// the test config only while the CACL-M14-01 authorization work is pending.
func admitTestEnclaveMailCalendar(t *testing.T, hosted *Sidecar) {
	t.Helper()
	net := newTestEnclaveNet(t)
	incarnation := net.incarnation("enclave mail and calendar tools")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(incarnation, net.member, NewId()))
	installTestMailCalendarAuthority(hosted, net.testConfigNet, incarnation)
	hosted.clock = &recordTestClock{at: time.UnixMilli(net.timeMs)}
}

// Binds a test host to a signed admission and its verified config log.
func installTestMailCalendarAuthority(hosted *Sidecar, net *testConfigNet, device testConfigDevice) {
	hosted.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: device.sidecarId}
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
	client.configLog.Store(net.log)
	hosted.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
}

// Installs the crossing fixture until these component tests can use the Harness's actual crossing rule.
func installTestEnclaveMailCalendarCrossing(t *testing.T, crossing ConnectionEnclaveCrossing) {
	t.Helper()
	old := connectionEnclaveCrossing
	connectionEnclaveCrossing = crossing
	t.Cleanup(func() { connectionEnclaveCrossing = old })
}

// The fixture has no approval channel, so a run that has used the container cannot cross back.
func testEnclaveMailCalendarCrossing(ctx context.Context, call *HarnessCall) error {
	if slices.Contains(call.Run().TaintReasons(), connectionContainerTaint) {
		return ErrConnectionPrivateContainer
	}
	return nil
}

// The registered native tools keep the private mark for both the listing and the message they read. The enclave
// Harness's bash, its container wired, then refuses that run before anything starts in the container (§7.8): until
// HARN-M14-06's kind 24 crossing, a run holds the private data or the container, not both.
func TestEnclaveMailReadRefusesContainerTools(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	mail.deposit(testMailIngestMessage("Calendar note", "Synthetic mailbox message."))
	hosted := &Sidecar{log: NewNoopLogger()}
	admitTestEnclaveMailCalendar(t, hosted)
	installTestEnclaveMailCalendarCrossing(t, testEnclaveMailCalendarCrossing)
	registration := newSidecarComputeRegistration(harnessMailComponentName, func(_ *Sidecar) (*HarnessMailTools, error) {
		return mail.tools, nil
	}, nil)
	hosted.compute.Store(newSidecarComputeComponents(hosted, []*sidecarComputeRegistration{registration}))
	t.Cleanup(hosted.closeComputeComponents)

	container := newTestHarnessBashContainer()
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: hosted}, settings: DefaultHarnessSettings(), container: container}
	specs := map[string]*HarnessToolSpec{
		HarnessToolMailList: harnessToolSpecs[HarnessToolMailList],
		HarnessToolMailRead: harnessToolSpecs[HarnessToolMailRead],
		harnessToolBash:     harnessToolSpecs[harnessToolBash],
	}
	registry := newHarnessToolRegistry(harness, specs)
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	callTool := func(name string, arguments string) (*harnessToolCallResult, error) {
		tool, spec, _ := registry.Tool(name, HarnessProfileEnclave)
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileEnclave, ToolName: name, ToolCallId: name})
		return harnessRunToolCall(t.Context(), call, spec, tool, []byte(arguments), nil)
	}

	listed, err := callTool(HarnessToolMailList, "{}")
	if err != nil {
		t.Fatal(err)
	}
	messages := testHarnessMailListed(t, listed.result).Messages
	if len(messages) != 1 {
		t.Fatalf("listed %d messages", len(messages))
	}
	read, err := callTool(HarnessToolMailRead, fmt.Sprintf(`{"id":%q}`, messages[0].Id))
	if err != nil || read == nil || !strings.Contains(read.result.Text, "Synthetic mailbox message.") {
		t.Fatalf("mail read: %v, %v", read, err)
	}
	reopened := reopenTestRunStore(t, instance, clock)
	marks, err := reopened.Marks(run.Id())
	if err != nil || HarnessMarkOf(marks)&HarnessMarkPrivate == 0 {
		t.Fatalf("reopened marks: %v, %v", marks, err)
	}
	if ran, err := callTool(harnessToolBash, `{"command":"ls"}`); ran != nil || !errors.Is(err, errHarnessBashPrivate) {
		t.Fatalf("private run reached the container tool: %v, %v", ran, err)
	}
	if execs, _ := container.started(); len(execs) != 0 || slices.Contains(run.TaintReasons(), harnessContainerTaint) {
		t.Fatalf("the private run reached the container: %d processes, taints %v", len(execs), run.TaintReasons())
	}
}

// A claimed enclave profile cannot substitute for verified host authority.
func TestEnclaveMailRequiresAdmittedSponsor(t *testing.T) {
	hosted := &Sidecar{log: NewNoopLogger()}
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: hosted}}
	spec := harnessToolSpecs[HarnessToolMailList]
	tool, err := spec.New(harness)
	if err != nil {
		t.Fatal(err)
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileEnclave, ToolName: spec.Name})
	if got, err := harnessRunToolCall(t.Context(), call, spec, tool, nil, nil); got != nil ||
		!errors.Is(err, errHarnessMailCalendarEnclave) {
		t.Fatalf("unauthorized enclave call: %v, %v", got, err)
	}
	if marks, err := run.Marks(); marks != 0 || err != nil {
		t.Fatalf("the denied call marked its run: %v, %v", marks, err)
	}
}

// A verified enclave using the default local profile cannot reach either daemon store or change the run's mark.
func TestEnclaveLocalProfileRefusesMailAndCalendar(t *testing.T) {
	hosted := &Sidecar{log: NewNoopLogger()}
	admitTestEnclaveMailCalendar(t, hosted)
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: hosted}}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	opened := 0
	expectRefused := func(want error) {
		t.Helper()
		for _, name := range []string{
			HarnessToolMailList, HarnessToolMailRead, CalendarToolList, CalendarToolAdd, CalendarToolUpdate, CalendarToolDelete,
		} {
			spec := harnessToolSpecs[name]
			tool, err := spec.New(harness)
			if err != nil {
				t.Fatal(err)
			}
			switch tool := tool.(type) {
			case *harnessMailTool:
				tool.tools = func() (*HarnessMailTools, error) {
					opened += 1
					return nil, errHarnessMailUnavailable
				}
			case *calendarHarnessTool:
				tool.core = func() (*CalendarTools, error) {
					opened += 1
					return nil, ErrCalendarToolsOff
				}
			}
			call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileLocal, ToolName: name})
			if got, err := harnessRunToolCall(t.Context(), call, spec, tool, nil, nil); got != nil || !errors.Is(err, want) {
				t.Fatalf("%s on an enclave's local profile: %v, %v, want %v", name, got, err, want)
			}
		}
		if marks, err := run.Marks(); marks != 0 || err != nil || opened != 0 {
			t.Fatalf("denied calls reached %d backends and left marks %v, %v", opened, marks, err)
		}
	}
	expectRefused(errHarnessMailCalendarEnclaveProfile)
	// A lost verified config must not allow the same identity to reach an already bound store.
	follower := hosted.ConfigFollower()
	follower.state.Set(SidecarConfigFollowerRefused)
	expectRefused(errHarnessMailCalendarHostUnavailable)
	follower.state.Set(SidecarConfigFollowerStanding)
	// Logout clears the identity before the generation's stores stop.
	hosted.identity = nil
	expectRefused(errHarnessMailCalendarHostUnavailable)
	call := NewHarnessCall(&HarnessCallArgs{Run: run, ToolName: HarnessToolMailList})
	if err := harnessMailCalendarUse(t.Context(), call, hosted); !errors.Is(err, ErrHarnessToolOutsideProfile) {
		t.Fatalf("native call without a profile: %v", err)
	}
}

// A file search uses mail only where its run may read mail. Asking marks nothing: a match does.
func TestFileFindUsesMailOnlyWithTheRight(t *testing.T) {
	hosted := &Sidecar{log: NewNoopLogger()}
	admitTestEnclaveMailCalendar(t, hosted)
	installTestEnclaveMailCalendarCrossing(t, testEnclaveMailCalendarCrossing)
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, nil)
	of := func(profile HarnessProfile, tools ...string) FileFindMail {
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: profile, ToolName: "find"})
		call.agent = &harnessAgent{spec: &HarnessAgentSpec{Tools: tools}}
		return harnessFindMail(t.Context(), call, hosted)
	}
	for name, one := range map[string]struct {
		got  FileFindMail
		want FileFindMail
	}{
		"every tool":           {got: of(HarnessProfileEnclave), want: FileFindMailRun},
		"with the mail's list": {got: of(HarnessProfileEnclave, "find", HarnessToolMailList), want: FileFindMailRun},
		"without a mail tool":  {got: of(HarnessProfileEnclave, "find"), want: FileFindMailNone},
		"the wrong profile":    {got: of(HarnessProfileLocal), want: FileFindMailNone},
		"no profile":           {got: of(HarnessProfile("")), want: FileFindMailNone},
		"no call":              {got: harnessFindMail(t.Context(), nil, hosted), want: FileFindMailNone},
		"no device to answer":  {got: harnessFindMail(t.Context(), NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileLocal}), nil), want: FileFindMailNone},
	} {
		if one.got != one.want {
			t.Errorf("%s: %d", name, one.got)
		}
	}
	if marks, err := run.Marks(); marks != 0 || err != nil {
		t.Errorf("asking marked the run: %v, %v", marks, err)
	}
	if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if got := of(HarnessProfileEnclave); got != FileFindMailNone {
		t.Errorf("a run that can't take the mark: %d", got)
	}
}
