//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// DESIGN-COMPUTE §46 and INTEGRATION GPLAN-1 through GPLAN-10. Each
// test uses a private machine and recorded, synthetic sign-in responses.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// GPLAN-1. The phone uses a laptop account and one long-lived process.
func TestGooglePlan01PhoneToLaptop(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	if world.installed {
		t.Fatal("installed on a computer")
	}
	task := world.task("make a plan")
	for range 2 {
		result, err := world.machine.Run(t.Context(), world.phone, task)
		if err != nil || result.Input != 7 || result.Output != 3 || !result.ContextPartial || !result.Untrusted || result.Text != "answer [private]" {
			t.Fatal("wrong managed result", err)
		}
	}
	if world.starts != 1 {
		t.Fatal("more than one process")
	}
	if err := world.machine.Disconnect(t.Context(), world.phone); err != nil || world.deleted || world.last != nil {
		t.Fatal("desktop disconnect changed the login or left an offer")
	}
}

// GPLAN-2. A Google task never becomes a completion or login of another
// process. The 21st agent wake is refused without starting a session.
func TestGooglePlan02NoLoginOrGateway(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	if _, err := PlanGatewayWarning(PlanIdGoogle, HarnessModelsCodex); !errors.Is(err, ErrGooglePlanGateway) {
		t.Fatal("gateway")
	}
	if planLoginIdKnown(PlanIdGoogle) {
		t.Fatal("direct login")
	}
	world.grant.Agent = true
	for index := 0; index < 30; index++ {
		_, err := world.machine.Run(t.Context(), world.phone, world.task("one task"))
		if index < 20 && err != nil || index >= 20 && !errors.Is(err, ErrGooglePlanWake) {
			t.Fatalf("wake %d: %v", index, err)
		}
	}
	data, _ := json.Marshal([]any{world.records, world.last})
	for _, secret := range []string{"code-canary", "address-canary", "synthetic-secret", "access_token", "refresh_token"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("value escaped to a vault record")
		}
	}
}

// GPLAN-3. Only a human may answer. A pending request can be stopped
// without returning any other session's answer.
func TestGooglePlan03PermissionOnlyOnce(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	for _, origin := range []SidecarActOrigin{SidecarActConfirmed, SidecarActMcp, SidecarActUnconfirmed} {
		world.answer = origin
		result, err := world.machine.Run(t.Context(), world.phone, world.task("permission"))
		if err != nil || (result.Kind == "end_turn") != (origin == SidecarActConfirmed) {
			t.Fatal("permission result", err)
		}
	}
	world.ask = make(chan struct{})
	world.resume = make(chan struct{})
	task := world.task("permission")
	done := make(chan error, 1)
	go func() { _, err := world.machine.Run(t.Context(), world.phone, task); done <- err }()
	select {
	case <-world.ask:
	case err := <-done:
		t.Fatal("did not wait", err)
	}
	if world.machine.Stop(t.Context(), world.desktop, task.RunId) == nil {
		t.Fatal("another device stopped the run")
	}
	if err := world.machine.Stop(t.Context(), world.phone, task.RunId); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("cancellation became success")
	}
}

// GPLAN-4. Only recorded percentages and resets. No automatic retry.
func TestGooglePlan04LimitStopsAndAsks(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	view, err := world.machine.Offer(t.Context(), world.phone)
	if err != nil || len(view.Limits) != 2 || view.Limits[0].Left != 0.2 || !view.Credits {
		t.Fatal("usage")
	}
	result, err := world.machine.Run(t.Context(), world.phone, world.task("quota"))
	if !errors.Is(err, ErrGooglePlanLimit) || result.Kind != "plan_limit" || world.last.Running != 0 {
		t.Fatal("no terminal limit", err)
	}
}

// GPLAN-5. Setup uses a private container and a new incarnation has no
// usable offer or transferable sign-in. A stopped host never starts itself.
func TestGooglePlan05EnclaveRestart(t *testing.T) {
	world := newTestGoogleWorld(t, true)
	world.connect()
	if !world.installed || !world.last.Enclave {
		t.Fatal("no isolated setup")
	}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("whole task")); err != nil {
		t.Fatal(err)
	}
	if err := world.machine.StopEnclave(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("stopped")); !errors.Is(err, ErrGooglePlanStopped) {
		t.Fatal("enclave restarted itself")
	}
	world.machine.MarkRestarted()
	if _, err := world.machine.Offer(t.Context(), world.phone); !errors.Is(err, ErrGooglePlanRestart) {
		t.Fatal("login survived restart")
	}
	if err := world.machine.SendCode(t.Context(), world.phone, "code-canary"); err == nil {
		t.Fatal("reused login")
	}
	world.connect()
	if err := world.machine.Disconnect(t.Context(), world.phone); err != nil || !world.deleted {
		t.Fatal("container left behind")
	}
}

// GPLAN-6. Every machine operation first authenticates the actual peer.
func TestGooglePlan06OwnerOnly(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	stranger := NewId()
	if _, err := world.machine.Offer(t.Context(), stranger); !errors.Is(err, ErrGooglePlanOwner) {
		t.Fatal("cross-member listing")
	}
	if _, err := world.machine.Run(t.Context(), stranger, world.task("request")); !errors.Is(err, ErrGooglePlanOwner) {
		t.Fatal("cross-member run")
	}
	if err := world.machine.Disconnect(t.Context(), stranger); !errors.Is(err, ErrGooglePlanOwner) {
		t.Fatal("cross-member disconnect")
	}
	if world.starts != 0 {
		t.Fatal("unauthenticated work")
	}
}

// GPLAN-7. Team and personal limits apply independently of machine choice.
func TestGooglePlan07RulesAndExit(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	world.grant.Models = &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: true}}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("tee")); err == nil {
		t.Fatal("TEE only")
	}
	world.grant.Models = nil
	world.grant.Network = &ComputeNetworkModels{Floor: ComputeLabelNone, Providers: []string{"other"}}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("provider")); err == nil {
		t.Fatal("provider")
	}
	world.grant.Network = DefaultComputeNetworkModels()
	world.grant.Network.Egress = AclComputeModelEgressExits
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("exit")); !errors.Is(err, ErrGooglePlanMachineEgress) {
		t.Fatal("changed machine")
	}
	for _, selection := range []ModelEgress{"auto", "auto:US", "exit:laptop"} {
		if !errors.Is(checkModelEgressSyntax(PlanIdGoogle, selection), ErrGooglePlanMachineEgress) {
			t.Fatal(selection)
		}
	}
	if world.starts != 0 {
		t.Fatal("restricted run started")
	}
}

// GPLAN-8. A scheduler's grant proves one exact pick. It cannot answer
// permissions and has no fallback after a limit or sign-out.
func TestGooglePlan08Schedule(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	world.grant.Program, world.grant.Scheduled = true, true
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("import")); !errors.Is(err, ErrGooglePlanPermission) {
		t.Fatal("unsigned model")
	}
	world.grant.PickedModel = "google-gemini-4-carbon-high"
	world.answer = SidecarActMcp
	result, err := world.machine.Run(t.Context(), world.phone, world.task("permission"))
	if err != nil || result.Kind != "cancelled" {
		t.Fatal("standing permission answered")
	}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("quota")); !errors.Is(err, ErrGooglePlanLimit) {
		t.Fatal("schedule retried")
	}
	world.grant.Program, world.grant.Scheduled = false, false
	if err := world.machine.Disconnect(t.Context(), world.phone); err != nil {
		t.Fatal(err)
	}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("signed out")); err == nil {
		t.Fatal("ran signed out")
	}
}

// GPLAN-9. The disclosure precedes every action. It is current, personal
// and machine-independent. Neither a program nor a relay can acknowledge.
func TestGooglePlan09RiskReadFirst(t *testing.T) {
	world := newTestGoogleWorld(t, true)
	world.grant.Disclosure = false
	if _, err := world.machine.Begin(t.Context(), world.phone, true); !errors.Is(err, ErrPlanDisclosureNotPersonal) || world.installed {
		t.Fatal("setup before disclosure")
	}
	world.grant.Disclosure = true
	world.grant.Origin = SidecarActMcp
	if _, err := world.machine.Begin(t.Context(), world.phone, true); !errors.Is(err, ErrGooglePlanOwner) {
		t.Fatal("tool signed in")
	}
	world.grant.Origin = SidecarActConfirmed
	world.connect()
	world.grant.Disclosure = false
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("changed")); !errors.Is(err, ErrPlanDisclosureNotPersonal) {
		t.Fatal("old disclosure")
	}
}

// GPLAN-10. A signed least version and release-specific conformance.
// Read-only fallback is explicit. No failed release can upgrade itself.
func TestGooglePlan10PinnedRelease(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.release.Version = "1.5.2"
	if _, err := world.machine.Begin(t.Context(), world.phone, false); !errors.Is(err, ErrGooglePlanVersion) {
		t.Fatal("old version")
	}
	world.release = GooglePlanRelease{Version: "1.5.24", ReadOnly: true}
	world.connect()
	result, err := world.machine.Run(t.Context(), world.phone, world.task("read"))
	if err != nil || result.Kind != "read_only" || world.starts != 0 {
		t.Fatal("ACP bypassed pin")
	}
	world.grant.Policy.LeastVersion = "1.5.25"
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("after")); !errors.Is(err, ErrGooglePlanVersion) {
		t.Fatal("old release still runnable")
	}
	*world.grant.Policy.On = false
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("off")); !errors.Is(err, ErrPlanOff) {
		t.Fatal("withdrawn policy still runnable")
	}
}

// A typed, non-HTTP signed plan with no credential or external host field.
func TestGooglePlanPolicyAndColdStart(t *testing.T) {
	line := `[{"id":"google","runtime":"agy","on":true,"least_version":"1.5.22","text":"plan:google"}]`
	definitions, err := ParsePlanDefinitions([]byte(line), 1, nil)
	if err != nil || definitions.Get(PlanIdGoogle) == nil || definitions.Get(PlanIdGoogle).AllowsUrl(testGooglePlanSignIn) {
		t.Fatal(err)
	}
	for _, changed := range []string{
		strings.Replace(line, "1.5.22", "01.5.2", 1), strings.Replace(line, "agy", "direct", 1),
		strings.Replace(line, "plan:google", "plan:grok", 1), strings.Replace(line, `"on":true`, `"on":true,"hosts":{"api":"https://api.example"}`, 1),
	} {
		if _, err := ParsePlanDefinitions([]byte(changed), 2, nil); err == nil {
			t.Fatal("unsafe definition")
		}
	}
	if _, err := NewGooglePlanMachine(t.Context(), nil); !errors.Is(err, ErrPlanSigninDark) {
		t.Fatal("release gate opened")
	}
}

// K-131. Two active tasks, the third waits and can be withdrawn.
func TestGooglePlanQueuedTurnWithdrawn(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	world.ask = make(chan struct{}, 2)
	world.resume = make(chan struct{})
	queued := make(chan struct{}, 1)
	world.machine.args.Notify = func(device Id, event *GooglePlanEvent) {
		if event.Kind == "queued" {
			queued <- struct{}{}
		}
	}
	done := make(chan error, 3)
	launch := func(task *GooglePlanTask) {
		go func() { _, err := world.machine.Run(t.Context(), world.phone, task); done <- err }()
	}
	for range 2 {
		launch(world.task("permission"))
		select {
		case <-world.ask:
		case err := <-done:
			t.Fatal("early exit", err)
		}
	}
	third := world.task("waiting")
	launch(third)
	select {
	case <-queued:
	case err := <-done:
		t.Fatal("third turn started", err)
	}
	if err := world.machine.Stop(t.Context(), world.phone, third.RunId); err != nil {
		t.Fatal(err)
	}
	if <-done == nil {
		t.Fatal("queued turn completed")
	}
	close(world.resume)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	world.clock.Advance(11 * time.Minute)
	if world.machine.snapshot().Running != 0 {
		t.Fatal("active process after completion")
	}
}

// Equal display labels and model names still represent independent hosts.
// A non-plan or a malformed machine identity cannot mint a destination.
func TestGooglePlanPickerMachines(t *testing.T) {
	first := NewId()
	second := NewId()
	row := &InferModelsEntry{Kind: InferCatalogKindPlan, Provider: PlanIdGoogle, Name: "google-example-high", ManagedMachineId: first.String(), ManagedHost: "laptop"}
	id, label := row.managedPlanDestination()
	row.ManagedMachineId = second.String()
	id2, label2 := row.managedPlanDestination()
	if id != first.String() || id2 != second.String() || id == id2 || label != "laptop" || label != label2 {
		t.Fatal("lost one of two managed destinations")
	}
	row.ManagedMachineId = "laptop"
	if machine, _ := row.managedPlanDestination(); machine != "" {
		t.Fatal("used a display label as a machine id")
	}
	row.ManagedMachineId = first.String()
	row.Provider = PlanIdGrok
	if machine, _ := row.managedPlanDestination(); machine != "" {
		t.Fatal("converted an inference entry into a managed destination")
	}
}

// Pre-login reads do not start the binary or create a container. A
// stopped and then restarted enclave must ask for a fresh login.
func TestGooglePlanMachineDiscovery(t *testing.T) {
	world := newTestGoogleWorld(t, true)
	world.discovery = GooglePlanDiscovery{CanSetup: true}
	view, err := world.machine.MachineView(t.Context(), world.phone)
	if err != nil || !view.Valid() || view.State != "not_found" || view.Incarnation == "" || !view.SandboxEnabled ||
		!view.CanSetup || world.installed || world.starts != 0 {
		t.Fatalf("unexpected unconnected state %v", err)
	}
	world.discovery = GooglePlanDiscovery{Installed: true, CanSetup: true, Version: "1.5.2"}
	view, err = world.machine.MachineView(t.Context(), world.phone)
	if err != nil || view.State != "too_old" || !view.CanSetup || world.installed {
		t.Fatalf("wrong update state %v", err)
	}
	world.connect()
	view, err = world.machine.MachineView(t.Context(), world.phone)
	if err != nil || view.State != "signed_in" || view.Account != testGoogleAccount().Account || view.CanSetup {
		t.Fatalf("missing active offer %v", err)
	}
	if err := world.machine.StopEnclave(t.Context()); err != nil {
		t.Fatal(err)
	}
	view, err = world.machine.MachineView(t.Context(), world.phone)
	if err != nil || view.State != "stopped" || view.Account != "" {
		t.Fatal("stopped enclave kept its login")
	}
	world.machine.MarkRestarted()
	world.discovery = GooglePlanDiscovery{Installed: true}
	view, err = world.machine.MachineView(t.Context(), world.phone)
	if err != nil || !view.Restarted || view.State != "signed_out" || view.Account != "" {
		t.Fatal("restart did not require a fresh login")
	}
}

// A sandbox change is tied to the machine and authenticated person.
// The next task cannot reuse a process created under the old setting.
func TestGooglePlanSandboxControls(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("first")); err != nil {
		t.Fatal(err)
	}
	if err := world.machine.SetSandbox(t.Context(), NewId(), false); !errors.Is(err, ErrGooglePlanOwner) {
		t.Fatal("accepted a different device")
	}
	world.grant.Agent = true
	if err := world.machine.SetSandbox(t.Context(), world.phone, false); !errors.Is(err, ErrGooglePlanOwner) {
		t.Fatal("an agent changed its sandbox")
	}
	world.grant.Agent = false
	if len(world.sandboxWrites) != 0 {
		t.Fatal("unconfirmed write")
	}
	if err := world.machine.SetSandbox(t.Context(), world.phone, false); err != nil {
		t.Fatal(err)
	}
	view, err := world.machine.MachineView(t.Context(), world.phone)
	if err != nil || view.SandboxEnabled || len(world.sandboxWrites) != 1 || world.sandboxWrites[0] {
		t.Fatal("confirmed machine setting missing")
	}
	if err := world.machine.SetSandbox(t.Context(), world.phone, true); err != nil {
		t.Fatal(err)
	}
	if _, err := world.machine.Run(t.Context(), world.phone, world.task("next")); err != nil || world.starts != 2 {
		t.Fatal("an old process survived the setting change", err)
	}
}

// The machine label and sign-in URL cannot redirect a relay code.
func TestGooglePlanChallengeIdentity(t *testing.T) {
	host := NewId().String()
	page := &GooglePlanChallenge{Host: host, Url: testGooglePlanSignIn, NeedsCode: true}
	if !page.ValidFor(host) || page.ValidFor(NewId().String()) || page.ValidFor("laptop") {
		t.Fatal("unbound challenge")
	}
	page.Url = "https://other.example/redirect"
	if page.ValidFor(host) {
		t.Fatal("unverified provider")
	}
	page.Url = ""
	page.NeedsCode = false
	page.Install = "unexpected shell text"
	if page.ValidFor(host) {
		t.Fatal("unverified install command")
	}
}

// A link that has offers and nothing else.
type testGoogleOffersLink struct {
	GooglePlanLink
	offers []*GooglePlanOffer
}

func (self *testGoogleOffersLink) Offers(ctx context.Context) ([]*GooglePlanOffer, error) {
	return self.offers, nil
}

// GPLAN-1. A person's device whose clock is hours wrong judges an offer by the sequencer's time, as the machine dates it: one
// that answers is in use, and one last heard from an hour ago is not, however the device's clock reads.
func TestGooglePlanOfferGoesByTheSequencersTime(t *testing.T) {
	for _, wrong := range []time.Duration{-30 * time.Hour, -2 * time.Hour, 0, 2 * time.Hour, 30 * time.Hour} {
		device, _, _ := newActTestSidecar(t)
		received := device.clock.Now()
		apiTime := received.Add(-wrong)
		response := &http.Response{Header: http.Header{"Date": {apiTime.UTC().Format(http.TimeFormat)}}}
		device.sidecarApi.keepApiClock(response, received, received)
		link, plans := &testGoogleOffersLink{}, &sidecarPlans{}
		plans.google.Store(&googlePlanRegistration{link: link})
		device.compute.Store(newSidecarComputeComponents(device, []*sidecarComputeRegistration{
			newSidecarComputeRegistration(planComponentName, func(core *Sidecar) (*sidecarPlans, error) { return plans, nil }, nil),
		}))
		for _, heard := range []struct {
			ago   time.Duration
			state ConnectionState
		}{{state: ConnectionStateActive}, {ago: time.Hour, state: ConnectionStateOff}} {
			link.offers = []*GooglePlanOffer{{Session: GooglePlanSession, UpdatedAtMs: apiTime.Add(-heard.ago).UnixMilli()}}
			if views := device.googlePlanViews(t.Context()); len(views) != 1 || views[0].State != heard.state {
				t.Errorf("a device %s wrong, a machine heard %s ago: %d plans %+v, want one, %v", wrong, heard.ago, len(views), views, heard.state)
			}
		}
	}
}

// GPLAN-1. The laptop dates its offer by its own clock, and its phone may be a little behind it. The offer a list shows
// is the one a task may use, so both take the time the same way, and a machine hours off is out of both.
func TestGooglePlanOfferOfAMachineWhoseClockIsAhead(t *testing.T) {
	world := newTestGoogleWorld(t, false)
	world.connect()
	settings, now := DefaultGooglePlanSettings(), world.clock.Now()
	for _, dated := range []struct {
		apart time.Duration
		err   error
	}{
		{},
		{apart: time.Second},
		{apart: settings.GreyAfter - time.Second},
		{apart: settings.GreyAfter, err: ErrGooglePlanMachine},
		{apart: -time.Second},
		{apart: -settings.GreyAfter, err: ErrGooglePlanMachine},
	} {
		offer := *world.last
		offer.UpdatedAtMs = now.Add(dated.apart).UnixMilli()
		if err := offer.eligible(now, "1.5.22", settings); !errors.Is(err, dated.err) || (err == nil) != (dated.err == nil) {
			t.Errorf("an offer dated %s from now: %v, want %v", dated.apart, err, dated.err)
		}
	}
}
