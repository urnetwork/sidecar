//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A service_call's rates while it waits for the person's private input, over the native loop of human_park_test.go.
package sidecar

import (
	"context"
	"net/url"
	"testing"
	"time"
)

// A call that waits for the person is one call: it counts when it is made with their answer, so a device allowed one
// call a second makes it in the second it was asked, and the next one is refused.
func TestHumanInputServiceCountsAnAskedCallOnce(t *testing.T) {
	const sample = "synthetic-private-rate-test"
	host := &testHumanWaiting{testHumanHost: testHumanHost{text: sample, use: HumanInputUseRun}, opened: make(chan int64, 1), release: make(chan struct{})}
	var input *HumanInput
	var component *ServiceComponent
	repoId := NewId()
	filled := []string{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			native, _ := HarnessCallFromContext(ctx)
			native.Run().humanInput.Store(input)
			env := &ServiceToolEnv{AgentId: native.AgentId(), RunId: native.Run().Id(), Tainted: func() bool { return false }}
			call := &ServiceCall{RepoId: repoId, Method: "POST", Host: "first.example", Path: "/login", HasBody: true,
				Body: `{"password":"⟦ask:password:Registry⟧"}`, Class: ServiceRuleSend}
			arguments := &serviceCallArguments{env: env, input: input, human: true}
			if _, err := component.admitSend(ctx, env, call, arguments); err != nil {
				return nil, err
			}
			body, values, err := component.humanBody(ctx, call, &url.URL{Scheme: "https", Host: call.Host, Path: call.Path}, arguments)
			if err != nil {
				return nil, err
			}
			defer values.close()
			filled = append(filled, string(body))
			return &HarnessToolResult{Text: "sent", Trust: HarnessToolTrusted}, nil
		}),
	}, nil)
	settings := DefaultHumanInputSettings()
	settings.DeviceId = NewId()
	settings.Host = host
	settings.Clock = world.clock
	created, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	input = created
	limits := DefaultOauthSettings()
	limits.DeviceCallMaxCount = 1
	// a call past the rate is refused at once, not kept waiting for its turn
	limits.DeviceLimit = &DeviceLimitSettings{RoomRetryInterval: time.Second}
	component = &ServiceComponent{settings: limits, clock: world.clock, rates: newServiceRates(limits, world.clock)}
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "write", `{"path":"a"}`}), harnessTextCall("waiting"),
		harnessToolsCall([3]string{"second", "write", `{"path":"a"}`}), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "perform two synthetic calls")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	placeCount := func() int {
		component.rates.device.stateLock.Lock()
		defer component.rates.device.stateLock.Unlock()
		return len(component.rates.device.places)
	}
	if calls := component.rates.runIdCalls[agent.Run().Id()]; placeCount() != 0 || len(component.rates.agentIdTimes) != 0 ||
		calls == nil || calls.calls != 0 {
		t.Fatalf("a call that waits is counted: %d of the device's, %+v of the run's", placeCount(), calls)
	}
	close(host.release)
	events := log.until(t, HarnessEventCallResumed)
	if outcome := events[len(events)-1].ParkedCall().Outcome; outcome != HarnessParkedRan {
		t.Fatalf("the answered call ended %s", outcome)
	}
	log.until(t, HarnessEventAgentSettled)
	if want := `{"password":"` + sample + `"}`; len(filled) != 1 || filled[0] != want {
		t.Fatalf("%d calls were made in a second that allows one", len(filled))
	}
	if calls := component.rates.runIdCalls[agent.Run().Id()]; placeCount() != 1 || calls.calls != 1 {
		t.Fatalf("one call made counts %d of the device's and %d of the run's", placeCount(), calls.calls)
	}
}

// The services ur lists, as a verified policy names them.
type testServiceListed []*ServiceDefinition

// The set as definitions.
func (self testServiceListed) ServiceDefinitions() (*ServiceDefinitions, error) {
	return &ServiceDefinitions{definitions: self}, nil
}

// The dialog says when the host a value would go to can be taken for a listed service's (DESIGN-COMPUTE 37.15), as a
// connection by a definition of the person's own can have, and the person's proof covers it. What a value is held for
// stays the host's own, so a change of the list asks for nothing again.
func TestHumanInputServiceFlagsALookalike(t *testing.T) {
	listed := testServiceListed{{Id: "mail", Hosts: []string{"api.mail-demo.example", "login.mail-demo.example"}}, {Id: "notes", Hosts: []string{"notes.example"}}}
	component := &ServiceComponent{definitions: func() (ServiceDefinitionSource, error) { return listed, nil }}
	for _, step := range []struct {
		host string
		want string
	}{
		{host: "api.mail-demo.example"}, {host: "tenant.mail-demo.example"}, {host: "Notes.example"}, {host: "registry.example"},
		{host: "192.0.2.7"}, {host: "footnotes.example"},
		{host: "api.rnail-dem0.example", want: "mail-demo.example"}, {host: "maildemo.example", want: "mail-demo.example"},
		{host: "n0tes.example", want: "notes.example"}, {host: "notes.example.evil.example", want: "notes.example"},
	} {
		if got := component.humanLookalike(step.host); got != step.want {
			t.Errorf("%s resembles %q, want %q", step.host, got, step.want)
		}
	}

	host := &testHumanHost{text: "fictional value", use: HumanInputUseRun}
	input := newTestHuman(t, host)
	run := NewId()
	defer input.EndRun(run)
	ask := func() {
		t.Helper()
		call := &ServiceCall{RepoId: Id{1}, Method: "POST", Host: "n0tes.example", Path: "/login", HasBody: true, Body: `{"password":"⟦ask:password:Registry⟧"}`, Class: ServiceRuleSend}
		component.settings = DefaultOauthSettings()
		env := &ServiceToolEnv{RunId: run, Tainted: func() bool { return false }}
		_, values, err := component.humanBody(t.Context(), call, &url.URL{Scheme: "https", Host: call.Host, Path: call.Path}, &serviceCallArguments{env: env, input: input, human: true})
		if err != nil {
			t.Fatal(err)
		}
		values.close()
	}
	ask()
	if warning := "This host is not notes.example, which it resembles. Check it carefully."; host.prompt.Destination.Warning != warning {
		t.Fatalf("the dialog warns %q, want %q", host.prompt.Destination.Warning, warning)
	}
	listed[1].Hosts = nil
	if ask(); host.calls != 1 {
		t.Fatalf("the person was asked %d times for a value they kept for the run", host.calls)
	}
}
