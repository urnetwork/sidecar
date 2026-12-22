//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A service_call's rates while it waits for the person's private input, over the native loop of human_park_test.go.
package sidecar

import (
	"context"
	"net/url"
	"testing"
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
			if err := component.admitSend(env, call, arguments); err != nil {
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
	component = &ServiceComponent{settings: limits, rates: newServiceRates(limits, world.clock)}
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "write", `{"path":"a"}`}), harnessTextCall("waiting"),
		harnessToolsCall([3]string{"second", "write", `{"path":"a"}`}), harnessTextCall("closed"))
	harnessPromptIdle(t, agent, "perform two synthetic calls")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls := component.rates.runIdCalls[agent.Run().Id()]; len(component.rates.deviceTimes) != 0 || len(component.rates.agentIdTimes) != 0 ||
		calls == nil || calls.calls != 0 {
		t.Fatalf("a call that waits is counted: %d of the device's, %+v of the run's", len(component.rates.deviceTimes), calls)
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
	if calls := component.rates.runIdCalls[agent.Run().Id()]; len(component.rates.deviceTimes) != 1 || calls.calls != 1 {
		t.Fatalf("one call made counts %d of the device's and %d of the run's", len(component.rates.deviceTimes), calls.calls)
	}
}
