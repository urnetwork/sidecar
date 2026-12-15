//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
)

// connection_request over the world's component, as the Harness registers it.
func (self *ServiceWorldForTest) requestTool() *connectionRequestHarnessTool {
	settings := self.args.Settings
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	schema, err := connectionRequestSchema(settings)
	if err != nil {
		self.t.Fatal(err)
	}
	return &connectionRequestHarnessTool{schema: schema, component: func() (*ServiceComponent, error) { return self.Component, nil }}
}

// The tool the Harness registers as connection_request: its name, description, schema, tier and mode.
func (self *ServiceWorldForTest) RequestTool() HarnessTool {
	return self.requestTool()
}

// One connection_request with args in the world's run, through the Harness's tool-call path and its registration's
// profiles: its cards are the run's agent's events (NextUiEvent), and a person is attached where the world's Ask is set.
func (self *ServiceWorldForTest) Request(ctx context.Context, args string) (*HarnessToolResult, error) {
	registered, ok := harnessToolSpecs[ServiceToolConnectionRequest]
	if !ok {
		self.t.Fatal("connection_request is not registered")
	}
	tool := self.requestTool()
	spec := *registered
	spec.New = func(harness *Harness) (HarnessTool, error) { return tool, nil }
	profile := self.args.Profile
	if profile == "" {
		profile = HarnessProfileLocal
	}
	call := NewHarnessCall(&HarnessCallArgs{
		Run:        self.run,
		AgentName:  "builder",
		Profile:    profile,
		ToolCallId: NewId().String(),
		ToolName:   ServiceToolConnectionRequest,
		Emit:       func(event *HarnessEvent) error { return self.emitter.emit(self.agentId, event) },
		Ask:        self.args.Ask,
		Attached:   func() bool { return self.args.Ask != nil },
	})
	ran, err := harnessRunToolCall(ctx, call, &spec, tool, []byte(args), nil)
	if err != nil {
		return nil, err
	}
	return ran.result, nil
}

// The next ui_request or ui_response the world's run emitted, the run's other events passed over; nil once ctx ends.
func (self *ServiceWorldForTest) NextUiEvent(ctx context.Context) *HarnessEvent {
	for {
		select {
		case event := <-self.emitter.emitted:
			if event.Type == HarnessEventUiRequest || event.Type == HarnessEventUiResponse {
				return event
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// Whether a ui_request or ui_response the run emitted waits untaken by NextUiEvent, without waiting; the run's other
// events waiting are passed over.
func (self *ServiceWorldForTest) UiEventWaiting() bool {
	for {
		select {
		case event := <-self.emitter.emitted:
			if event.Type == HarnessEventUiRequest || event.Type == HarnessEventUiResponse {
				return true
			}
		default:
			return false
		}
	}
}
