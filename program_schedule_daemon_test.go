//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Require person control and an unambiguous network before a daemon schedule operation.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// No record or control socket is needed to check the person boundary,
// strict request fields and network selection of each daemon operation.
func TestProgramScheduleDaemonControl(t *testing.T) {
	id := NewId().String()
	selected := 0
	stop := errors.New("synthetic network selection")
	methods := programScheduleMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramSchedules, error) {
		if network != "synthetic" {
			t.Fatalf("network = %q", network)
		}
		selected++
		return nil, stop
	}, func(context.Context, *DaemonCall) bool { return true })
	params := map[string]string{
		DaemonMethodProgramScheduleReview: `{"network":"synthetic","program":"` + id + `","schedule":{"trigger":"daily 12:00","zone":"UTC"},"own":true}`,
		DaemonMethodProgramSchedule:       `{"network":"synthetic","review":"synthetic-review"}`,
		DaemonMethodProgramUnschedule:     `{"network":"synthetic","program":"` + id + `"}`,
	}
	for _, method := range methods {
		request, ok := params[method.Name]
		if !ok {
			t.Fatal(method.Name)
		}
		delete(params, method.Name)
		call := &DaemonCall{Params: json.RawMessage(request)}
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrProgramPersonAct) {
			t.Fatalf("%s without control = %v", method.Name, err)
		}
		call.Hello = &DaemonHello{Mode: DaemonModeControl}
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrProgramPersonAct) {
			t.Fatalf("%s without confirmation = %v", method.Name, err)
		}
		call.Confirmed = true
		for _, extra := range []string{`,"approval_id":"invented"}`, `,"network":"other"}`, `,"action":{}}`} {
			call.Params = json.RawMessage(request[:len(request)-1] + extra)
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrProgramStandingInvalid) {
				t.Fatalf("%s with extra fields = %v", method.Name, err)
			}
		}
		call.Params = json.RawMessage(request)
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, stop) {
			t.Fatalf("%s failed the person's request = %v", method.Name, err)
		}
	}
	if len(params) != 0 || selected != 3 {
		t.Fatalf("unserved %v, selected %d", params, selected)
	}
}
