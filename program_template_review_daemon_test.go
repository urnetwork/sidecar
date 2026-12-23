//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Dispatches the real methods without opening any personal record.
package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// A confirmed hook, MCP or harness request and a mixed shape stop before
// opening the member's programs. A plain read needs no confirmation.
func TestProgramTemplateReviewDispatch(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	blocked := true
	opens := 0
	methods := programTemplateReviewMethods(func(context.Context, *DaemonCall) bool { return blocked }, func(call *DaemonCall, network string) (*ProgramStanding, error) {
		if network != "acme" {
			t.Fatal("changed network")
		}
		opens++
		return nil, ErrProgramTemplateUnavailable
	})
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		submit := func(mode string, request ProgramTemplateReviewParams, confirmed bool) string {
			params, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			flag := "false"
			if confirmed {
				flag = "true"
			}
			result := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":1,"method":"`+method.Name+`","params":`+string(params)+`,"ur_confirmed":`+flag+`}`)
			if result.Error == nil {
				t.Fatal("accepted private request")
			}
			return result.Error.Message
		}
		program, entry, finding := NewId(), NewId(), NewId()
		request := ProgramTemplateReviewParams{Network: "acme", ProgramId: &program}
		change := &ProgramTemplateCheckRequest{ProgramId: program, EntryId: entry, Rule: "Go/lint"}
		edit := method.Name == DaemonMethodProgramTemplateFinding || method.Name == DaemonMethodProgramTemplateResume
		if edit {
			request.ProgramId = nil
			request.Change = change
			if method.Name == DaemonMethodProgramTemplateFinding {
				change.FindingId = &finding
			}
		}
		blocked = true
		before := opens
		for _, mode := range []string{DaemonModeMcp, DaemonModeHook, DaemonModeControl} {
			message := submit(mode, request, true)
			if mode == DaemonModeControl && !strings.Contains(message, "person_act") {
				t.Fatal("missing personal control guard", message)
			}
		}
		blocked = false
		mixed := request
		mixed.ProgramId = &program
		mixed.Change = change
		submit(DaemonModeControl, mixed, true)
		if edit {
			submit(DaemonModeControl, request, false)
		}
		if opens != before {
			t.Fatal("member opened before authority")
		}
		submit(DaemonModeControl, request, edit)
		if opens != before+1 {
			t.Fatal("personal request missed member")
		}
		// only a report is asked for by its rule
		named, reads := request, before+1
		named.Rule = "AGENTS.md#Testing"
		if method.Name == DaemonMethodProgramTemplateReport {
			reads++
		}
		if submit(DaemonModeControl, named, edit); opens != reads {
			t.Fatalf("%s with a rule opened the member %d times", method.Name, opens-before)
		}
		named.Rule = "AGENTS.md\nTesting"
		if submit(DaemonModeControl, named, edit); opens != reads {
			t.Fatal("a rule of two lines opened the member")
		}
	}
}
