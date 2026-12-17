//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The template methods are personal acts even if a process sets ur_confirmed.
package sidecar

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
)

// Tests the real control dispatch, including the confirmed call under a harness.
func TestProgramTemplateDaemonRefusal(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	methods := programTemplateDaemonMethods(func(context.Context, *DaemonCall) bool { return true }, func(*DaemonCall, string) (*ProgramStanding, error) {
		t.Fatal("host reached")
		return nil, nil
	})
	for _, method := range methods {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{DaemonModeMcp, DaemonModeHook, DaemonModeControl} {
			result := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":1,"method":"`+method.Name+`","params":{"template":"guardrails"},"ur_confirmed":true}`)
			if result.Error == nil || mode == DaemonModeControl && !strings.Contains(result.Error.Message, "person_act") {
				t.Fatalf("%s %s %+v", mode, method.Name, result)
			}
		}
	}
}

// Approvers independently reconstruct the exact repository, files, branch and release identity.
func TestProgramTemplateApprovalRender(t *testing.T) {
	for _, update := range []bool{false, true} {
		approval := testStandingApproval()
		approval.Schedule.Name = "Guardrails"
		approval.Schedule.RunnerName = "build1"
		approval.Schedule.Trigger = "weekly mon 06:00"
		approval.Agents = approval.Agents[:1]
		approval.Agents[0].Name = "fixer"
		approval.Tools = []string{"bash", "file_read", "file_write"}
		approval.Scope = ProgramStandingScope{}
		approval.RunBudget.Amount = 1_000_000_000
		approval.MonthBudget.Amount = 10_000_000_000
		approval.Template = &ProgramTemplateApproval{Id: "guardrails", Version: "1.0", Sha256: sha256.Sum256([]byte("release")), PreviewSha256: sha256.Sum256([]byte("preview")), Repository: "acme/service", Prefix: "ur/guardrails/", Files: []string{".golangci.yml", ".ur/guardrails/baseline.json"}, Update: update}
		stored, err := NewProgramScheduleAction(approval, nil)
		if err != nil {
			t.Fatal(err)
		}
		rendered := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
		if !rendered.Whole() || !strings.Contains(rendered.Text(), "acme/service") || !strings.Contains(rendered.Text(), ".golangci.yml") {
			t.Fatalf("incomplete card %s", rendered.Text())
		}
		name := "v5_29_template_install"
		if update {
			name = "v5_29_template_update"
		}
		testApprovalComputeRenderGolden(t, name, rendered.Text())
		approval.Template.Prefix = "main"
		if _, err := NewProgramScheduleAction(approval, nil); err == nil {
			t.Fatal("accepted widened branch")
		}
	}
}
