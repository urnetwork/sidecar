//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The template methods are personal acts even if a process sets ur_confirmed.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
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

// An install may take the minutes its checks have, past the daemon's bound on a request. A preview may not.
func TestProgramTemplateInstallOutlastsTheRequestBound(t *testing.T) {
	for _, row := range []struct {
		method  string
		expired int
	}{{method: DaemonMethodProgramTemplatePreview, expired: 1}, {method: DaemonMethodProgramTemplateInstall, expired: 0}} {
		clock := newPresenceActTestClock()
		expired, reached := 0, errors.New("the service opened")
		bound := newDaemonRequestBound(clock, 30*time.Second, func() { expired += 1 })
		methods := programTemplateDaemonMethods(func(context.Context, *DaemonCall) bool { return false }, func(*DaemonCall, string) (*ProgramStanding, error) {
			clock.advance(20 * time.Minute)
			return nil, reached
		})
		for _, method := range methods {
			if method.Name != row.method {
				continue
			}
			call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true, Params: []byte(`{"template":"guardrails"}`)}
			if _, err := method.Handler(withDaemonRequestBound(t.Context(), bound), call); !errors.Is(err, reached) {
				t.Fatal(method.Name, err)
			}
		}
		bound.end()
		if expired != row.expired {
			t.Fatalf("%s: the request's bound ran out %d times", row.method, expired)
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
		approval.Tools = []string{"bash", "read", "write"}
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

// An app beside a daemon asks the daemon's device, in a control session, and not from under a harness.
func TestEnclaveProviderDaemonMethod(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	settings := testDefaultSettings()
	underHarness := false
	method := enclaveProviderMethod(func(context.Context, *DaemonCall) bool { return underHarness }, func(call *DaemonCall, network string) (*Sidecar, error) {
		if network != "net" {
			return nil, &DaemonNetworkError{Reason: "unknown"}
		}
		return &Sidecar{settings: settings}, nil
	})
	if err := daemon.RegisterMethod(method); err != nil {
		t.Fatal(err)
	}
	ask := func(mode string, params string) (string, bool) {
		response := dispatchTest(daemon, mode, `{"jsonrpc":"2.0","id":1,"method":"`+DaemonMethodEnclaveProvider+`","params":`+params+`}`)
		if response.Error != nil {
			return response.Error.Message, false
		}
		encoded, err := json.Marshal(response.Result)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded), true
	}
	// a template runs in the person's own agents' enclave (DESIGN-COMPUTE.md Q-TMPL-2), which needs no provider of imports
	if answer, ok := ask(DaemonModeControl, `{"network":"net"}`); !ok || answer != `{"none":true,"templates":true}` {
		t.Fatal("no provider", answer)
	}
	settings.Enclave.Client.Rooms = false
	if answer, ok := ask(DaemonModeControl, `{"network":"net"}`); !ok || answer != `{"none":true}` {
		t.Fatal("no provider, and no enclaves of its own", answer)
	}
	settings.Enclave.Client.Provision = func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) {
		t.Fatal("asking opened the provider")
		return nil, nil, nil
	}
	if answer, ok := ask(DaemonModeControl, `{"network":"net"}`); !ok || answer != `{"none":false,"templates":true}` {
		t.Fatal("a provider", answer)
	}
	for _, refused := range [][2]string{{DaemonModeMcp, `{"network":"net"}`}, {DaemonModeHook, `{"network":"net"}`}, {DaemonModeControl, `{"network":"other"}`}, {DaemonModeControl, `{"network":"net","more":1}`}} {
		if answer, ok := ask(refused[0], refused[1]); ok {
			t.Fatal("answered", refused, answer)
		}
	}
	underHarness = true
	if answer, ok := ask(DaemonModeControl, `{"network":"net"}`); ok || !strings.Contains(answer, "person_act") {
		t.Fatal("answered under a harness", answer)
	}
}
