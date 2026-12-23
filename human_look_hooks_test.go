//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The last look at an attached harness's call (DESIGN-COMPUTE §37.22). Two calls of one run overlap: the person gives the
// second one its value after the first took the values it knew out of its answer, and before the first answers. That
// value is taken out too, and the run counts one value on its way to a log.
package sidecar_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A broker that counts into the tally it answers, the looks of whose calls find value given meanwhile.
func newTestHumanLook(t *testing.T, runId sidecar.Id, typed string, value string) (*sidecar.HumanInput, *sidecar.RunPrivateTally) {
	t.Helper()
	tally := &sidecar.RunPrivateTally{}
	settings := sidecar.DefaultHumanInputSettings()
	settings.DeviceId, settings.Host = sidecar.NewId(), &testServiceHumanHost{supplied: []byte(typed)}
	settings.Count = func(ctx context.Context, counted sidecar.Id, count func(tally *sidecar.RunPrivateTally)) {
		if counted != runId {
			t.Errorf("a call of %s counts in %s", runId, counted)
		}
		count(tally)
	}
	input, err := sidecar.NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name != "human_input.look.before" || key != runId.String() {
			return
		}
		if err := input.EchoForTest(runId, value); err != nil {
			t.Error(err)
		}
	}})
	return input, tally
}

// service_call, whose answer keeps the id the service gave.
func TestHumanInputLooksAtAnAttachedServiceCall(t *testing.T) {
	const later = "synthetic-later-771"
	runId := sidecar.NewId()
	input, tally := newTestHumanLook(t, runId, "synthetic-plum-772", later)
	defer input.EndRun(runId)
	calls := newTestServiceCalls(t, &testServiceCallsArgs{world: &sidecar.ServiceWorldArgsForTest{HumanInput: input}})
	calls.api.handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"id":"`+later+`"}`)
	})
	env := calls.world.Env()
	env.RunId = runId
	result, err := calls.world.Component.Call(testConnectContext(t), env, []byte(`{"connection":"work","method":"POST","path":"/v1.0/me/notes","body":{"title":"⟦ask:text:Note⟧"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if text := result.Text + string(result.Details); strings.Contains(text, later) || !strings.Contains(text, "[REDACTED:") || !strings.Contains(text, "201") {
		t.Fatalf("the attached call answered %s", text)
	}
	if tally.ValuesInLogs != 1 || tally.InputsAnswered != 1 {
		t.Fatalf("the run counts %+v", tally)
	}
}

// ur bash and enclave_exec, whose two streams are one answer.
func TestHumanInputLooksAtAnAttachedCommand(t *testing.T) {
	const later = "synthetic-later-773"
	runId := sidecar.NewId()
	input, tally := newTestHumanLook(t, runId, "synthetic-plum-774", later)
	defer input.EndRun(runId)
	stdout, stderr, err := sidecar.HumanBashForTest(t.Context(), input, runId, "login < ⟦ask:password:Demo⟧", "welcome "+later, "again "+later)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{stdout, stderr} {
		if strings.Contains(text, later) || !strings.Contains(text, "[REDACTED:") {
			t.Fatalf("the attached command answered %q", text)
		}
	}
	if tally.ValuesInLogs != 1 || tally.InputsAnswered != 1 {
		t.Fatalf("the run counts %+v", tally)
	}
}
