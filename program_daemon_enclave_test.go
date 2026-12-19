//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Refuse stale or ambiguous program.run control at both ends of an
// attended launch, using a synthetic management backend only.
package sidecar

import (
	"context"
	"encoding/json"
	"testing"
)

// A peer PID and a confirmation are independent requirements. Neither
// can replace the current ancestry check or survive the connection.
func TestProgramEnclaveControlWitness(t *testing.T) {
	id := NewId()
	session := make(chan struct{})
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 71}, Confirmed: true, SessionDone: session}
	call.Params = json.RawMessage(`{"program":"` + id.String() + `","enclave":"build-box","inputs":{"goal":"review"}}`)
	var underHarness bool
	var asked []*ProgramRunArgs
	methods := NewDaemonProgramMethods(&DaemonProgramArgs{
		List:            func(context.Context, *DaemonCall, string) (*ProgramList, error) { return nil, ErrProgramInvalid },
		HarnessAncestor: func(context.Context, *DaemonCall) bool { return underHarness },
		Run: func(ctx context.Context, got *DaemonCall, network string, args *ProgramRunArgs) (*ProgramRunResult, error) {
			asked = append(asked, args)
			if got != call || args.Program != id || args.Enclave != "build-box" || args.Inputs["goal"] != "review" ||
				args.enclaveCaller == nil || !args.enclaveAuthorized(ctx) {
				return nil, ErrProgramInvalid
			}
			return &ProgramRunResult{Program: id, Run: NewId(), Agent: NewId()}, nil
		},
	})
	var run *DaemonMethod
	for _, method := range methods {
		if method.Name == DaemonMethodProgramRun {
			run = method
		}
	}
	if run == nil {
		t.Fatal("missing run method")
	}
	refuse := func() {
		t.Helper()
		if _, err := run.Handler(t.Context(), call); err == nil || len(asked) != 0 {
			t.Fatal("unapproved entry reached management")
		}
	}
	call.Confirmed = false
	refuse()
	call.Confirmed = true
	call.Hello.PeerPid = 0
	refuse()
	call.Hello.PeerPid = 71
	call.Hello.fromContainer = true
	refuse()
	call.Hello.fromContainer = false
	call.Hello.Mode = DaemonModeMcp
	refuse()
	call.Hello.Mode = DaemonModeControl
	call.SessionDone = nil
	refuse()
	call.SessionDone = session
	underHarness = true
	refuse()
	underHarness = false
	if _, err := run.Handler(t.Context(), call); err != nil || len(asked) != 1 {
		t.Fatal("current caller", err)
	}
	args := asked[0]
	call.Hello.PeerPid++
	if args.enclaveAuthorized(t.Context()) {
		t.Fatal("changed peer")
	}
	call.Hello.PeerPid--
	underHarness = true
	if args.enclaveAuthorized(t.Context()) {
		t.Fatal("lost ancestry")
	}
	underHarness = false
	close(session)
	if args.enclaveAuthorized(t.Context()) {
		t.Fatal("released session")
	}
	if _, err := run.Handler(t.Context(), call); err == nil || len(asked) != 1 {
		t.Fatal("reused released session")
	}
}

// JSON null, duplicate keys and malformed target syntax cannot turn
// the requested destination into an ordinary run on this host.
func TestProgramEnclaveRunWire(t *testing.T) {
	request := func(fields string) error {
		return programRunWire(&DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: json.RawMessage(fields)}, &DaemonProgramRunParams{})
	}
	for _, bad := range []string{
		`{"program":"p","enclave":""}`, `{"program":"p","enclave":null}`,
		`{"program":"p","enclave":"a","enclave":"b"}`, `{"program":"p","enclave":"a","Enclave":"b"}`,
		`{"program":"p","enclave":"../x"}`, `{"program":"p","enclave":"x\u0000"}`,
		`{"program":"p","enclave":"x","inputs":{"a":"1","a":"2"}}`,
		`{"program":"p","enclave":"x","inputs":{"a":null}}`,
		`{"program":"p","enclave":"x","deadline":"2026-12-24T12:00:00Z"}`,
		`{"program":"p","enclave":"x"}{}`,
	} {
		if err := request(bad); err == nil {
			t.Fatalf("ambiguous request %q", bad)
		}
	}
	if err := request(`{"program":"p","inputs":{"inputs":"text","enclave":"local"}}`); err != nil {
		t.Fatal("ordinary input", err)
	}
}
