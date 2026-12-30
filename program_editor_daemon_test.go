//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Only confirmed control requests can ask the editor underneath a Harness.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Each operation refuses hook and MCP sessions. A discarded preview cannot save.
func TestProgramEditorDaemon(t *testing.T) {
	world := newTestProgramEditor(t)
	methods := map[string]*DaemonMethod{}
	for _, method := range NewDaemonProgramExportMethods(&DaemonProgramExportArgs{Export: func(ctx context.Context, call *DaemonCall, network string) (*ProgramExport, error) {
		if network != "synthetic" {
			return nil, errProgramEditor
		}
		return world.controller, nil
	}}) {
		methods[method.Name] = method
	}
	call := func(name string, p any) (any, error) {
		t.Helper()
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		method := methods[name]
		if method == nil {
			t.Fatalf("missing %s", name)
		}
		request := &DaemonCall{Hello: &DaemonHello{}, Params: data, Confirmed: true}
		for _, mode := range []string{DaemonModeMcp, DaemonModeHook} {
			request.Hello.Mode = mode
			if _, err := method.Handler(t.Context(), request); err == nil {
				t.Fatalf("non-control call reached %s", name)
			}
		}
		request.Hello.Mode = DaemonModeControl
		request.Confirmed = false
		if _, err := method.Handler(t.Context(), request); !errors.Is(err, ErrProgramPersonAct) {
			t.Fatalf("%s reached unconfirmed: %v", name, err)
		}
		request.Confirmed = true
		return method.Handler(t.Context(), request)
	}
	params := &DaemonProgramEditorParams{Network: "synthetic", Program: world.args.ProgramId.String(), Goal: world.args.Goal}
	reply, err := call(DaemonMethodProgramEditor, params)
	if err != nil {
		t.Fatal(err)
	}
	review := reply.(*ProgramEditorReview)
	if review.AllowHistory || review.Goal != "report [removed]" {
		t.Fatal("changed goal or permission")
	}
	params.EditorReview = review.ReviewId
	world.router.script(harnessToolsCall([3]string{"read", "program_manifest", "{}"}),
		harnessToolsCall([3]string{"choose", "program_propose", `{"name":"Report","description":"Summarize","entry":"alpha","agents":[{"name":"alpha","instructions":"Summarize the query."}],"edges":[],"inputs":["query"],"citations":[]}`}))
	reply, err = call(DaemonMethodProgramPropose, params)
	if err != nil {
		t.Fatal(err)
	}
	decision := &DaemonProgramDecisionParams{Network: params.Network, Proposal: reply.(*ProgramEditorPreview).Proposal, Decision: "discard"}
	reply, err = call(DaemonMethodProgramDecide, decision)
	if err != nil || !reply.(*ProgramEditorPreview).Discarded {
		t.Fatalf("discard: %v", err)
	}
	decision.Decision = "accept"
	if _, err := call(DaemonMethodProgramDecide, decision); err == nil || world.reads != 0 || world.saved != 0 {
		t.Fatal("stale decision had an effect")
	}
}

// The editor's model works for as long as the proposal takes, however little any other request to the daemon may, since a
// proposal cut off spent its review and its model's work. It stops with the caller who asked for it.
func TestProgramEditorProposalOutlastsTheRequestTimeout(t *testing.T) {
	world := newTestProgramEditor(t)
	daemon := newDispatchTestDaemon(t)
	clock := newPresenceActTestClock()
	daemon.clock = clock
	timeout := daemon.settings.Local.RequestTimeout
	for _, method := range NewDaemonProgramExportMethods(&DaemonProgramExportArgs{Export: func(context.Context, *DaemonCall, string) (*ProgramExport, error) {
		return world.controller, nil
	}, HarnessAncestor: func(context.Context, *DaemonCall) bool { return false }}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	propose := func(done chan struct{}) *daemonRpcResponse {
		args := world.review(t)
		params, err := json.Marshal(&DaemonProgramEditorParams{Program: args.ProgramId.String(), Goal: args.Goal, AllowHistory: args.AllowHistory, EditorReview: args.EditorReview})
		if err != nil {
			t.Fatal(err)
		}
		line := `{"jsonrpc":"2.0","id":1,"method":"` + DaemonMethodProgramPropose + `","ur_confirmed":true,"params":` + string(params) + `}`
		// the test's own process stands for the person's terminal: no run holds it
		session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version", PeerPid: int64(os.Getpid())}, done: done}
		return daemon.dispatch([]byte(line), session, daemon.runBounded)
	}

	edit := world.controller.runEditor
	world.controller.runEditor = func(ctx context.Context, review *ProgramEditorReview, tools *programEditorTools) error {
		clock.advance(2 * timeout)
		if err := ctx.Err(); err != nil {
			return err
		}
		return edit(ctx, review, tools)
	}
	world.router.script(harnessToolsCall([3]string{"read", "program_manifest", "{}"}),
		harnessToolsCall([3]string{"choose", "program_propose", `{"name":"Report","description":"Summarize","entry":"alpha","agents":[{"name":"alpha","instructions":"Summarize the query."}],"edges":[],"inputs":["query"],"citations":[]}`}))
	response := propose(nil)
	if response.Error != nil {
		t.Fatalf("a proposal whose model worked for %s: %+v", 2*timeout, response.Error)
	}
	preview := &ProgramEditorPreview{}
	if err := json.Unmarshal(response.Result, preview); err != nil || preview.Proposal == "" || preview.Name != "Report" {
		t.Fatalf("the proposal reads %s, %v", response.Result, err)
	}

	done := make(chan struct{})
	world.controller.runEditor = func(ctx context.Context, review *ProgramEditorReview, tools *programEditorTools) error {
		close(done)
		<-ctx.Done()
		return ctx.Err()
	}
	if response := propose(done); response.Error == nil {
		t.Fatalf("a proposal whose caller left answered %s", response.Result)
	}
}
