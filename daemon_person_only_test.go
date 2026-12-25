//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// What the daemon answers the person's own session alone, and no agent's.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// A waiting message's file is an agent's own content that its person has not read, so its bytes go to the person's
// control session alone: to no session an agent holds, though no run names its harness's process, and to no control
// session under a harness (DESIGN-COMPUTE §28.8).
func TestDaemonApprovalFileGoesToNoAgentsSession(t *testing.T) {
	reads := 0
	underHarness := false
	var file *DaemonMethod
	for _, method := range DaemonApprovalRequestMethods(&DaemonApprovalRequests{
		File: func(ctx context.Context, network string, approvalId Id, index int) (*SupportFileShown, error) {
			reads += 1
			return &SupportFileShown{SupportFileCard: SupportFileCard{Index: index, Name: "notes.txt", Type: ApprovalFileText}, Lines: []string{"step 3"}}, nil
		},
		UnderHarness: func(ctx context.Context, call *DaemonCall) bool { return underHarness },
	}) {
		if method.Name == DaemonMethodApprovalsFile {
			file = method
		}
	}
	params, err := json.Marshal(&DaemonApprovalFileParams{ApprovalId: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{DaemonModeMcp, DaemonModeHook, DaemonModeGit, DaemonModeSocket, ""} {
		if reply, err := file.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: mode}, Params: params}); !errors.Is(err, ErrDaemonApprovalFilePersonOnly) || reply != nil {
			t.Errorf("a session of mode %q read %v, %v", mode, reply, err)
		}
	}
	control := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params}
	underHarness = true
	if reply, err := file.Handler(t.Context(), control); !errors.Is(err, ErrDaemonApprovalFilePersonOnly) || reply != nil {
		t.Errorf("a control session under a harness read %v, %v", reply, err)
	}
	if reads != 0 {
		t.Errorf("%d refused calls read the file", reads)
	}
	underHarness = false
	reply, err := file.Handler(t.Context(), control)
	if err != nil {
		t.Fatal(err)
	}
	if shown, ok := reply.(*DaemonApprovalFileReply); !ok || len(shown.Lines) != 1 || shown.Lines[0] != "step 3" || reads != 1 {
		t.Errorf("the person's terminal read %+v in %d reads", reply, reads)
	}
}

// The person's grants of automatic reports, and what they would send, are read in the person's control session alone, as
// they are changed there (DESIGN-COMPUTE §28.6). The daemon here hosts no network, which only a session let through hears.
func TestDaemonSupportAutoGoesToNoAgentsSession(t *testing.T) {
	names := []string{DaemonMethodSupportAuto, DaemonMethodSupportAutoSet, DaemonMethodSupportAutoPreview}
	checked := 0
	for _, method := range DaemonSupportConversationMethods() {
		if !slices.Contains(names, method.Name) {
			continue
		}
		checked += 1
		for _, mode := range []string{DaemonModeMcp, DaemonModeHook, DaemonModeGit, DaemonModeSocket} {
			if _, err := method.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: mode, PeerPid: 1}, Params: json.RawMessage(`{}`)}); !errors.Is(err, ErrDaemonSupportPersonOnly) {
				t.Errorf("%s in a session of mode %q: %v", method.Name, mode, err)
			}
		}
		if _, err := method.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 1}, Params: json.RawMessage(`{}`)}); err == nil || errors.Is(err, ErrDaemonSupportPersonOnly) {
			t.Errorf("%s in a control session: %v", method.Name, err)
		}
	}
	if checked != len(names) {
		t.Errorf("%d of %d methods are registered", checked, len(names))
	}
}
