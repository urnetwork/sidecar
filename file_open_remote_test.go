//go:build !ios_extension && !sidecar_http

// Exercise the real session codec in both directions, including a
// non-person carried origin and a request to escape the granted workspace.
package sidecar

import (
	"errors"
	"testing"
)

// The caller's arguments cannot replace the signed origin.
func TestFileEditorAttachRejectsAgent(t *testing.T) {
	header := testHarnessPersonHeader()
	header.Origin = HarnessRunOrigin(NewId(), NewId(), false)
	caller, receiver, _ := newTestHarnessRpcSession(t, header, HarnessRpcModeSession, DefaultHarnessSettings())
	handler := (&Sidecar{}).FileSessionHandler(NewId())
	for _, method := range []string{HarnessRpcFileCard, HarnessRpcFileRead, HarnessRpcFileSave} {
		command := NewHarnessRpcCommand(NewId().String(), method)
		if err := command.SetField("path", "notes.md"); err != nil {
			t.Fatal(err)
		}
		if err := caller.WriteCommand(HarnessPersonOrigin(), command); !errors.Is(err, ErrHarnessAttachOriginInvalid) {
			t.Fatal("origin override accepted")
		}
		if err := caller.WriteCommand(nil, command); err != nil {
			t.Fatal(err)
		}
		received, err := receiver.ReadCommand()
		if err != nil {
			t.Fatal(err)
		}
		if received.Origin.Kind != HarnessOriginRun || fileSessionCommand(received) {
			t.Fatal("changed origin")
		}
		if response, err := handler(t.Context(), received); !errors.Is(err, ErrHarnessRpcRefused) || response != nil {
			t.Fatal("agent reached editor")
		}
	}
}

// Session routing accepts a person's command but no unadmitted path.
// A declined request returns neither a path nor a content sample.
func TestFileEditorAttachBoundPath(t *testing.T) {
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	handler := (&Sidecar{}).FileSessionHandler(NewId())
	for _, name := range []string{"../../outside", ".git/config", "/private"} {
		command := NewHarnessRpcCommand(NewId().String(), HarnessRpcFileRead)
		if err := command.SetField("path", name); err != nil {
			t.Fatal(err)
		}
		if err := caller.WriteCommand(nil, command); err != nil {
			t.Fatal(err)
		}
		received, err := receiver.ReadCommand()
		if err != nil || !fileSessionCommand(received) {
			t.Fatalf("session request %v", err)
		}
		response, err := handler(t.Context(), received)
		if err != nil || response == nil || response.Success || response.Data != nil || response.Error != "file_unavailable" {
			t.Fatalf("unadmitted path %+v %v", response, err)
		}
		if err := receiver.WriteResponse(response); err != nil {
			t.Fatal(err)
		}
		reply, event, err := caller.ReadRecord()
		if err != nil || reply == nil || event != nil || reply.Id != command.Id || reply.Success {
			t.Fatal("reply association")
		}
	}
}
