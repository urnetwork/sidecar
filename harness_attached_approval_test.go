//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Keep the full Markdown budget available for the task. The route, exact
// agent and original run are independently covered by the serialized review.
func TestAttachedApprovalKind24(t *testing.T) {
	body := bytes.Repeat([]byte{'a'}, DefaultCanonicalActionSettings().DeviceActionBodyMaxByteCount)
	hash := sha256.Sum256(body)
	for _, mode := range []string{"1 request", "2 steer", "3 follow_up"} {
		tool, run := "harness_run", "new"
		if mode != "1 request" {
			tool = "harness_run_steer"
			run = strings.Repeat("b", 32)
		}
		review := &protocol.DeviceActionFields{
			Tool: tool, Target: strings.Repeat("a", 32) + "/session", Title: "Task for an attached session", // the signed bytes
			Body: body, BodySha256: hash[:], TaintReasons: []string{"untrusted"},
			Lines: []string{"Harness = codex", "Device = laptop", "Session = session", "Project = work", "Agent = fix",
				"Model = harness/codex/m", "Effort = medium", "Mode = " + mode, "When busy = queue", "Directory = project",
				"Read only = true", "Run = " + run, "Permissions = ask", "Route review = " + strings.Repeat("c", 64)},
		}
		action := &protocol.CanonicalAction{
			Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute, DeviceAction: review,
			Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{HarnessRun: true, Text: string(body)}, nil),
		}
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Fatal(mode, err)
		}
		if _, err := ParseStoredCanonicalAction(stored.Bytes); err != nil {
			t.Fatal(mode, err)
		}
		render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: testDeviceActionRequest(t, stored)})
		if render.Meaning != "Send this whole task to a connected harness under your plan and the permissions of that device" ||
			!slices.ContainsFunc(render.Fields, func(field *ApprovalRenderField) bool {
				return field.Name == "device_action.title" && field.Value == "Task for a connected harness"
			}) {
			t.Fatalf("the card of %s reads %q with %+v", mode, render.Meaning, render.Fields)
		}
		if err := CheckCanonicalActionForServer(stored); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatal("server path", err)
		}
		raw := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(stored.Bytes), canonicalActionFieldDeviceAction, protowire.BytesType), nil)
		if _, err := ParseStoredCanonicalAction(raw); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatal("repeated review", err)
		}
		for _, change := range []func(*protocol.CanonicalAction){
			func(a *protocol.CanonicalAction) { a.Auto = nil },
			func(a *protocol.CanonicalAction) { a.Auto.Rules = []uint32{1} },
			func(a *protocol.CanonicalAction) { a.Auto.Rules = []uint32{19} },
			func(a *protocol.CanonicalAction) { a.Auto.Rules = []uint32{17, 19} },
			func(a *protocol.CanonicalAction) { a.Kind = uint32(SidecarActionCalendarWrite) },
			func(a *protocol.CanonicalAction) { a.Auto.Basis = approvalComputeAutoBasisAlways },
			func(a *protocol.CanonicalAction) { a.DeviceAction.Tool = "agent_send" },
			func(a *protocol.CanonicalAction) { a.DeviceAction.Body[0] ^= 1 },
			func(a *protocol.CanonicalAction) { a.DeviceAction.Lines = a.DeviceAction.Lines[:2] },
			func(a *protocol.CanonicalAction) { a.DeviceAction.Lines[2] = "Session = other" },
			func(a *protocol.CanonicalAction) { a.DeviceAction.TaintReasons = nil },
			func(a *protocol.CanonicalAction) { a.Tool = "harness_run" },
			func(a *protocol.CanonicalAction) { a.DeviceAction = nil },
		} {
			invalid := proto.CloneOf(action)
			change(invalid)
			if _, err := NewCanonicalAction(invalid); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Fatalf("accepted mixed or incomplete action %s (%v)", mode, err)
			}
		}
	}
}
