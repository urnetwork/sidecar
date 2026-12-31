//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func testDeviceAction(kind SidecarActionKind, body []byte) *protocol.CanonicalAction {
	hash := sha256.Sum256(body)
	return &protocol.CanonicalAction{
		Kind: uint32(kind), Version: canonicalActionVersionCompute,
		DeviceAction: &protocol.DeviceActionFields{
			Tool: "program", Target: "programs.example", Title: "Share an example",
			Lines: []string{"Example detail"}, Body: body, BodySha256: hash[:],
		},
	}
}

func TestDeviceActionFieldsBounds(t *testing.T) {
	maxByteCount := DefaultCanonicalActionSettings().DeviceActionBodyMaxByteCount
	for _, kind := range []SidecarActionKind{SidecarActionProgramShare, SidecarActionProgramSchedule} {
		for _, byteCount := range []int{0, maxByteCount, maxByteCount + 1} {
			action := testDeviceAction(kind, bytes.Repeat([]byte{'a'}, byteCount))
			_, err := NewCanonicalAction(action)
			if (err == nil) != (byteCount <= maxByteCount) {
				t.Errorf("kind %d and body %d bytes: %v", kind, byteCount, err)
			}
		}
		for name, mutate := range map[string]func(action *protocol.DeviceActionFields){
			"tool":      func(action *protocol.DeviceActionFields) { action.Tool = "" },
			"target":    func(action *protocol.DeviceActionFields) { action.Target = " " },
			"title":     func(action *protocol.DeviceActionFields) { action.Title = "" },
			"no digest": func(action *protocol.DeviceActionFields) { action.BodySha256 = nil },
			"digest":    func(action *protocol.DeviceActionFields) { action.BodySha256[0] ^= 1 },
			"empty taint reason": func(action *protocol.DeviceActionFields) {
				action.TaintReasons = []string{""}
			},
			"unknown": func(action *protocol.DeviceActionFields) {
				action.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 8, protowire.VarintType), 1))
			},
		} {
			action := testDeviceAction(kind, []byte("exact"))
			mutate(action.DeviceAction)
			if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("kind %d with %s at build: %v", kind, name, err)
			}
			if _, err := ParseStoredCanonicalAction(testRecordStored(t, action)); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("kind %d with %s at read: %v", kind, name, err)
			}
		}
	}
}

func TestDeviceActionFieldsOnlyOnUncheckedKinds(t *testing.T) {
	for value := range protocol.SidecarActionKind_name {
		kind := SidecarActionKind(value)
		allowed := kind == SidecarActionProgramShare || kind == SidecarActionProgramSchedule || kind == SidecarActionDeliveryReview || kind == SidecarActionThreadsFinish ||
			kind == SidecarActionGitRepositoryUse || kind == SidecarActionGitPush || kind == SidecarActionGivenFolderChange ||
			kind == SidecarActionAssistantUse || kind == SidecarActionRepositoryCreate
		row, ok := CanonicalActionFields(kind)
		if (ok && row.allows(canonicalActionFieldDeviceAction, canonicalActionVersionCompute)) != allowed {
			t.Errorf("kind %d unexpectedly has or lacks a device action", kind)
		}
	}
	for _, kind := range []SidecarActionKind{SidecarActionProgramShare, SidecarActionProgramSchedule} {
		for _, version := range []uint32{1, 2, 3, 4, 6} {
			action := testDeviceAction(kind, []byte("exact"))
			action.Version = version
			if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("kind %d at version %d builds: %v", kind, version, err)
			}
			if _, err := ParseStoredCanonicalAction(testRecordStored(t, action)); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("kind %d at version %d parses: %v", kind, version, err)
			}
		}
		action := testDeviceAction(kind, []byte("exact"))
		stored, err := NewCanonicalAction(action)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckCanonicalActionForServer(stored); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("kind %d on a server path: %v", kind, err)
		}
		action.Auto = &protocol.AutoFields{Basis: approvalComputeAutoBasisAlways}
		if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("kind %d with field 70 at build: %v", kind, err)
		}
		if _, err := ParseStoredCanonicalAction(testRecordStored(t, action)); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("kind %d with field 70 at read: %v", kind, err)
		}
		extra := protowire.AppendVarint(protowire.AppendTag(bytes.Clone(stored.Bytes), canonicalActionFieldScope, protowire.VarintType), 0)
		duplicate := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(stored.Bytes), canonicalActionFieldDeviceAction, protowire.BytesType),
			testRecordStored(t, action.DeviceAction))
		for _, encoded := range [][]byte{extra, duplicate} {
			if _, err := ParseStoredCanonicalAction(encoded); !errors.Is(err, ErrCanonicalActionInvalid) {
				t.Errorf("kind %d accepted extra wire fields: %v", kind, err)
			}
		}
	}
}

func TestProgramKindsReachTheGate(t *testing.T) {
	world := newTestApprovalWorld(t)
	sidecar, _, _ := newIdentityTestSidecar(t)
	defer sidecar.InstallGate(world.gate)()
	// kind 28 reads the network's programs.share before the gate, refused while this follower-less device has read none
	share, err := NewCanonicalAction(testDeviceAction(SidecarActionProgramShare, []byte("exact")))
	if err != nil {
		t.Fatal(err)
	}
	if err := sidecar.Authorize(t.Context(), world.action(share), nil); !errors.Is(err, ErrSidecarActionPolicy) || !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("kind 28 with the network's policy unread: %v", err)
	}
	testSidecarGatePoliciesPass(t)
	for _, kind := range []SidecarActionKind{SidecarActionProgramShare, SidecarActionProgramSchedule} {
		stored, err := NewCanonicalAction(testDeviceAction(kind, []byte("exact")))
		if err != nil {
			t.Fatal(err)
		}
		action := world.action(stored)
		request := world.pendingRequest(sidecar.Authorize(t.Context(), action, nil))
		world.log.putDecision(request.ApprovalId(), world.approve(request))
		if err := world.inbox.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := sidecar.Authorize(t.Context(), action, nil); !errors.Is(err, ErrApprovalNoLookup) {
			t.Errorf("kind %d tried to perform its effect: %v", kind, err)
		}
		if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 0 {
			t.Errorf("kind %d reserved %d uses", kind, len(reserves))
		}
	}
}

func TestDeviceActionRendersWholeEscapedBody(t *testing.T) {
	action := testDeviceAction(SidecarActionProgramShare, []byte("first\nsecond\x1b\n"))
	action.DeviceAction.Title = "Approve a different action\u202e"
	action.DeviceAction.Lines = []string{"value, with a comma", "a\nb"}
	action.DeviceAction.TaintReasons = []string{"one, with a comma", "another"}
	stored, err := NewCanonicalAction(action)
	if err != nil {
		t.Fatal(err)
	}
	approvalId := Id(bytes.Repeat([]byte{0x22}, recordIdByteCount))
	actionId := ApprovalActionId(approvalId, stored.Bytes)
	payloadSha256 := ApprovalPayloadSha256(stored.Bytes)
	request, err := ParseStoredApprovalRequest(testRecordStored(t, &protocol.ApprovalRequest{
		ApprovalId:         approvalId[:],
		ActionId:           actionId[:],
		RunId:              bytes.Repeat([]byte{0x77}, recordIdByteCount),
		AgentId:            bytes.Repeat([]byte{0x88}, recordIdByteCount),
		CanonicalAction:    stored.Bytes,
		PayloadSha256:      payloadSha256[:],
		Summary:            "point www at the new host",
		Risk:               uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
		RequesterSidecarId: bytes.Repeat([]byte{0x55}, recordIdByteCount),
		Approvers:          [][]byte{bytes.Repeat([]byte{0x66}, recordIdByteCount)},
		NotAfterMillis:     1762387200000,
		Version:            1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request})
	if render.Unshown || len(render.Compute.Sections) != 1 {
		t.Fatalf("device action render: %+v", render)
	}
	if lines := render.Compute.Sections[0].Lines; !slices.Equal(lines, []string{"first", "second\\u{001B}", ""}) {
		t.Errorf("body lines %q", lines)
	}
	if render.Meaning != "Share a program" {
		t.Errorf("approval meaning took the requester's title: %q", render.Meaning)
	}
	wantFields := map[string]string{
		"device_action.title":            "Approve a different action\\u{202E}",
		"device_action.lines[0]":         "value, with a comma",
		"device_action.taint_reasons[0]": "one, with a comma",
		"device_action.taint_reasons[1]": "another",
	}
	for _, field := range render.Fields {
		if want, ok := wantFields[field.Name]; ok {
			if field.Value != want {
				t.Errorf("%s: %q, want %q", field.Name, field.Value, want)
			}
			delete(wantFields, field.Name)
		}
	}
	if len(wantFields) != 0 {
		t.Errorf("missing labelled untrusted fields: %v", wantFields)
	}
	if text := render.Text(); strings.ContainsRune(text, '\u202e') || strings.ContainsRune(text, '\x1b') ||
		!strings.Contains(text, "Approve a different action\\u{202E}") || !strings.Contains(text, "a\\u{000A}b") {
		t.Errorf("unexpected text: %q", text)
	}
	settings := DefaultApprovalComputeRenderSettings()
	settings.TextMaxByteCount = 4
	if limited := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Settings: settings}); !limited.Unshown {
		t.Error("a device action with unheard fields takes approval")
	}
}

func TestStandingDecisionVersion4(t *testing.T) {
	world := newTestSpendWorld(t)
	body := world.body(world.member, ApprovalChannelStanding)
	body.Version = approvalDecisionVersionStanding
	body.Basis = &protocol.StandingBasis{ApprovalId: bytes.Repeat([]byte{0x42}, recordIdByteCount), PayloadSha256: make([]byte, sha256.Size)}
	signed := world.signed(t, world.laptop, body)
	decision, err := ParseSignedApprovalDecision(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(decision.Decision.GetBasis(), body.Basis) {
		t.Fatal("standing basis did not survive parsing")
	}
	if _, err := parseSignedApprovalDecision(signed, testRecordVersionsKnown(1, 2, 3)); !errors.Is(err, ErrApprovalVersionUnknown) {
		t.Errorf("older reader: %v", err)
	}
	input := &SpendInput{Action: world.action, Spender: world.laptop, Now: time.UnixMilli(world.nowMs)}
	err = Spendable(decision, input, world.state(), nil)
	var refusal *SpendRefusal
	if !errors.As(err, &refusal) || refusal.Code != SpendRefusalSigner {
		t.Errorf("spend must wait for standing authority: %v", err)
	}
	for name, mutate := range map[string]func(body *protocol.ApprovalDecision){
		"version": func(body *protocol.ApprovalDecision) { body.Version = 1 },
		"channel": func(body *protocol.ApprovalDecision) {
			body.Channel = uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
		},
		"basis":      func(body *protocol.ApprovalDecision) { body.Basis = nil },
		"basis id":   func(body *protocol.ApprovalDecision) { body.Basis.ApprovalId = nil },
		"basis hash": func(body *protocol.ApprovalDecision) { body.Basis.PayloadSha256 = nil },
		"auto":       func(body *protocol.ApprovalDecision) { body.Auto = true },
		"verdict":    func(body *protocol.ApprovalDecision) { body.AutoVerdict = &protocol.AutoVerdict{} },
		"uses":       func(body *protocol.ApprovalDecision) { body.Uses = 2 },
	} {
		changed := proto.Clone(body).(*protocol.ApprovalDecision)
		mutate(changed)
		if _, err := ParseSignedApprovalDecision(world.signed(t, world.laptop, changed)); !errors.Is(err, ErrRecordStoredInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
