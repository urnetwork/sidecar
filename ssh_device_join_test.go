//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"testing"

	"google.golang.org/protobuf/proto"
)

// A second proof belongs to one origin, one SSH exchange, one session
// and one device or enclave incarnation. No ordinary attach qualifies.
func TestSessionJoinProof(t *testing.T) {
	host, _, keys := newIdentityTestSidecar(t)
	identity := keys.identityPublicKey()
	run := NewId()
	for _, enclave := range []bool{false, true} {
		expect, args := testHarnessDeviceAttachExpect(host.Identity(), NewId())
		if enclave {
			expect, args = testHarnessAttachExpect(host.Identity().SidecarId)
			expect.NetworkId, args.NetworkId = host.Identity().NetworkId, host.Identity().NetworkId
		}
		args.Mode, args.Origin = HarnessAttachModeCarried, HarnessPersonOrigin()
		statement, err := NewHarnessAttachOrigin(args)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := host.SignHarnessAttachOrigin(statement)
		if err != nil {
			t.Fatal(err)
		}
		header, err := VerifyHarnessAttachOrigin(signed, identity, expect)
		if err != nil {
			t.Fatal(err)
		}
		first, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := sshJoinProof(args, run, host.SignHarnessAttachOrigin)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := sshVerifyJoinProof(proof, identity, expect, header); !ok || got != run {
			t.Fatal("properly bound independent proof failed")
		}
		refuse := func(data []byte, binding *HarnessAttachExpect, first *HarnessAttachHeader) {
			t.Helper()
			if _, ok := sshVerifyJoinProof(data, identity, binding, first); ok {
				t.Fatal("invalid or substituted join was accepted")
			}
		}
		refuse(append(run.Bytes(), first...), expect, header)
		refuse(append(NewId().Bytes(), proof[len(run):]...), expect, header)
		refuse(append((Id{}).Bytes(), proof[len(run):]...), expect, header)
		refuse(append(bytes.Clone(proof), 0x78, 1), expect, header)
		refuse(proof[:len(proof)-1], expect, header)
		refuse(nil, expect, header)
		refuse(proof, expect, HarnessAttachUnknownHeader(expect.SidecarId))
		for _, mutate := range []func(*HarnessAttachExpect){
			func(value *HarnessAttachExpect) { value.NetworkId = NewId() },
			func(value *HarnessAttachExpect) { value.ExchangeHash = NewId().Bytes() },
			func(value *HarnessAttachExpect) { value.DeviceSidecarId = NewId() },
			func(value *HarnessAttachExpect) { value.Incarnation++ },
			func(value *HarnessAttachExpect) { value.EnclaveId = NewId() },
			func(value *HarnessAttachExpect) { value.SidecarId = NewId() },
		} {
			binding := *expect
			mutate(&binding)
			refuse(proof, &binding, header)
		}
		args.Origin = HarnessRunOrigin(run, NewId(), false)
		if _, err := sshJoinProof(args, run, host.SignHarnessAttachOrigin); err == nil {
			t.Fatal("an agent requested a person's join")
		}
	}
}

// A Join can never address a second agent or control the current agent.
func TestSessionJoinOnlyStateMessagesWatchAndPrompt(t *testing.T) {
	for _, operation := range []string{HarnessRpcGetState, HarnessRpcGetMessages, HarnessRpcSubscribe, HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp, HarnessRpcAbort, HarnessRpcSetModel, HarnessRpcUiResponse, "ur_file_edit", "ur_launch_agent", "resume", "claim", "join", ""} {
		command := NewHarnessRpcCommand("1", operation)
		command.Origin = HarnessPersonOrigin()
		if operation == HarnessRpcSubscribe {
			if !sshJoinCommandAllowed(command) {
				t.Fatal("a view that has shown nothing cannot start at the next event")
			}
			if err := command.SetField("from_seq", uint64(0)); err != nil {
				t.Fatal(err)
			}
		}
		if operation == HarnessRpcPrompt || operation == HarnessRpcFollowUp || operation == HarnessRpcSteer {
			if err := command.SetField("message", "a prompt"); err != nil {
				t.Fatal(err)
			}
		}
		allow := operation == HarnessRpcGetState || operation == HarnessRpcGetMessages || operation == HarnessRpcSubscribe || operation == HarnessRpcPrompt
		if sshJoinCommandAllowed(command) != allow {
			t.Fatalf("wrong grant for %q", operation)
		}
		command.Origin = HarnessUnknownOrigin("")
		if sshJoinCommandAllowed(command) {
			t.Fatal("a line replaced its origin")
		}
		command.Origin = HarnessPersonOrigin()
		if err := command.SetField("agent", NewId().String()); err != nil {
			t.Fatal(err)
		}
		if sshJoinCommandAllowed(command) {
			t.Fatal("a line replaced its agent")
		}
	}
}

// A roster label alone is never proof of which device holds the lease.
func TestSessionJoinHolderRoster(t *testing.T) {
	writer := NewId()
	selected := "device:" + writer.String()
	enclave := RemoteHarnessTarget{Name: "enclave:test", writer: writer, EnclaveId: NewId(), Incarnation: 1}
	targets := map[string]RemoteHarnessTarget{enclave.Name: enclave}
	if found, err := sshJoinHarnessName(selected, targets); err != nil || found != enclave.Name {
		t.Fatal("current signed enclave not resolved", err)
	}
	if _, err := sshJoinHarnessName(enclave.Name, targets); err == nil {
		t.Fatal("display name selected a holder")
	}
	targets[selected] = RemoteHarnessTarget{Name: selected, writer: NewId(), DeviceId: NewId()}
	if _, err := sshJoinHarnessName(selected, targets); err == nil {
		t.Fatal("stale holder alias accepted")
	}
	targets[selected] = RemoteHarnessTarget{Name: selected, writer: writer, DeviceId: writer}
	if _, err := sshJoinHarnessName(selected, targets); err == nil {
		t.Fatal("ambiguous signed holder")
	}
	delete(targets, selected)
	for _, corrupt := range []RemoteHarnessTarget{
		{Name: enclave.Name, writer: writer, EnclaveId: enclave.EnclaveId},
		{Name: enclave.Name, writer: writer, DeviceId: writer, EnclaveId: enclave.EnclaveId, Incarnation: 1},
		{Name: enclave.Name, writer: writer, DeviceId: writer},
	} {
		targets[enclave.Name] = corrupt
		if _, err := sshJoinHarnessName(selected, targets); err == nil {
			t.Fatal("invalid roster entry selected")
		}
	}
	delete(targets, enclave.Name)
	targets[selected] = RemoteHarnessTarget{Name: selected, writer: writer, DeviceId: writer}
	if found, err := sshJoinHarnessName(selected, targets); err != nil || found != selected {
		t.Fatal("exact device not resolved", err)
	}
	if _, err := sshJoinHarnessName("device:"+NewId().String(), targets); err == nil {
		t.Fatal("unknown device")
	}
}

// The native command, child and Join dials are mutually exclusive.
// No session or device is contacted during this admission check.
func TestSessionJoinPurpose(t *testing.T) {
	run, device := NewId(), NewId()
	person := HarnessPersonOrigin()
	join := context.WithValue(t.Context(), sshJoinTarget{}, run)
	if !sshLaunchAllowed(join, device, Id{}, person, true) || !sshLaunchAllowed(join, device, run, person, false) {
		t.Fatal("denied a person's probe or exact session")
	}
	if sshLaunchAllowed(join, device, Id{}, person, false) || sshLaunchAllowed(join, device, run, person, true) ||
		sshLaunchAllowed(join, device, NewId(), person, false) ||
		sshLaunchAllowed(join, device, run, HarnessRunOrigin(run, NewId(), false), false) {
		t.Fatal("Join accepted a different session, management, session probe or run origin")
	}
	client := &sshCommandClient{}
	dial := &sshCommandDial{origin: person, target: device, user: "agent", current: func() bool { return true }, serve: client.serve}
	command := context.WithValue(t.Context(), sshCommandDialKey{}, dial)
	if !sshLaunchAllowed(command, device, Id{}, person, false) {
		t.Fatal("denied an independent terminal admission")
	}
	mixed := context.WithValue(command, sshJoinTarget{}, run)
	if dial.allowed(mixed, device, Id{}, person, false) || sshLaunchAllowed(mixed, device, Id{}, person, false) ||
		sshLaunchAllowed(mixed, device, run, person, false) || sshLaunchAllowed(mixed, device, Id{}, person, true) {
		t.Fatal("mixed Join and command authority")
	}
	launch := context.WithValue(join, sshLaunchTarget{}, device)
	if sshLaunchAllowed(launch, device, run, person, false) || sshLaunchAllowed(launch, device, Id{}, person, true) {
		t.Fatal("mixed Join and child authority")
	}
}
