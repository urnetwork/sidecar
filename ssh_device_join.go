//go:build !ios_extension && !sidecar_http && !js

// A Join is a second signed, session-specific restriction on a verified
// person's carried attach. The signed origin alone cannot grant Join and
// no management channel is opened for it.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const sshJoinRequest = "join@ur.io"

// Only the native client carries the independent signature or sends
// this request. Recheck authority before starting the selected session.
func (self *sshDeviceGrant) requestJoin(channel ssh.Channel, binding *HarnessAttachOriginArgs, sessionId Id,
	sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) (string, error) {
	proof, err := sshJoinProof(binding, sessionId, sign)
	if err != nil {
		return "", err
	}
	if accepted, err := channel.SendRequest(sshJoinRequest, true, proof); err != nil || !accepted || self.verify() != nil {
		return "", ErrHarnessAttachOriginRefused
	}
	return sshJoinCommand(sessionId), nil
}

// The only exec accepted on a Join link. Compare the entire byte string.
func sshJoinCommand(sessionId Id) string {
	return "ur harness rpc --session " + sessionId.String() + " --join-only"
}

// Domain separation binds this grant to the exchange and one run.
func sshJoinExchange(exchange []byte, sessionId Id) []byte {
	hash := sha256.New()
	hash.Write([]byte("urnetwork-sidecar-v1/session/join\x00"))
	hash.Write(exchange)
	hash.Write(sessionId.Bytes())
	return hash.Sum(nil)
}

// Only the canonical carried person is eligible, with no line stamp or
// alternate origin. A run cannot borrow the caller's credential.
func sshJoinPerson(mode HarnessAttachMode, origin *HarnessOrigin) bool {
	return mode == HarnessAttachModeCarried && origin != nil && *origin == *HarnessPersonOrigin()
}

// The first sixteen bytes select the exact session for the independent
// signature that follows. The receiver also checks this against exec.
func sshJoinProof(binding *HarnessAttachOriginArgs, sessionId Id, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) ([]byte, error) {
	if binding == nil || sessionId == (Id{}) || binding.NetworkId == (Id{}) || binding.SidecarId == (Id{}) ||
		len(binding.ExchangeHash) == 0 || !sshJoinPerson(binding.Mode, binding.Origin) || sign == nil {
		return nil, ErrHarnessRpcRefused
	}
	bound := *binding
	bound.ExchangeHash = sshJoinExchange(binding.ExchangeHash, sessionId)
	statement, err := NewHarnessAttachOrigin(&bound)
	if err != nil {
		return nil, err
	}
	signed, err := sign(statement)
	if err != nil || signed == nil {
		return nil, ErrHarnessAttachOriginRefused
	}
	return proto.MarshalOptions{Deterministic: true}.MarshalAppend(sessionId.Bytes(), signed)
}

// Check both origins. Reconstruct the expected body to exclude unknown or
// duplicate fields even under a valid signature by an older or newer client.
func sshVerifyJoinProof(data, identity []byte, expect *HarnessAttachExpect, first *HarnessAttachHeader) (Id, bool) {
	if first == nil || expect == nil || expect.NetworkId == (Id{}) || expect.SidecarId == (Id{}) ||
		len(expect.ExchangeHash) == 0 || first.SidecarId != expect.SidecarId ||
		!sshJoinPerson(first.Mode, first.Origin) || len(data) <= len(Id{}) {
		return Id{}, false
	}
	sessionId, err := IdFromBytes(data[:len(Id{})])
	if err != nil || sessionId == (Id{}) {
		return Id{}, false
	}
	signed := &bridge.Signed{}
	payload := data[len(Id{}):]
	if proto.Unmarshal(payload, signed) != nil || len(signed.ProtoReflect().GetUnknown()) != 0 {
		return Id{}, false
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil || !bytes.Equal(canonical, payload) {
		return Id{}, false
	}
	bound := *expect
	bound.ExchangeHash = sshJoinExchange(expect.ExchangeHash, sessionId)
	header, err := VerifyHarnessAttachOrigin(signed, identity, &bound)
	if err != nil || header.SidecarId != first.SidecarId || !sshJoinPerson(header.Mode, header.Origin) {
		return Id{}, false
	}
	expected, err := NewHarnessAttachOrigin(&HarnessAttachOriginArgs{
		NetworkId: bound.NetworkId, SidecarId: bound.SidecarId, DeviceSidecarId: bound.DeviceSidecarId,
		EnclaveId: bound.EnclaveId, Incarnation: bound.Incarnation, ExchangeHash: bound.ExchangeHash,
		Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
	})
	if err != nil {
		return Id{}, false
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(expected)
	return sessionId, err == nil && bytes.Equal(signed.GetBody(), body)
}

// The receiving transport must still authorize the exact link and check
// the current lease. Only these commands can reach the session handler.
func sshJoinCommandAllowed(command *HarnessRpcCommand) bool {
	if command == nil || !sshJoinPerson(HarnessAttachModeCarried, command.Origin) {
		return false
	}
	switch command.Type {
	case HarnessRpcGetState, HarnessRpcGetMessages:
		return len(command.fields) == 0
	case HarnessRpcSubscribe:
		// from its next event, or past one the view has already shown
		if len(command.fields) == 0 {
			return true
		}
		var after uint64
		return len(command.fields) == 1 && command.Decode("from_seq", &after) && string(command.Field("from_seq")) != "null"
	case HarnessRpcPrompt:
		var text string
		return len(command.fields) == 1 && command.Decode("message", &text) && text != ""
	default:
		return false
	}
}

// Use only the held session's agent. An already-running prompt receives
// ordinary queued input, never steering or a substitute control.
func (self *harnessAgent) joinedPrompt(ctx context.Context, sessionId Id, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	if !sshJoinCommandAllowed(command) || command.Type != HarnessRpcPrompt || self == nil || self.run == nil ||
		self.run.Id() != sessionId || !self.sessionHeld(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	var text string
	if !command.Decode("message", &text) {
		return nil, ErrHarnessRpcRefused
	}
	origin := HarnessPersonOrigin().elsewhere()
	send := func() error {
		err := self.PromptAs(ctx, origin, text, nil)
		if errors.Is(err, ErrHarnessAgentRunning) {
			err = self.FollowUpAs(ctx, origin, text)
		}
		return err
	}
	err := send()
	if errors.Is(err, ErrHarnessAgentRunning) && self.waitStopped(ctx) {
		if !self.sessionHeld(ctx) {
			return nil, ErrHarnessRpcRefused
		}
		err = send()
	}
	if err != nil {
		return nil, err
	}
	return NewHarnessRpcSuccess(command.Id, command.Type, nil)
}

// The person who asks wrote after the stop, but their device can't tell this refusal from another one. So the stopped
// run gets a moment to end.
const sshJoinStopWait = 10 * time.Second

// Waits a while for the agent to go idle and says whether it did.
func (self *harnessAgent) waitStopped(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, sshJoinStopWait)
	defer cancel()
	return self.WaitForIdle(ctx) == nil
}

// Checks that the transport was admitted for the selected session, never
// by a management-only grant or an agent launch credential.
func sshJoinLink(link HarnessAttachLink, runId Id) bool {
	native, ok := link.(*sshDeviceLink)
	if !ok || native == nil || native.launchOnly || native.hostsOnly || runId == (Id{}) || native.joinOnly != runId ||
		native.grant == nil || native.grant.local == nil || native.grant.login != "" || len(native.grant.requested) != 0 {
		return false
	}
	header := native.Header()
	return header.SidecarId == native.grant.source.Id && sshJoinPerson(header.Mode, header.Origin)
}

// The verified writer of the held run must be the very device addressed
// by this link. The receiving side never accepts another device's lease.
func sshJoinHolder(link HarnessAttachLink, agent *harnessAgent, runId Id) bool {
	if !sshJoinLink(link, runId) || agent == nil || agent.run == nil || agent.run.Id() != runId || agent.lease == nil || agent.lease.claim.RunId != runId {
		return false
	}
	grant := link.(*sshDeviceLink).grant
	return grant.target != (Id{}) && grant.local.device == grant.target && agent.lease.claim.Holder == grant.target && agent.lease.live() && agent.lease.vault.current(true)
}

// The native connection must prove the selected writer, principal and
// role together. A new enclave incarnation requires another selection.
func sshJoinTargetMatches(link HarnessAttachLink, target RemoteHarnessTarget) bool {
	native, ok := link.(*sshDeviceLink)
	if !ok || native == nil || !sshJoinLink(link, native.joinOnly) || target.writer == (Id{}) {
		return false
	}
	grant := native.grant
	if grant.target != target.writer || grant.source.Id != target.CallerId || grant.local.network != target.NetworkId || grant.local.device != target.CallerId {
		return false
	}
	if grant.enclave == nil {
		return target.DeviceId == grant.target && target.EnclaveId == (Id{}) && target.Incarnation == 0
	}
	host := grant.enclave
	return target.DeviceId == (Id{}) && target.EnclaveId != (Id{}) && target.Incarnation != 0 &&
		host.network == target.NetworkId && host.id == target.EnclaveId && host.device == target.writer && host.incarnation == target.Incarnation
}
