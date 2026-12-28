//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Until the member's vault is made, a device that makes it says so, any other of the member's names another device, and
// once it is made, or where nothing is known of the caller, the refusal stays what it was.
func TestRecordVaultWaitingNamesWhoMakesIt(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, first := net.consentedMember("m")
	second := net.device("m second", memberId)
	net.admitDevice(first, second, 0)
	readOnly := net.device("m read only", memberId)
	net.admitDevice(first, readOnly, testConfigReadOnly)
	tagId := testConfigId("tag")
	net.withTagOwner(tagId, memberId)
	agent := net.device("m agent", Id{})
	net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+24*60*60*1000, 0))
	paired := net.admitPaired("m paired")
	unknownId := testConfigId("nobody's device")

	waiting := func(sidecarId Id) string {
		err := recordVaultWaiting(NewRecordAuthView(net.log.State()), sidecarId, ErrProgramVaultUnavailable)
		if !errors.Is(err, ErrProgramVaultUnavailable) {
			t.Fatalf("the refusal lost its own error: %v", err)
		}
		return RecordVaultWaitingReason(err)
	}
	check := func(when string, wants map[Id]string) {
		for sidecarId, want := range wants {
			if reason := waiting(sidecarId); reason != want {
				t.Errorf("%s, %s: %q, not %q", when, sidecarId, reason, want)
			}
		}
	}
	check("before the vault", map[Id]string{
		first.sidecarId:    RecordVaultWaitingNotReady,
		second.sidecarId:   RecordVaultWaitingNotReady,
		readOnly.sidecarId: RecordVaultWaitingOtherDevice,
		agent.sidecarId:    RecordVaultWaitingOtherDevice,
		paired.sidecarId:   RecordVaultWaitingOtherDevice,
		unknownId:          "",
	})
	if _, err := recordVaultRoute(NewRecordAuthView(net.log.State()), first.sidecarId); !errors.Is(err, errRecordUnrouted) ||
		RecordVaultWaitingReason(err) != RecordVaultWaitingNotReady {
		t.Errorf("the route of a chat: %v", err)
	}
	if reason := RecordVaultWaitingReason(recordVaultWaiting(RecordAuthUnavailable{}, first.sidecarId, ErrProgramVaultUnavailable)); reason != "" {
		t.Errorf("with no state: %q", reason)
	}

	net.mustPost(first, bridge.SignedType_SIGNED_REPO_CREATE,
		&protocol.RepoCreate{Header: net.header(), RepoId: testConfigId("m vault").Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	check("with the vault", map[Id]string{first.sidecarId: "", second.sidecarId: "", readOnly.sidecarId: "", agent.sidecarId: ""})
}

// The program page answers each of the four as unavailable, by its own reason.
func TestProgramPageNamesAVaultThatIsNotMadeYet(t *testing.T) {
	for err, reason := range map[error]string{
		ErrRecordVaultNotReady:    RecordVaultWaitingNotReady,
		ErrRecordVaultOtherDevice: RecordVaultWaitingOtherDevice,
		ErrRecordVaultKeyWaiting:  RecordVaultWaitingKey,
		ErrRecordVaultKeyNoDevice: RecordVaultWaitingKeyNoDevice,
	} {
		reply := programPageRefusal(errors.Join(err, ErrProgramVaultUnavailable))
		if reply.Code != programPageCodeUnavailable || reply.Reason != reason {
			t.Errorf("%v: %+v", err, reply)
		}
	}
	if reply := programPageRefusal(ErrProgramVaultUnavailable); reply.Code != programPageCodeUnavailable || reply.Reason != "" {
		t.Errorf("a vault that refuses this device: %+v", reply)
	}
}
