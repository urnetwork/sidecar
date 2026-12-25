//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"testing"
)

// The person's confirmed call from no harness ends the registration a name holds here: its subkey signs no more, and
// the name's next session is a new agent. From under a harness, or unconfirmed, nothing ends; a name with no
// registration is said to have none, and none is made for it.
func TestAgentsRevokeIsThePersons(t *testing.T) {
	core, _, _ := newAgentTestSidecar(t)
	agentId, err := core.ResolveAgentId("fix")
	if err != nil {
		t.Fatal(err)
	}
	caller := &testDaemonAgentsCaller{underHarness: true}
	revoke := func(agent string, confirmed bool) (*DaemonAgentsRevokeReply, error) {
		call := testDaemonAgentsCall(t, &DaemonAgentsRevokeParams{Agent: agent}, confirmed, "")
		call.Sidecar = core
		reply, err := testDaemonAgentsMethod(t, caller.methods(nil), DaemonMethodAgentsRevoke).Handler(t.Context(), call)
		if err != nil {
			return nil, err
		}
		return reply.(*DaemonAgentsRevokeReply), nil
	}
	if !testDaemonAgentsMethod(t, caller.methods(nil), DaemonMethodAgentsRevoke).Confirm {
		t.Fatal("the daemon runs agents.revoke without a person's confirmation")
	}
	if _, err := revoke("fix", true); !errors.Is(err, ErrDaemonAgentsRevokeHarness) {
		t.Fatalf("a revocation from under a harness: %v", err)
	}
	caller.underHarness = false
	if _, err := revoke("fix", false); !errors.Is(err, ErrDaemonAgentsRevokeHarness) {
		t.Fatalf("an unconfirmed revocation: %v", err)
	}
	if standing, err := core.ResolveAgentId("fix"); err != nil || standing != agentId {
		t.Fatalf("a refused revocation moved the registration: %s, %v", standing, err)
	}

	if reply, err := revoke("fix", true); err != nil || reply.Agent != "fix" || reply.AgentId != agentId.String() {
		t.Fatalf("the person's revocation: %+v, %v", reply, err)
	}
	if revoked, err := core.AgentRevoked(agentId); err != nil || !revoked {
		t.Fatalf("the registration stands: %v", err)
	}
	if _, err := core.SignProvenance(agentId, AgentProvenancePurposeEvsAgent, []byte("synthetic")); !errors.Is(err, ErrAgentSubkeyRevoked) {
		t.Fatalf("the ended registration signed: %v", err)
	}
	for _, name := range []string{"fix", "never-seen"} {
		if _, err := revoke(name, true); !errors.Is(err, ErrAgentUnregistered) {
			t.Fatalf("revoking %s, which holds none: %v", name, err)
		}
		if _, err := core.resolveAgentId(name, false); !errors.Is(err, ErrSidecarStoreAbsent) {
			t.Fatalf("revoking %s registered it: %v", name, err)
		}
	}
	if next, err := core.ResolveAgentId("fix"); err != nil || next == agentId {
		t.Fatalf("the name's next session is %s: %v", next, err)
	}
	if _, err := revoke("not a label", true); !errors.Is(err, ErrSidecarAgentLabel) {
		t.Fatalf("a name that is none: %v", err)
	}
}
