package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An app's Team page over a daemon that hosts several networks, or another one than the app's, names the team it shows:
// each act on the team's people is that network's, and one the daemon does not host is refused, never tried on the only
// network it does host, whose log holds none of the team's members.
func TestAdminMemberMethodsActOnTheNetworkNamed(t *testing.T) {
	memberId := sidecar.NewId()
	members := &testUrAdminMembersTarget{plan: &sidecar.MemberRevokePlan{MemberId: memberId, Signatures: 1}}
	proposal := &sidecar.MemberProposal{ProposalId: make([]byte, 32), Effect: "an effect", NotAfter: time.UnixMilli(1_900_000_000_000)}
	roles := &testUrMemberRolesTarget{signatures: 1, proposals: []*sidecar.MemberProposal{proposal}}
	delegations := &testUrAdminTarget{}
	named := sidecar.NewId().String()
	delegationId := strings.Repeat("0d", 32)
	for _, target := range []struct {
		target   urDaemonTarget
		networks *[]string
		// each method's params but the network, and whether it is a Confirm method
		calls []struct {
			method    string
			confirmed bool
			params    map[string]any
		}
	}{
		{target: members, networks: &members.networks, calls: []struct {
			method    string
			confirmed bool
			params    map[string]any
		}{
			{urMethodAdminMemberPlan, false, map[string]any{"member_id": memberId}},
			{urMethodAdminMemberAct, true, map[string]any{"member_id": memberId}},
			{urMethodAdminMemberInviteLink, false, map[string]any{"invite_bearer": "synthetic-bearer", "role": "member", "expire_ms": 1_900_000_000_000}},
		}},
		{target: roles, networks: &roles.networks, calls: []struct {
			method    string
			confirmed bool
			params    map[string]any
		}{
			{urMethodAdminMemberRolePlan, false, map[string]any{"member_id": memberId, "role": "admin"}},
			{urMethodAdminMemberRole, true, map[string]any{"member_id": memberId, "role": "admin"}},
			{urMethodAdminMemberProposals, false, map[string]any{}},
			{urMethodAdminMemberCosign, true, map[string]any{"proposal_id": hex.EncodeToString(proposal.ProposalId), "effect": proposal.Effect}},
		}},
		{target: delegations, networks: &delegations.networks, calls: []struct {
			method    string
			confirmed bool
			params    map[string]any
		}{
			{urMethodAdminDelegationRevoke, true, map[string]any{"delegation_id": delegationId}},
		}},
	} {
		client := dialTestUrMailDaemon(t, startTestControlDaemon(t, target.target, nil), sidecar.DaemonModeControl)
		want := []string{}
		for _, call := range target.calls {
			for _, network := range []string{named, ""} {
				if network != "" {
					call.params["network"] = network
				} else {
					delete(call.params, "network")
				}
				if err := client.Call(t.Context(), call.method, call.params, call.confirmed, &json.RawMessage{}); err != nil {
					t.Fatalf("%s of network %q: %v", call.method, network, err)
				}
				want = append(want, call.method+" "+network)
			}
		}
		if !slices.Equal(*target.networks, want) {
			t.Errorf("the networks the calls reached: %q, want %q", *target.networks, want)
		}
	}

	daemon := startTestUrDaemon(t, shortTestDirectory(t), nil).daemon
	network := &urDaemonNetwork{daemon: daemon}
	first, second := &sidecar.Sidecar{}, &sidecar.Sidecar{}
	firstId, secondId := sidecar.NewId(), sidecar.NewId()
	// the two hold nothing a daemon's close could close
	defer daemon.RemoveSidecar(firstId)
	if err := daemon.AddSidecar(firstId, first); err != nil {
		t.Fatal(err)
	}
	var refusal *sidecar.DaemonNetworkError
	if running, err := network.namedSidecar(secondId.String()); !errors.As(err, &refusal) || refusal.Reason != "unknown" {
		t.Errorf("a network beside the only one hosted: %p, %v", running, err)
	}
	if running, err := network.namedSidecar(""); err != nil || running != first {
		t.Errorf("no network named beside the only one: %p, %v", running, err)
	}
	defer daemon.RemoveSidecar(secondId)
	if err := daemon.AddSidecar(secondId, second); err != nil {
		t.Fatal(err)
	}
	if running, err := network.namedSidecar(secondId.String()); err != nil || running != second {
		t.Errorf("the second network: %p, %v", running, err)
	}
	if running, err := network.namedSidecar(""); !errors.As(err, &refusal) || refusal.Reason != "ambiguous" {
		t.Errorf("no network named among several: %p, %v", running, err)
	}
}
