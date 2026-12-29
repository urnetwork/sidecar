//go:build !sidecar_http && !js && !ios_extension

// The Team's paid seats in a change of a role that a person makes in the Team access view (config_member_seats.go,
// identity_role_change.go): with none free the plan says so and nothing is signed. An admin who is asked to sign such a
// change is sidecartest's TestAWaitingChangeNeedsAFreeSeat, and one who gives a role by a group is
// TestDirectoryRolesNeedAFreeSeat. Synthetic values only.

package sidecar

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authority that also says what a signature is worth on another role of a member's, as the log's own does.
type testMemberAdmitAuthority struct {
	*testMemberRemoveAuthority
}

func (self *testMemberAdmitAuthority) MemberRole(memberId Id) (bridge.MemberRole, bool) {
	member := self.State().Member(memberId)
	return member.GetRole(), member != nil
}

func (self *testMemberAdmitAuthority) MemberAdmitSigning(signerId Id, memberId Id, role bridge.MemberRole) SidecarAdmissionSigning {
	return self.State().MemberAdmitSigning(signerId, memberId, role)
}

// An Auditor holds no paid seat. With none free the plan of a role that takes one says so by the refused join's sentence,
// the signature is refused before and after the person's check, and api's own refusal of the statement reads the same;
// with a seat free the same digest signs, since a seat makes it no other change.
func TestARoleChangeNeedsAFreeSeat(t *testing.T) {
	net := newTestConfigNet(t)
	auditor := testConfigId("cleo")
	net.admitMember(net.owner, auditor, testRoleAuditor)
	admin := net.admitAdmin("an admin with a seat")
	sidecar, authority, api := newTestSeatsSidecar(t, net, net.owner, &sidecarTeamSeats{Limit: 3, Used: 3})
	authority.edit(func() {
		authority.sidecars[net.owner.sidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: net.owner.sidecarId.Bytes()}, MemberId: net.ownerMemberId}
	})
	t.Cleanup(sidecar.InstallAuthority(&testMemberAdmitAuthority{testMemberRemoveAuthority: authority}))
	plan, err := sidecar.PlanRoleChangeWithKeys(t.Context(), auditor, testRoleMember, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Seats == nil || plan.Seats.Notice != testSeatsSentence || plan.Seats.LimitKey != QuotaLimitKeyTeamSeats || plan.Seats.Limit != 3 || plan.Seats.Used != 3 {
		t.Fatalf("the plan with no seat free: %+v", plan.Seats)
	}
	requireTestSeatsRefusal(t, "the plan", plan.Seats.err())
	change := func(loses bool) (*SidecarRoleResult, error) {
		return sidecar.SignRoleChangeWith(t.Context(), &SidecarRoleChangeArgs{
			MemberId: auditor, Role: testRoleMember, Digest: plan.Digest, Origin: SidecarActConfirmed, LoseInboxes: loses,
		})
	}
	for _, loses := range []bool{false, true} {
		_, err := change(loses)
		requireTestSeatsRefusal(t, "a role change", err)
	}
	// free as the person confirms and taken before the device signs
	api.set(func() { api.counts = []*sidecarTeamSeats{{Limit: 4, Used: 3}, {Limit: 3, Used: 3}} })
	_, err = change(false)
	requireTestSeatsRefusal(t, "a role change that lost its seat", err)
	if posts := api.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted by refused changes", len(posts))
	}

	// a role that takes no further seat asks for none
	asked := api.askedSoFar()
	if plan, err := sidecar.PlanRoleChangeWithKeys(t.Context(), admin.memberId, testRoleMember, ""); err != nil || plan.Seats != nil || api.askedSoFar() != asked {
		t.Errorf("a role that takes no further seat: %+v, %v, asked %d times", plan, err, api.askedSoFar()-asked)
	}

	// a Team held to no number by this api: what api refuses is told as this device's own refusal, and is not kept
	api.set(func() {
		api.counts = nil
		api.refusal = &QuotaRefusal{LimitKey: QuotaLimitKeyTeamSeats, Limit: 3, Used: 3, Upgrade: true}
	})
	_, err = change(false)
	requireTestSeatsRefusal(t, "api's refusal", err)
	if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d refused statements are kept to land later by themselves: %v", len(pendings), err)
	}

	api.set(func() { api.counts, api.refusal = []*sidecarTeamSeats{{Limit: 4, Used: 3}}, nil })
	if free, err := sidecar.PlanRoleChangeWithKeys(t.Context(), auditor, testRoleMember, ""); err != nil || free.Seats != nil || free.Digest != plan.Digest {
		t.Errorf("the plan with a seat free: %+v, %v", free, err)
	}
	if result, err := change(false); err != nil || result.Entry == nil {
		t.Fatalf("with a seat free: %+v, %v", result, err)
	}
}

// An app or ur that has the daemon change the role gets the refusal under the limit's key with the Team's numbers, which it
// words itself, and holds the same error as the device that refused. A refusal of another limit says nothing of seats.
func TestARefusalForASeatPassesTheDaemon(t *testing.T) {
	refused := &TeamSeatsError{Refusal: &QuotaRefusal{LimitKey: QuotaLimitKeyTeamSeats, Limit: 3, Used: 3, Upgrade: true}}
	for name, err := range map[string]error{"alone": refused, "within another": fmt.Errorf("the change: %w", refused)} {
		encoded, encodeErr := json.Marshal(newDaemonRpcErrorData(err))
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		if want := `{"reason":"team_seats","limit":3,"used":3}`; string(encoded) != want {
			t.Errorf("%s: %s, want %s", name, encoded, want)
			continue
		}
		read := &DaemonRpcErrorData{}
		if err := json.Unmarshal(encoded, read); err != nil {
			t.Fatal(err)
		}
		requireTestSeatsRefusal(t, name, &DaemonRpcError{Code: DaemonRpcFailed, Message: err.Error(), Data: read})
	}
	other := &SidecarApiError{Status: http.StatusPaymentRequired, QuotaRefusal: &QuotaRefusal{LimitKey: AclTlsEndpointsLimitKey, Limit: 3, Used: 3}}
	if data := daemonRpcReasonOf(other); data != nil {
		t.Errorf("another limit: %+v", data)
	}
}
