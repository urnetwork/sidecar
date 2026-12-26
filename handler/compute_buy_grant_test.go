package handler

import (
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A rule lets the members it names buy, from their own device or their own login, until it ends. No other Member, role,
// API key, tagged device or Community login takes it, nor a member the verified state no longer holds, nor a rule for
// another compute resource.
func TestAMemberWhomARuleLetsBuyBuys(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	view := sidecartest.NewFakeAclView()
	state := &testComputeVerifiedState{sidecars: map[sidecar.Id]*bridge.SidecarRow{}, members: map[sidecar.Id]*bridge.MemberRow{}}
	networkId := operator.Id(sidecar.NewId())
	person := func(role bridge.MemberRole) (sidecar.Id, *ComputeApiCaller, *ComputeApiCaller) {
		memberId := view.AddMember(role)
		sidecarId := view.AddDevice(memberId)
		state.members[memberId] = &bridge.MemberRow{MemberId: memberId.Bytes(), Role: role}
		state.sidecars[sidecarId] = &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes()}
		device, err := NewComputeApiSidecarCaller(state, networkId, sidecarId)
		if err != nil {
			t.Fatal(err)
		}
		return memberId, device, &ComputeApiCaller{Credential: ComputeApiCredentialNetwork, NetworkId: networkId, MemberId: &memberId, Role: role}
	}
	named, device, login := person(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	_, otherDevice, otherLogin := person(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	auditor, auditorDevice, auditorLogin := person(bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	admin, adminDevice, _ := person(bridge.MemberRole_MEMBER_ROLE_ADMIN)

	group := sidecar.NewId()
	rows := func(resource protocol.AclComputeResource, action protocol.AclAction, expires time.Time, suspended ...sidecar.Id) *sidecar.AclState {
		t.Helper()
		rule := &protocol.AclRule{RuleId: sidecar.NewId().Bytes(), SrcAtoms: [][]byte{group.Bytes()},
			Targets: []*protocol.AclTarget{{ComputeResource: resource}}, Actions: []uint32{uint32(action)}}
		if !expires.IsZero() {
			rule.Expires = expires.UnixMilli()
		}
		suspensions := []*protocol.AclSuspension{}
		for _, subject := range suspended {
			suspensions = append(suspensions, &protocol.AclSuspension{Subject: subject.Bytes(), SuspendId: sidecar.NewId().Bytes()})
		}
		acl, err := sidecar.NewAclState(&protocol.AclRows{HasDocument: true, Rules: []*protocol.AclRule{rule}, Suspensions: suspensions,
			Atoms: []*protocol.AclAtom{{Atom: group.Bytes(), MemberIds: [][]byte{named.Bytes(), auditor.Bytes(), admin.Bytes()}}}}, view)
		if err != nil {
			t.Fatal(err)
		}
		return acl
	}
	buy := rows(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_BUY, protocol.AclAction_ACL_ACTION_BUY, now.Add(time.Hour))
	for label, caller := range map[string]*ComputeApiCaller{"their device": device, "their login": login} {
		if !ComputeApiBuyGranted(state, buy, caller, now) {
			t.Errorf("a Member the rule names buys nothing from %s", label)
		}
		if ComputeApiBuyGranted(state, buy, caller, now.Add(2*time.Hour)) {
			t.Errorf("a rule that ended lets a Member buy from %s", label)
		}
		if ComputeApiBuyGranted(state, rows(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_SEARCH, protocol.AclAction_ACL_ACTION_QUERY, time.Time{}), caller, now) {
			t.Errorf("a rule for web search lets a Member buy from %s", label)
		}
		if ComputeApiBuyGranted(nil, buy, caller, now) || ComputeApiBuyGranted(state, nil, caller, now) {
			t.Errorf("no verified state lets a Member buy from %s", label)
		}
	}
	changed := func(caller *ComputeApiCaller, change func(caller *ComputeApiCaller)) *ComputeApiCaller {
		copied := *caller
		change(&copied)
		return &copied
	}
	for label, caller := range map[string]*ComputeApiCaller{
		"another Member's device": otherDevice,
		"another Member's login":  otherLogin,
		"an Auditor's device":     auditorDevice,
		"an Auditor's login":      auditorLogin,
		"an Admin's device":       adminDevice,
		"an API key":              changed(login, func(caller *ComputeApiCaller) { caller.ApiKey = true }),
		"an agent's token":        changed(login, func(caller *ComputeApiCaller) { caller.Credential = ComputeApiCredentialAgent }),
		"a login of no member":    changed(login, func(caller *ComputeApiCaller) { caller.MemberId = nil }),
		"a Community login":       changed(login, func(caller *ComputeApiCaller) { caller.Community = true }),
		"another's device id":     changed(device, func(caller *ComputeApiCaller) { caller.SidecarId = otherDevice.SidecarId }),
		"an Auditor called Member": changed(auditorLogin, func(caller *ComputeApiCaller) {
			caller.Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
		}),
		"nobody": nil,
	} {
		if ComputeApiBuyGranted(state, buy, caller, now) {
			t.Errorf("%s buys by the rule", label)
		}
	}
	// a suspension of the person stops their login and their devices, one of a device that device alone
	withSuspended := func(suspended sidecar.Id) *sidecar.AclState {
		return rows(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_BUY, protocol.AclAction_ACL_ACTION_BUY, time.Time{}, suspended)
	}
	if acl := withSuspended(named); ComputeApiBuyGranted(state, acl, login, now) || ComputeApiBuyGranted(state, acl, device, now) {
		t.Error("a suspended member buys by the rule")
	}
	if acl := withSuspended(*device.SidecarId); !ComputeApiBuyGranted(state, acl, login, now) || ComputeApiBuyGranted(state, acl, device, now) {
		t.Error("a suspended device buys, or stops its member's login")
	}
	// what the state says at the time of the call decides, not what it said when the caller was read
	row := state.sidecars[*device.SidecarId]
	for label, change := range map[string]func(row *bridge.SidecarRow){
		"revoked":        func(row *bridge.SidecarRow) { row.RevokedAt = 9 },
		"parked":         func(row *bridge.SidecarRow) { row.ParkedAt = 9 },
		"tagged":         func(row *bridge.SidecarRow) { row.TagIds = [][]byte{sidecar.NewId().Bytes()} },
		"a Delegation's": func(row *bridge.SidecarRow) { row.DelegationId = make([]byte, 32) },
		"an enclave's machine": func(row *bridge.SidecarRow) {
			row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
		},
	} {
		later := &bridge.SidecarRow{SidecarId: row.SidecarId, MemberId: row.MemberId}
		change(later)
		state.sidecars[*device.SidecarId] = later
		if ComputeApiBuyGranted(state, buy, device, now) {
			t.Errorf("a device since %s buys by the rule", label)
		}
	}
	state.sidecars[*device.SidecarId] = row
	delete(state.members, named)
	if ComputeApiBuyGranted(state, buy, device, now) || ComputeApiBuyGranted(state, buy, login, now) {
		t.Error("a member who left buys by the rule")
	}
}
