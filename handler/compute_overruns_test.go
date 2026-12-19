// An overrun wake and a provider decision have different audiences.
// Only a person's verified device may read the shared question.
package handler

import (
	"context"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Verify the same gates the API mount uses, including terminal role errors.
func TestComputeOverrunAudience(t *testing.T) {
	member := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	admin := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN)
	if !member.ReceivesOverrun(member.MemberId) || member.ReceivesOverrun(admin.MemberId) || !admin.ReceivesOverrun(member.MemberId) {
		t.Fatal("wrong recipients")
	}
	if computeApiOverrunRead(member) != nil || computeApiOverrunWrite(member) == nil || computeApiOverrunWrite(admin) != nil {
		t.Fatal("wrong member or administrator rights")
	}
	for _, mutate := range []func(*ComputeApiCaller){
		func(c *ComputeApiCaller) { c.Tagged = true },
		func(c *ComputeApiCaller) { c.Enclave = true },
		func(c *ComputeApiCaller) { c.Ephemeral = true },
		func(c *ComputeApiCaller) { c.DelegationAdmitted = true },
		func(c *ComputeApiCaller) { c.SidecarId = nil },
		func(c *ComputeApiCaller) { c.Credential = ComputeApiCredentialNetwork },
	} {
		caller := *admin
		mutate(&caller)
		if caller.ReceivesOverrun(member.MemberId) || computeApiOverrunRead(&caller) == nil || computeApiOverrunWrite(&caller) == nil {
			t.Fatalf("unexpected device access %+v", caller)
		}
	}
	status := computeOverrunStatuses(member, []*model.ComputeOverrunQuestion{{Provider: 3, OverrunCount: 1, Revision: 1, SidecarId: admin.SidecarId}}, nil, nil)
	if len(status) != 2 || status[0].Provider != "saygm" || !status[0].Open || status[0].AnsweredBy != nil {
		t.Fatalf("member view %+v", status)
	}
}

// A malformed decision cannot be forwarded to the ledger.
func TestComputeOverrunRejectsIncompleteDecisions(t *testing.T) {
	owner := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	route := testComputeApiRoute(t, http.MethodPost, "/compute/overruns")
	for _, body := range []string{
		`{"provider":"engy","answer":"keep"}`,
		`{"provider":"engy","answer":"keep","revision":-1}`,
		`{"provider":"chutes","answer":"stop","revision":0}`,
		`{"provider":"engy","answer":"pause","revision":1}`,
		`{"provider":"engy","answer":"stop","revision":1,"member_id":"foreign"}`,
	} {
		if answer := route.Serve(context.Background(), owner, nil, []byte(body)); answer.Status != http.StatusBadRequest {
			t.Fatalf("%s returned %d", body, answer.Status)
		}
	}
}

// New fields preserve the reservation's meaning for authorized charge readers.
// A historical row never claims a limit the broker did not record.
func TestComputeOverrunChargeDetails(t *testing.T) {
	limit, declared, served := "agent_month", "engy-old", "engy-new"
	charge := &model.ComputeCharge{CatalogId: &served, DeclaredId: &declared, BindingBudget: &limit, AmountNanoUsd: 120, OverrunNanoUsd: 20}
	body := computeChargeBodyOf(charge)
	if body.CatalogId != served || body.DeclaredId != declared || body.BindingBudget != limit || body.OverrunNanoUsd != 20 || body.AmountNanoUsd != 120 {
		t.Fatalf("charge details %+v", body)
	}
	charge.OverrunNanoUsd = 0
	if body := computeChargeBodyOf(charge); body.BindingBudget != "" || body.DeclaredId != declared {
		t.Fatalf("substitution within reservation %+v", body)
	}
	charge.BindingBudget = nil
	charge.DeclaredId = nil
	charge.OverrunNanoUsd = 20
	if body := computeChargeBodyOf(charge); body.BindingBudget != "" || body.DeclaredId != "" {
		t.Fatalf("historical charge %+v", body)
	}
}
