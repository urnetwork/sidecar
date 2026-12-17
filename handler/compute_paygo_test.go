package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The permission to buy alone cannot authorize a subscription.
func TestComputePaygoWebOnly(t *testing.T) {
	get := testComputeApiRoute(t, http.MethodGet, "/compute/paygo")
	post := testComputeApiRoute(t, http.MethodPost, "/compute/paygo")
	for _, role := range []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN,
		bridge.MemberRole_MEMBER_ROLE_MEMBER, bridge.MemberRole_MEMBER_ROLE_ADMIN} {
		caller := testComputeMemberDevice(role)
		if get.authorize(caller) != nil || post.authorize(caller) == nil {
			t.Fatalf("wrong device rights for %s", role)
		}
		caller.Credential = ComputeApiCredentialNetwork
		caller.SidecarId = nil
		if post.authorize(caller) == nil {
			t.Fatalf("unsigned setup for %s", role)
		}
		caller.WebSignedIn = true
		payer := role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN
		if (post.authorize(caller) == nil) != payer {
			t.Fatalf("wrong web rights for %s", role)
		}
		if payer {
			for _, input := range []string{`{}`, `{"on":true,"member_id":"other"}`, `{"on":true,"stripe_sub":"spoof"}`} {
				answer := post.Serve(context.Background(), caller, nil, []byte(input))
				if answer.Status != http.StatusBadRequest {
					t.Fatalf("%s gave %d", input, answer.Status)
				}
			}
		}
	}
	for _, route := range ComputeApiRoutes(nil) {
		if route.Path == "/compute/auto-renew" {
			t.Fatalf("retired route still mounted")
		}
	}
}

// The status includes today's effective limits and no provider evidence.
func TestComputePaygoStateIsPrivate(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	body := ComputePaygoBodyOf(settings, &model.ComputePaygo{State: model.ComputePaygoStateOn, StripeSub: "sub_hidden", CapNanoUsd: settings.PaygoCapNanoUsd})
	data, err := json.Marshal(body)
	if err != nil || strings.Contains(string(data), "sub_hidden") || strings.Contains(string(data), "checkout_url") || body.State != "on" || body.BlockNanoUsd != settings.PaygoBlockNanoUsd {
		t.Fatalf("public status %s %v", data, err)
	}
}
