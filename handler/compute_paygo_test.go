// Check the web caller requirement, account privacy and allowed fields for payment setup.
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
	if err != nil || strings.Contains(string(data), "sub_hidden") || strings.Contains(string(data), "setup_refused") || strings.Contains(string(data), "checkout_url") || body.State != "on" || body.BlockNanoUsd != settings.PaygoBlockNanoUsd {
		t.Fatalf("public status %s %v", data, err)
	}
	refused := ComputePaygoBodyOf(settings, &model.ComputePaygo{State: model.ComputePaygoStateOff, SetupRefused: model.ComputePaygoRefusalCard})
	if data, err := json.Marshal(refused); err != nil || !strings.Contains(string(data), `"setup_refused":"card"`) {
		t.Fatalf("a refused setup %s %v", data, err)
	}
}

// An explicit switch carries only limits. The authenticated network and
// payer are added later, from the current session.
func TestComputePaygoSetupFields(t *testing.T) {
	change, ok := computePaygoArgs([]byte(`{"cap_nano_usd":15000000000,"on":true,"threshold_nano_usd":5000000000,"bill_at_nano_usd":50000000000}`))
	if !ok || !change.On || change.CapNanoUsd != 15_000_000_000 || change.ThresholdNanoUsd != 5_000_000_000 || change.BillAtNanoUsd != 50_000_000_000 {
		t.Fatalf("setup limits %+v", change)
	}
	for _, raw := range []string{`{"on":true}`, `{"on":false}`} {
		change, ok := computePaygoArgs([]byte(raw))
		if !ok || change.On != (raw == `{"on":true}`) || change.CapNanoUsd != 0 || change.ThresholdNanoUsd != 0 || change.BillAtNanoUsd != 0 {
			t.Fatalf("default limits %+v", change)
		}
	}
	for _, raw := range []string{
		"", `[]`, `{}`, `{"on":null}`, `{"on":true}{}`, `{"on":true}]`,
		`{"on":true,"on":false}`, `{"On":true}`, `{"on":"true"}`,
		`{"on":false,"cap_nano_usd":1}`, `{"on":true,"cap_nano_usd":null}`,
		`{"on":true,"cap_nano_usd":5,"cap_nano_usd":10}`,
		`{"on":true,"threshold_nano_usd":0}`, `{"on":true,"bill_at_nano_usd":-1}`,
		`{"on":true,"cap_nano_usd":1.5}`, `{"on":true,"member_id":"payer"}`,
		`{"on":true,"network_id":"other"}`, `{"on":true,"stripe_sub":"sub"}`,
	} {
		if _, ok := computePaygoArgs([]byte(raw)); ok {
			t.Errorf("accepted %q", raw)
		}
	}
}
