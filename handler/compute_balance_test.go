// GET /compute/balance's hosted storage deletion day (DESIGN-SECOND-PASS.md §48.11, Q-TIER-22;
// tier-storage-suspend-warnings): answered in Unix milliseconds while the account is suspended, absent otherwise; and
// when the account entered its state (DESIGN-COMPUTE §11.11).
package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Report a suspended account’s deletion deadline in milliseconds and omit an absent deadline.
func TestComputeBalanceAnswersTheStorageDeleteTime(t *testing.T) {
	deleteTime := time.Date(2027, time.January, 14, 9, 0, 0, 0, time.UTC)
	autoRenew := &controller.ComputeAutoRenewState{Threshold: &controller.ComputeThresholdState{}, Monthly: &controller.ComputeMonthlyState{}}
	suspended := &controller.ComputeBalanceState{State: model.ComputeAccountStateSuspended, StorageDeleteTime: &deleteTime}
	answer := ComputeBalanceAnswerOf(suspended, autoRenew, true, true)
	if answer.StorageDeleteTimeMs == nil || *answer.StorageDeleteTimeMs != deleteTime.UnixMilli() {
		t.Fatalf("suspended: %v", answer.StorageDeleteTimeMs)
	}
	fields := map[string]any{}
	data, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if got, ok := fields["storage_delete_time_ms"].(float64); !ok || int64(got) != deleteTime.UnixMilli() {
		t.Errorf("the answer's storage_delete_time_ms: %v", fields["storage_delete_time_ms"])
	}
	active := ComputeBalanceAnswerOf(&controller.ComputeBalanceState{State: model.ComputeAccountStateActive}, autoRenew, true, true)
	data, err = json.Marshal(active)
	if err != nil {
		t.Fatal(err)
	}
	fields = map[string]any{}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["storage_delete_time_ms"]; ok {
		t.Error("an active account answers a deletion day")
	}
}

// The period is in the answer only where the read gave one, its day in Unix milliseconds.
func TestComputeBalanceAnswersThePeriodAskedFor(t *testing.T) {
	start := time.Date(2026, time.December, 14, 0, 0, 0, 0, time.UTC)
	autoRenew := &controller.ComputeAutoRenewState{Threshold: &controller.ComputeThresholdState{}, Monthly: &controller.ComputeMonthlyState{}}
	balance := &controller.ComputeBalanceState{State: model.ComputeAccountStateActive, Period: &controller.ComputePeriodState{
		StartTime: start, Plan: true, UsedNanoUsd: 3_100_000_000, SetAsideNanoUsd: 4_320_000_000,
	}}
	answer := ComputeBalanceAnswerOf(balance, autoRenew, true, true)
	if want := (ComputePeriodBody{StartTimeMs: start.UnixMilli(), Plan: true, UsedNanoUsd: 3_100_000_000, SetAsideNanoUsd: 4_320_000_000}); answer.Period == nil || *answer.Period != want {
		t.Errorf("the period %+v, want %+v", answer.Period, want)
	}
	balance.Period = nil
	encoded, err := json.Marshal(ComputeBalanceAnswerOf(balance, autoRenew, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"period"`) {
		t.Errorf("a period nobody asked for: %s", encoded)
	}
}

// The answer names when the account entered its state, whatever the state, and no time where none is known.
func TestComputeBalanceAnswersTheStatesTime(t *testing.T) {
	stateTime := time.Date(2026, time.December, 1, 9, 30, 0, 0, time.UTC)
	autoRenew := &controller.ComputeAutoRenewState{Threshold: &controller.ComputeThresholdState{}, Monthly: &controller.ComputeMonthlyState{}}
	for _, state := range []model.ComputeAccountState{model.ComputeAccountStateSuspended, model.ComputeAccountStateActive} {
		data, err := json.Marshal(ComputeBalanceAnswerOf(&controller.ComputeBalanceState{State: state, StateTime: &stateTime}, autoRenew, true, true))
		if err != nil {
			t.Fatal(err)
		}
		fields := map[string]any{}
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if got, ok := fields["state_time_ms"].(float64); !ok || int64(got) != stateTime.UnixMilli() {
			t.Errorf("%s since %v", state, fields["state_time_ms"])
		}
	}
	data, err := json.Marshal(ComputeBalanceAnswerOf(&controller.ComputeBalanceState{State: model.ComputeAccountStateActive}, autoRenew, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "state_time_ms") {
		t.Errorf("an account of no known time answers %s", data)
	}
}

// A person allowed to buy by a grant still isn't a billing contact. The
// ledger's actual hosted bytes, not the mere suspension, trigger a notice.
func TestComputeBalanceStorageWarningRecipients(t *testing.T) {
	deadline := time.Date(2027, time.January, 14, 9, 0, 0, 0, time.UTC)
	balance := &controller.ComputeBalanceState{
		State: model.ComputeAccountStateSuspended, StorageDeleteTime: &deadline,
		StorageReserve: &controller.ComputeStorageReserveState{HeldBytes: 123},
	}
	autoRenew := &controller.ComputeAutoRenewState{Threshold: &controller.ComputeThresholdState{}, Monthly: &controller.ComputeMonthlyState{}}
	notice := func(caller *ComputeApiCaller) bool {
		// Give every caller the purchase grant to isolate the role check.
		reply := ComputeBalanceAnswerOf(balance, autoRenew, true, false).forCaller(caller)
		return reply.StorageDeleteNotice
	}
	for _, role := range []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN} {
		caller := testComputeMemberDevice(role)
		if !notice(caller) {
			t.Fatalf("no warning on a %v device with sales closed", role)
		}
		caller.Tagged = true
		if notice(caller) {
			t.Fatalf("warning on a tagged %v device", role)
		}
	}
	for _, role := range []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_MEMBER, bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED} {
		if notice(testComputeMemberDevice(role)) {
			t.Errorf("a purchase grant exposed the warning to %v", role)
		}
	}
	owner := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	balance.State = model.ComputeAccountStateActive
	if notice(owner) {
		t.Error("a stale date triggered a warning after a top-up")
	}
	balance.State = model.ComputeAccountStateSuspended
	balance.StorageReserve.HeldBytes = 0
	if notice(owner) {
		t.Error("empty storage triggered a warning")
	}
	balance.StorageReserve = nil
	if notice(owner) {
		t.Error("a local store triggered a hosted warning")
	}
}

// A device whose network's log is on its own devices reads that api takes its owner's sign-in for a purchase; a hosted
// network's device and the sign-in itself do not.
func TestComputeBalanceSaysWhoseSignInBuys(t *testing.T) {
	sidecarId := operator.Id(sidecar.NewId())
	device := func(tier string) *ComputeApiCaller {
		return &ComputeApiCaller{Credential: ComputeApiCredentialSidecar, SidecarId: &sidecarId, Community: true, NetworkTier: tier}
	}
	autoRenew := &controller.ComputeAutoRenewState{Threshold: &controller.ComputeThresholdState{}, Monthly: &controller.ComputeMonthlyState{}}
	for _, c := range []struct {
		label  string
		caller *ComputeApiCaller
		want   bool
	}{
		{label: "a Community device", caller: device("free"), want: true},
		{label: "a Pro device whose log is at home", caller: device("pro"), want: true},
		{label: "a hosted network's device", caller: testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)},
		{label: "the owner's sign-in", caller: testComputeCommunityOwner()},
	} {
		reply := ComputeBalanceAnswerOf(&controller.ComputeBalanceState{}, autoRenew, c.caller.MayBuy(), false).forCaller(c.caller)
		if reply.OwnerSignIn != c.want {
			t.Errorf("%s reads owner_sign_in %v", c.label, reply.OwnerSignIn)
		}
	}
}
