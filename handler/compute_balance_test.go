// GET /compute/balance's hosted storage deletion day (DESIGN-SECOND-PASS.md §48.11, Q-TIER-22;
// tier-storage-suspend-warnings): answered in Unix milliseconds while the account is suspended, absent otherwise.
package handler

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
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
