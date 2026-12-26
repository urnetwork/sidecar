package work

// compute_refund_send's request and args (DESIGN-COMPUTE §9.12). What a run asks of Stripe is tested on real stores in
// server/computet3/compute_refund_t3_test.go.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A refund's run is one a lot, names the lot alone, and refuses args that name none.
func TestComputeRefundSendRequest(t *testing.T) {
	lotId, runAt := sidecar.NewId(), time.Date(2026, time.December, 26, 12, 5, 0, 0, time.UTC)
	request := ComputeRefundSendRequest(lotId, runAt)
	if request.Name != "compute.refund_send" || request.OnceKey != "compute.refund_send."+lotId.String() || string(request.Args) != lotId.String() || !request.RunAt.Equal(runAt) {
		t.Fatalf("the request: %+v", request)
	}
	if other := ComputeRefundSendRequest(sidecar.NewId(), runAt); other.OnceKey == request.OnceKey {
		t.Fatal("two lots share a run")
	}
	job := RegisteredJob(ComputeJobRefundSend)
	if job == nil {
		t.Fatal("no job sends an owed refund")
	}
	for _, args := range []string{"", "lot", lotId.String() + "x"} {
		if _, err := job.Run(context.Background(), []byte(args)); !errors.Is(err, ErrComputeJobArgs) {
			t.Errorf("a run of %q: %v", args, err)
		}
	}
}
