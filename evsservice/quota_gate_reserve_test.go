package evsservice

// An unfunded storage retention reserve on evs's gate (DESIGN-SECOND-PASS.md §48.11's "When the balance can't fund it",
// D-TIER-31, TIER-27; tier-storage-retention-reserve): api's over-limit list names the network in its storage map with
// the compute balance's refusal, and the gate refuses what adds payload with that refusal, answered 402 QUOTA_PAYMENT
// naming compute_balance, while reads, deletes, erasures, maintenance pushes and a re-seed go on.

import (
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestQuotaGateRefusesPayloadWhileTheRetentionReserveIsUnfunded(t *testing.T) {
	fixture := newQuotaGateFixture(t)
	networkId := connect.NewId()
	// the reserve's target 6.41 credits, 4.92 held: server's networkStorageReserveRefusal
	want := &sidecar.QuotaRefusal{LimitKey: "compute_balance", Limit: 6_410_958_905, Used: 4_922_602_740, Upgrade: true}
	fixture.host.Quota.SetStorageRefusal(networkId, want)
	fixture.gate.refresh(fixture.ctx)

	for _, kind := range quotaGateKinds(networkId) {
		refusal := fixture.gate.CheckPush(kind.push)
		switch {
		case kind.passes && refusal != nil:
			t.Errorf("%s refused while the reserve is unfunded", kind.name)
		case !kind.passes && (refusal == nil || *refusal != *want):
			t.Errorf("%s got %+v, want %+v", kind.name, refusal, want)
		}
	}
	refusal := fixture.gate.CheckUpload(networkId, false, false)
	if refusal == nil || *refusal != *want {
		t.Fatalf("a segment upload got %+v", refusal)
	}
	reply := evsQuotaRefusalReply(refusal)
	if reply.Code != protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT || reply.Quota.LimitKey != "compute_balance" || !reply.Quota.Upgrade ||
		reply.Quota.Limit != want.Limit || reply.Quota.Used != want.Used {
		t.Errorf("evs answers %+v", reply)
	}
	if refusal := fixture.gate.CheckUpload(networkId, true, false); refusal != nil {
		t.Errorf("a re-seed upload refused: %+v", refusal)
	}
	// reads and downloads go on: the reserve is no spent balance
	if pace, refusal := fixture.gate.CheckRead(networkId, networkId); pace != nil || refusal != nil {
		t.Errorf("a read got %+v, %+v", pace, refusal)
	}
	if pace, refusal := fixture.gate.CheckRead(networkId, connect.NewId()); pace != nil || refusal != nil {
		t.Errorf("a read of another network's repo got %+v, %+v", pace, refusal)
	}

	// funded at the next hour, the list no longer names it
	fixture.host.Quota.SetStorageRefusal(networkId, nil)
	fixture.gate.refresh(fixture.ctx)
	if refusal := fixture.gate.CheckUpload(networkId, false, false); refusal != nil {
		t.Errorf("an upload after the reserve was funded: %+v", refusal)
	}
}
