//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// An agent's DNS change that the person approves (§12.8, §16.6's gate row), on two of their devices with §16.6's own
// gate, ledger and log, and the network's DnsClient as the Sidecar builds it: nothing here registers a Lookup, so a
// Sidecar whose client stopped registering its own fails these tests, not only an approval in someone's hands.

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The change asks first, writes once when the person says yes, and asks again for another value.
func TestAnApprovedDnsChangeIsWrittenOnce(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	dns := sidecar.NewDnsWritesForTest(t, world.laptop.host)
	const name = "shop.lbl0000001.root.example."
	approvalId := world.approve(dns.Set(ctx, name, "192.0.2.44"), 0)
	if dns.Written() != 0 {
		t.Fatal("the change was written before it was approved")
	}
	for range 2 {
		if err := dns.Set(ctx, name, "192.0.2.44"); err != nil || dns.Written() != 1 {
			t.Fatalf("the approved change: %d written, %v", dns.Written(), err)
		}
	}
	if state, err := dns.Outcome(approvalId); err != nil || state != sidecar.ApprovalOutcomeDone {
		t.Fatalf("the use stands %q, %v", state, err)
	}
	world.requireAskedAgain(dns.Set(ctx, name, "192.0.2.45"), approvalId)
}

// The block took the change and its answer was lost: the use stands uncertain until the gate reconciles, as a host does
// when it starts again, and then it is done, with one write and nobody asked twice.
func TestAnApprovedDnsChangeCutOffIsReadAtTheRestart(t *testing.T) {
	world := newTestStandingApprovals(t)
	ctx := t.Context()
	dns := sidecar.NewDnsWritesForTest(t, world.laptop.host)
	const name = "shop.lbl0000001.root.example."
	approvalId := world.approve(dns.Set(ctx, name, "192.0.2.44"), 0)
	dns.LoseTheNextAnswer()
	if err := dns.Set(ctx, name, "192.0.2.44"); err == nil {
		t.Fatal("a change whose answer was lost answered as written")
	}
	if state, err := dns.Outcome(approvalId); err != nil || state != sidecar.ApprovalOutcomeUncertain || dns.Written() != 1 {
		t.Fatalf("after the cut the use stands %q with %d written, %v", state, dns.Written(), err)
	}
	if count, err := world.gate.Reconcile(ctx); err != nil || count != 1 {
		t.Fatalf("the restart recorded %d outcomes, %v", count, err)
	}
	if state, err := dns.Outcome(approvalId); err != nil || state != sidecar.ApprovalOutcomeDone || dns.Written() != 1 {
		t.Fatalf("after the restart the use stands %q with %d written, %v", state, dns.Written(), err)
	}
}
