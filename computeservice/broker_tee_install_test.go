// The billing authority and recovery data are independent of the provider transport.
package computeservice

import (
	"bytes"
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The authenticated lookup is a separate authority from the provider's HTTP response.
type testTeeReader struct {
	ComputeTeeAuthority
	lookup ComputeTeeLookup
	bill   ComputeTeeBill
}

// Return the separately confirmed pre-dispatch identity.
func (self *testTeeReader) Bind(ctx context.Context, lookup ComputeTeeLookup) (ComputeTeeLookup, error) {
	return self.lookup, ctx.Err()
}

// Supply the independently recorded operation and charge.
func (self *testTeeReader) Lookup(ctx context.Context, lookup ComputeTeeLookup) (ComputeTeeBill, error) {
	return self.bill, ctx.Err()
}

// Copy the provider receipt so a reader cannot change the stored one.
func (self *testTeeReader) Usage(ctx context.Context, id string) (*ComputeUsage, error) {
	usage := self.bill.Usage
	return &usage, ctx.Err()
}

// An invocation header without an authenticated read is insufficient. A lookup
// that changes the operation, scope or billing identity cannot settle it.
func TestComputeTeeInstallationBindsLookupAndUsage(t *testing.T) {
	relay := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, relay)
	provider := newTestChutesProvider(t, relay, api, testChutesProviderCredentials)
	relay.prepare(t)
	if _, err := relay.run(t); err != nil {
		t.Fatal(err)
	}
	op := relay.operations.op
	lookup := op.lookup()
	reader := &testTeeReader{lookup: lookup, bill: ComputeTeeBill{Lookup: lookup, Usage: relay.operations.decision.usage, Units: 5}}
	admission := &computeTeeAdmission{installation: &ComputeTeeInstallation{Authority: reader}}
	if _, err := provider.Usage(t.Context(), "served"); err == nil {
		t.Fatal("a provider without an authority supplied usage")
	}
	provider.args.TeeAuthority = reader
	if usage, err := provider.Usage(t.Context(), "served"); err != nil || *usage != reader.bill.Usage {
		t.Fatalf("provider usage: %+v %v", usage, err)
	}
	if _, err := provider.Usage(t.Context(), "another"); err == nil {
		t.Fatal("crossed invocation")
	}
	if confirmed, err := admission.canRecover(t.Context(), op); err != nil || confirmed != op.dispatch() {
		t.Fatal("missing authenticated binding")
	}
	if record, err := admission.authenticate(t.Context(), op); err != nil || record.usage != reader.bill.Usage || record.billing.units != 5 {
		t.Fatal("missing authenticated record")
	}
	for index, edit := range []func(*ComputeTeeLookup){
		func(id *ComputeTeeLookup) { id.OpKey = sidecar.NewId() },
		func(id *ComputeTeeLookup) { id.LookupId = "different" },
		func(id *ComputeTeeLookup) { id.BillingScope = "different" },
		func(id *ComputeTeeLookup) { id.AccountId = "different" },
		func(id *ComputeTeeLookup) { id.UnitId = "different" },
		func(id *ComputeTeeLookup) { id.ModelId = "different" },
		func(id *ComputeTeeLookup) { id.InstanceId = "different" },
		func(id *ComputeTeeLookup) { id.NonceDigest[0] ^= 1 },
		func(id *ComputeTeeLookup) { id.KeyDigest[0] ^= 1 },
	} {
		reader.lookup = lookup
		edit(&reader.lookup)
		reader.bill.Lookup = reader.lookup
		if _, err := admission.canRecover(t.Context(), op); err == nil {
			t.Fatalf("accepted crossed bind %d", index)
		}
		if _, err := admission.authenticate(t.Context(), op); err == nil {
			t.Fatalf("accepted crossed bill %d", index)
		}
	}
	reader.bill.Lookup = lookup
	reader.bill.Unserved = true
	if _, err := admission.authenticate(t.Context(), op); err == nil {
		t.Fatal("contradictory release")
	}
	reader.bill.Usage = ComputeUsage{}
	reader.bill.Units = 0
	if record, err := admission.authenticate(t.Context(), op); err != nil || !record.unserved {
		t.Fatal("missing positive non-execution record")
	}
}

// Verify all admission fields survive the exact persisted round trip. Only the
// nonce and key digests are retained, and changing a price changes the binding.
func TestComputeTeeInstallationDurableTerms(t *testing.T) {
	relay := newTestTeeRelay(t)
	relay.terms.nanoUsdPerUnit = 22
	relay.terms.priceRead = relay.now.UnixMilli()
	relay.terms.memberId = sidecar.NewId()
	relay.prepare(t)
	if _, err := relay.run(t); err != nil {
		t.Fatal(err)
	}
	op := relay.operations.op
	encoded, err := op.encode()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(relay.header.E2ENonce)) || bytes.Contains(encoded, []byte(relay.body)) {
		t.Fatal("provider nonce or response in the recovery record")
	}
	if read, err := computeTeeDecodeOperation(encoded, op.opKey); err != nil || read != op {
		t.Fatalf("lost admission on reopen: %v", err)
	}
	if _, err := computeTeeDecodeOperation(encoded, sidecar.NewId()); err == nil {
		t.Fatal("crossed operation key")
	}
	first, err := op.grant.pick.digests()
	if err != nil {
		t.Fatal(err)
	}
	op.grant.pick.terms.inputPrice *= 2
	other, err := op.grant.pick.digests()
	if err != nil || first.NonceDigest != other.NonceDigest || first.AdmissionDigest == other.AdmissionDigest {
		t.Fatal("nonce fence or exact price binding lost")
	}
	encoded, err = op.encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := computeTeeDecodeOperation(encoded, op.opKey); err == nil {
		t.Fatal("accepted hold for a different price")
	}
}
