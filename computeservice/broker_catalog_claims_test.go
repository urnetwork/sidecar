package computeservice

import (
	"math"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The seller and the signed model independently name the exact quantization.
func testCatalogClaimOffer(t *testing.T) (*testCatalogJob, *ComputeProviderModel) {
	t.Helper()
	policy := testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), func(_ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		provider.Models[0].Weights = "test-27b-fp8"
	})
	offer := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelA1, 1_000_000_000, 2_000_000_000, 100_000_000)
	offer.Weights = "test-27b-fp8"
	offer.Holder, offer.Custodian, offer.Region = "custodian", "Example Cloud", "Finland"
	input, output, cached := int64(500_000_000), int64(1_000_000_000), int64(50_000_000)
	offer.Batch = &ComputeProviderBatch{WindowSeconds: 600, InputNanoGammaPerMillion: &input, OutputNanoGammaPerMillion: &output, CachedInputNanoGammaPerMillion: &cached}
	return newTestCatalogTeeJob(t, policy, nil), offer
}

// Use the checked read, real catalog job, device hold and published version.
func testCatalogClaimRow(t *testing.T, job *testCatalogJob, offer *ComputeProviderModel) *protocol.InferCatalogModel {
	t.Helper()
	job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, offer))
	row := testCatalogModel(job.store.newest(t).Answer, string(testCatalogTeeProvider), testCatalogTeePart)
	if row == nil || row.GetLabel() != string(sidecar.ComputeLabelAp) || row.GetInputNanoUsdPerMillion() != 1_200_000_000 {
		t.Fatalf("seller claims changed the signed label or ordinary price: %v", row)
	}
	return row
}

// A prior reader knows only fields 1–23. Have it actually read and write the
// model while dropping unknown fields, then read that older record again.
func testCatalogClaimLegacy(t *testing.T, row *protocol.InferCatalogModel) {
	t.Helper()
	file := protodesc.ToFileDescriptorProto(row.ProtoReflect().Descriptor().ParentFile())
	for _, message := range file.MessageType {
		if message.GetName() == "InferCatalogModel" {
			message.Field = slices.DeleteFunc(message.Field, func(field *descriptorpb.FieldDescriptorProto) bool { return field.GetNumber() > 23 })
		}
	}
	file.MessageType = slices.DeleteFunc(file.MessageType, func(message *descriptorpb.DescriptorProto) bool { return message.GetName() == "InferCatalogTier" })
	prior, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	old := dynamicpb.NewMessage(prior.Messages().ByName("InferCatalogModel"))
	wire, err := proto.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	decoder := proto.UnmarshalOptions{DiscardUnknown: true}
	if err := decoder.Unmarshal(wire, old); err != nil {
		t.Fatal(err)
	}
	oldWire, err := proto.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	read := &protocol.InferCatalogModel{}
	if err := proto.Unmarshal(oldWire, read); err != nil {
		t.Fatal(err)
	}
	want := proto.Clone(row).(*protocol.InferCatalogModel)
	want.Tiers = nil
	want.Weights, want.Holder, want.Custodian, want.Region = "", "", "", ""
	if !proto.Equal(read, want) {
		t.Fatalf("legacy catalog changed: %v, want %v", read, want)
	}
}

// A seller claim is display data. Batch uses the same gamma conversion and
// ledger markup as ordinary interactive prices.
func TestCatalogTeeSellerClaims(t *testing.T) {
	job, offer := testCatalogClaimOffer(t)
	row := testCatalogClaimRow(t, job, offer)
	if row.GetWeights() != offer.Weights || row.GetHolder() != "custodian" || row.GetCustodian() != "Example Cloud" ||
		row.GetRegion() != "Finland" || len(row.GetTiers()) != 2 {
		t.Fatalf("missing reviewed seller data: %v", row)
	}
	interactive, batch := row.GetTiers()[0], row.GetTiers()[1]
	if interactive.GetName() != "interactive" || interactive.GetWindowSeconds() != 0 ||
		interactive.GetInputNanoUsdPerMillion() != row.GetInputNanoUsdPerMillion() || interactive.GetOutputNanoUsdPerMillion() != row.GetOutputNanoUsdPerMillion() ||
		interactive.GetCachedInputNanoUsdPerMillion() != row.GetCachedInputNanoUsdPerMillion() {
		t.Fatalf("interactive prices diverged: %v", row)
	}
	if batch.GetName() != "batch" || batch.GetWindowSeconds() != 600 || batch.GetInputNanoUsdPerMillion() != 600_000_000 ||
		batch.GetOutputNanoUsdPerMillion() != 1_200_000_000 || batch.GetCachedInputNanoUsdPerMillion() != 60_000_000 {
		t.Fatalf("wrong batch tier: %v", batch)
	}
	testCatalogClaimLegacy(t, row)
}

// Incomplete, malformed and conflicting data cannot manufacture a price,
// custody, signed weights or permission to process a batch.
func TestCatalogTeeSellerClaimsRefused(t *testing.T) {
	for _, change := range []func(*ComputeProviderModel){
		func(offer *ComputeProviderModel) { offer.Weights = "test-27b-fp4" },
		func(offer *ComputeProviderModel) { offer.Weights = "" },
		func(offer *ComputeProviderModel) { offer.Batch = nil },
		func(offer *ComputeProviderModel) { offer.Batch.WindowSeconds = 0 },
		func(offer *ComputeProviderModel) { offer.Batch.WindowSeconds = math.MaxInt64 },
		func(offer *ComputeProviderModel) { offer.Batch.OutputNanoGammaPerMillion = nil },
		func(offer *ComputeProviderModel) { *offer.Batch.InputNanoGammaPerMillion = -1 },
		func(offer *ComputeProviderModel) { *offer.Batch.CachedInputNanoGammaPerMillion = math.MaxInt64 },
	} {
		job, offer := testCatalogClaimOffer(t)
		change(offer)
		offer.Holder, offer.Region = "unrecognized", "Finland\u202e"
		row := testCatalogClaimRow(t, job, offer)
		if len(row.GetTiers()) != 1 || row.GetTiers()[0].GetName() != "interactive" || row.GetHolder() != "anonymous" ||
			row.GetRegion() != "" || row.GetCustodian() != "" || offer.Weights != "test-27b-fp8" && row.GetWeights() != "" {
			t.Fatalf("promoted an unsupported seller claim: %v", row)
		}
	}
}

// The hourly prune removes stale offers without mutating the earlier version
// or changing the existing interactive tariff.
func TestCatalogTeeSellerClaimsPrune(t *testing.T) {
	for _, failed := range []bool{false, true} {
		job, offer := testCatalogClaimOffer(t)
		prior := testCatalogClaimRow(t, job, offer)
		previous := proto.Clone(prior)
		job.clock.Advance(time.Hour)
		*offer.Batch.InputNanoGammaPerMillion *= 2
		read := testCatalogCheckedRead(t, testCatalogTeeProvider, offer)
		if failed {
			read.Catalog = nil
		}
		job.run(read)
		row := testCatalogModel(job.store.newest(t).Answer, string(testCatalogTeeProvider), testCatalogTeePart)
		if len(row.GetTiers()) != 1 || row.GetWeights() != "" || row.GetCustodian() != "" || row.GetRegion() != "" || row.GetHolder() != "" ||
			row.GetInputNanoUsdPerMillion() != prior.GetInputNanoUsdPerMillion() || !proto.Equal(prior, previous) {
			t.Fatalf("stale offer survived or existing prices changed: %v", row)
		}
	}
}

// A row in an excluded place never becomes one that says nothing of where it is, which a device would use: not where the
// seller's read failed, not where another of its claims changed, and not where the seller moved it.
func TestCatalogTeeSellerClaimsPruneExcludedPlace(t *testing.T) {
	for _, test := range []struct {
		listed string
		now    string
		failed bool
		want   string
	}{
		{listed: "Iran", now: "Iran", failed: true, want: "Iran"},
		{listed: "Iran", now: "Iran", want: "Iran"},
		{listed: "Iran", now: "Finland", want: "Iran"},
		{listed: "Iran", now: "", want: "Iran"},
		{listed: "Finland", now: "China", want: "China"},
		{listed: "", now: "Crimea", want: "Crimea"},
		{listed: "Finland", now: "Portugal", want: ""},
	} {
		job, offer := testCatalogClaimOffer(t)
		offer.Region = test.listed
		if row := testCatalogClaimRow(t, job, offer); row.GetRegion() != test.listed {
			t.Fatalf("%q is listed as %q", test.listed, row.GetRegion())
		}
		*offer.Batch.InputNanoGammaPerMillion *= 2
		offer.Region = test.now
		// the second hour finds nothing more to change
		for range 2 {
			job.clock.Advance(time.Hour)
			read := testCatalogCheckedRead(t, testCatalogTeeProvider, offer)
			if test.failed {
				read.Catalog = nil
			}
			job.run(read)
			row := testCatalogModel(job.store.newest(t).Answer, string(testCatalogTeeProvider), testCatalogTeePart)
			if row.GetRegion() != test.want || row.GetWeights() != "" || row.GetHolder() != "" || row.GetCustodian() != "" || len(row.GetTiers()) != 1 {
				t.Fatalf("a row in %q whose seller says %q, its read failed %t, is left as %v", test.listed, test.now, test.failed, row)
			}
		}
	}
}
