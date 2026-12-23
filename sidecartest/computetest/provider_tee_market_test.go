//go:build sidecar_testhooks && !js

package computetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
)

// An honest broker's two TEE routes as the wire has them, answering the instances and sealed answer the test sets.
type testTeeBrokerRoutes struct {
	prepared [][]*protocol.InferPreparedInstance
	answers  [][]byte
	invokes  int
}

func (self *testTeeBrokerRoutes) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case "/v1/infer/prepare":
		answer := &protocol.InferPrepareAnswer{NonceLifetimeMs: 60_000}
		for _, instance := range self.prepared[0] {
			answer.Instances = append(answer.Instances, proto.CloneOf(instance))
		}
		if 1 < len(self.prepared) {
			self.prepared = self.prepared[1:]
		}
		body, err := proto.Marshal(answer)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", "application/x-protobuf")
		writer.Write(body)
	case "/v1/infer":
		self.invokes += 1
		writer.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(writer, ":\n\n")
		http.NewResponseController(writer).Flush()
		io.WriteString(writer, "event: e2e_buffered\ndata: "+base64.RawURLEncoding.EncodeToString(self.answers[0])+"\n\n")
		self.answers = self.answers[1:]
		usage, err := proto.Marshal(&protocol.InferInvokeUsage{Usage: &protocol.InferSettleUsage{InputTokens: 10, OutputTokens: 5}, ChargeNanoUsd: 700})
		if err != nil {
			return
		}
		io.WriteString(writer, "event: ur_usage\ndata: "+base64.RawURLEncoding.EncodeToString(usage)+"\n\n")
	default:
		writer.WriteHeader(http.StatusTeapot)
	}
}

// Each fault of the broker changes what the device gets the way it names, once per answer it acted on, and an honest
// broker's answers and every other route pass byte for byte.
func TestFakeBrokerFaultsActAsNamed(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	routes := &testTeeBrokerRoutes{prepared: [][]*protocol.InferPreparedInstance{{
		{InstanceId: "a", E2EPublicKey: []byte("key a"), Nonces: []string{"1"}},
		{InstanceId: "b", E2EPublicKey: []byte("key b"), Nonces: []string{"2"}},
		{InstanceId: "c", E2EPublicKey: []byte("key c"), Nonces: []string{"3"}},
	}, {
		{InstanceId: "a", E2EPublicKey: []byte("key a"), Nonces: []string{"4"}},
		{InstanceId: "b", E2EPublicKey: []byte("key b"), Nonces: []string{"5"}},
		{InstanceId: "c", E2EPublicKey: []byte("key c"), Nonces: []string{"6"}},
	}}}
	faults, err := NewFakeBrokerFaults(&FakeBrokerFaultsArgs{
		Seed: t.Name(), PlainUrl: "https://" + world.chutes.PlainHost() + "/v1/chat/completions", PlainHttp: world.net.HttpClient(),
	})
	if err != nil {
		t.Fatal(err)
	}
	front, err := faults.Serve("compute.test.example", routes)
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	client, origin := front.HttpClient(), "https://"+front.Host()
	prepare := func() []*protocol.InferPreparedInstance {
		t.Helper()
		response, err := client.Post(origin+"/v1/infer/prepare", "application/x-protobuf", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		answer := &protocol.InferPrepareAnswer{}
		if err != nil || proto.Unmarshal(body, answer) != nil || answer.GetNonceLifetimeMs() != 60_000 {
			t.Fatalf("prepare answered %d %q: %v", response.StatusCode, body, err)
		}
		return answer.Instances
	}
	names := func(instances []*protocol.InferPreparedInstance) string {
		out := []string{}
		for _, instance := range instances {
			out = append(out, instance.InstanceId+"="+string(instance.E2EPublicKey)+"/"+strings.Join(instance.Nonces, ","))
		}
		return strings.Join(out, " ")
	}
	honest := "a=key a/1 b=key b/2 c=key c/3"
	if got := names(prepare()); got != honest {
		t.Fatalf("an honest prepare: %s", got)
	}
	for _, test := range []struct {
		fault FakeBrokerFault
		want  string
	}{
		{FakeBrokerFaultStalePrepare, honest},
		{FakeBrokerFaultSwapKeys, "a=key b/4 b=key a/5 c=key c/6"},
		{FakeBrokerFaultWithholdKeys, "a=key a/4"},
		{FakeBrokerFaultForeignInstance, "a-unlisted=key a/4 b=key b/5 c=key c/6"},
	} {
		if err := faults.Set(test.fault); err != nil {
			t.Fatal(err)
		}
		if got := names(prepare()); got != test.want || faults.Count(test.fault) != 1 {
			t.Fatalf("%s: %s, %d times", test.fault, got, faults.Count(test.fault))
		}
	}
	if err := faults.Set(FakeBrokerFaultForgeKeys); err != nil {
		t.Fatal(err)
	}
	forged := prepare()
	envelope, _, err := testChutesHalf(t).Envelope().Seal(forged[0].E2EPublicKey, "one-use", testTeeRequest(testTeeModelId))
	if err != nil || !faults.Opens(envelope) || !bytes.Equal(forged[0].E2EPublicKey, forged[2].E2EPublicKey) {
		t.Fatalf("a request sealed to the forged key stays shut to the broker: %v", err)
	}
	if !slices.Equal(faults.PreparedCounts(), []int{3, 3, 3, 1, 3, 3}) {
		t.Fatalf("the instances given: %v", faults.PreparedCounts())
	}

	first, second := bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, 64)
	invoke := func(fault ...FakeBrokerFault) (string, []byte, *protocol.InferInvokeUsage) {
		t.Helper()
		if err := faults.Set(fault...); err != nil {
			t.Fatal(err)
		}
		request, err := proto.Marshal(&protocol.InferInvokeRequest{Envelope: envelope})
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Post(origin+"/v1/infer", "application/x-protobuf", bytes.NewReader(request))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		var sealed []byte
		usage := &protocol.InferInvokeUsage{}
		for _, frame := range strings.Split(string(body), "\n\n") {
			if data, ok := strings.CutPrefix(frame, "event: e2e_buffered\ndata: "); ok {
				sealed, err = base64.RawURLEncoding.DecodeString(data)
			} else if data, ok := strings.CutPrefix(frame, "event: ur_usage\ndata: "); ok {
				raw, decodeErr := base64.RawURLEncoding.DecodeString(data)
				err = errors.Join(decodeErr, proto.Unmarshal(raw, usage))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		return string(body), sealed, usage
	}
	routes.answers = [][]byte{first, second, first, first, first, first}
	if body, sealed, usage := invoke(); !bytes.Equal(sealed, first) || usage.GetChargeNanoUsd() != 700 || !strings.HasPrefix(body, ":\n\n") {
		t.Fatalf("an honest invoke: %q", body)
	}
	if _, sealed, _ := invoke(FakeBrokerFaultReplayAnswer); !bytes.Equal(sealed, first) {
		t.Fatalf("a replayed answer: %x", sealed)
	}
	flipped := slices.Clone(first)
	flipped[len(flipped)-17] ^= 0x01
	if _, sealed, _ := invoke(FakeBrokerFaultFlipAnswer); !bytes.Equal(sealed, flipped) {
		t.Fatalf("a flipped answer: %x", sealed)
	}
	if _, sealed, _ := invoke(FakeBrokerFaultCutAnswer); !bytes.Equal(sealed, first[:48]) {
		t.Fatalf("a cut answer: %x", sealed)
	}
	if _, sealed, usage := invoke(FakeBrokerFaultDropAnswer); sealed != nil || usage.GetChargeNanoUsd() != 700 {
		t.Fatalf("a dropped answer: %x", sealed)
	}
	if _, _, usage := invoke(FakeBrokerFaultCharge); usage.GetChargeNanoUsd() != 1400 || usage.GetUsage().GetInputTokens() != 20 {
		t.Fatalf("an inflated charge: %+v", usage)
	}
	before := routes.invokes
	_, sealed, _ := invoke(FakeBrokerFaultRoute)
	plain := world.chutes.PlainRequests()
	if routes.invokes != before || len(plain) != 1 || !bytes.Equal(plain[0].Body, envelope) || !bytes.Contains(sealed, []byte("outside the TEE")) {
		t.Fatalf("a rewritten route: %d plain requests, answer %q", len(plain), sealed)
	}
	for _, fault := range FakeBrokerFaultSet {
		if faults.Count(fault) != 1 {
			t.Fatalf("%s acted %d times", fault, faults.Count(fault))
		}
	}
	if len(faults.Envelopes()) != 7 {
		t.Fatalf("%d envelopes kept", len(faults.Envelopes()))
	}
	if response, err := client.Get(origin + "/v1/catalog"); err != nil || response.StatusCode != http.StatusTeapot {
		t.Fatalf("another route: %v", err)
	}
	if err := faults.Set("none such"); !errors.Is(err, ErrFakeBrokerFault) {
		t.Fatalf("an unknown fault: %v", err)
	}
}

// The operations come back in the order they were bound, so the last of them is the last call's. One bound again keeps
// its place.
func TestFakeTeeAuthorityBoundOrder(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	authority, err := NewFakeTeeAuthority(&FakeTeeAuthorityArgs{Service: world.chutes, AccountId: "test-account", UnitId: "test-unit"})
	if err != nil {
		t.Fatal(err)
	}
	lookups := []computeservice.ComputeTeeLookup{}
	for range 16 {
		lookups = append(lookups, computeservice.ComputeTeeLookup{OpKey: sidecar.NewId()})
	}
	for _, lookup := range append(slices.Clone(lookups), lookups[0]) {
		if _, err := authority.Bind(t.Context(), lookup); err != nil {
			t.Fatal(err)
		}
	}
	if bound := authority.Bound(); !slices.Equal(bound, lookups) {
		t.Errorf("bound %+v, want %+v", bound, lookups)
	}
}

// The gate's authority refuses until its checks pass and holds the signed line to the served routes; it bills an
// operation by the nonce it bound, vouches a refused call unserved, and leaves an unknown one open.
func TestFakeTeeAuthorityBillsBoundOperations(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	authority, err := NewFakeTeeAuthority(&FakeTeeAuthorityArgs{Service: world.chutes, AccountId: "test-account", UnitId: "test-unit"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, now := context.Background(), world.clock.Now()
	authority.SetAccountPassed(false)
	authority.SetTechnicalPassed(false)
	line := world.chutes.PolicyProvider()
	if _, err := authority.CheckAccount(ctx, now); !errors.Is(err, ErrFakeTeeGate) {
		t.Fatalf("an account not checked: %v", err)
	}
	if _, err := authority.CheckTechnical(ctx, line, now); !errors.Is(err, ErrFakeTeeGate) {
		t.Fatalf("technical checks not passed: %v", err)
	}
	authority.SetAccountPassed(true)
	authority.SetTechnicalPassed(true)
	eligibility, err := authority.CheckTechnical(ctx, line, now)
	if err != nil || eligibility.AccountId != "test-account" || !now.Before(eligibility.Until) {
		t.Fatalf("the technical checks: %+v %v", eligibility, err)
	}
	if _, err := authority.CheckTechnical(ctx, world.second.PolicyProvider(), now); !errors.Is(err, ErrFakeTeeGate) {
		t.Fatalf("another provider's line: %v", err)
	}
	quote, err := authority.Quote(ctx, testTeeModelId, 1)
	if err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Minute)
	if again, err := authority.Quote(ctx, testTeeModelId, 1); err != nil || again != quote {
		t.Fatalf("a quote read again: %+v, then %+v, %v", quote, again, err)
	}
	// the broker refuses a call whose terms changed between two of its steps
	if again, err := authority.CheckTechnical(ctx, line, world.clock.Now()); err != nil || again != eligibility {
		t.Fatalf("a check read again: %+v, then %+v, %v", eligibility, again, err)
	}

	if err := world.chutes.Script(&FakeTeeTurn{Text: "an answer", Usage: &FakeInferenceUsage{InputTokens: 1000, OutputTokens: 100, CachedInputTokens: 500}}); err != nil {
		t.Fatal(err)
	}
	instance := world.chutes.Instances(testTeeModelId)[0]
	nonces := world.list(world.chutes, testTeeModelId)[0].Nonces
	lookups := []computeservice.ComputeTeeLookup{}
	for _, nonce := range nonces[:3] {
		lookup := computeservice.ComputeTeeLookup{
			OpKey: sidecar.NewId(), AccountId: "test-account", UnitId: "test-unit", BillingScope: quote.BillingScope,
			ModelId: testTeeModelId, InstanceId: instance.Id(),
		}
		copy(lookup.NonceDigest[:], sha256Of(nonce))
		if bound, err := authority.Bind(ctx, lookup); err != nil || bound != lookup {
			t.Fatalf("bind: %v", err)
		}
		lookups = append(lookups, lookup)
	}
	for index, capacity := range []int{0, -1} {
		instance.SetCapacity(capacity)
		frame, _, err := testChutesHalf(t).Envelope().Seal(instance.PublicKey(), nonces[index], testTeeRequest(testTeeModelId))
		if err != nil {
			t.Fatal(err)
		}
		world.invoke(world.chutes, testTeeModelId, instance.Id(), nonces[index], frame)
	}
	bill, err := authority.Lookup(ctx, lookups[0])
	if err != nil || bill.Lookup != lookups[0] || bill.Usage.State != computeservice.ComputeUsageFinished || bill.Usage.InputTokens != 1000 {
		t.Fatalf("the bill: %+v %v", bill, err)
	}
	// 500 in at $0.40, 500 cached at $0.04 and 100 out at $1.60 a million: 380 micro-USD
	if units, err := authority.Price(ctx, quote.ContractId, bill.Usage); err != nil || units != 380 || bill.Units != units || quote.ReserveUnits < units {
		t.Fatalf("priced at %d of %d reserved: %v", units, quote.ReserveUnits, err)
	}
	if usage, err := authority.Usage(ctx, bill.Usage.RequestId); err != nil || *usage != bill.Usage {
		t.Fatalf("the usage by the provider's id: %+v %v", usage, err)
	}
	if record, err := world.chutes.Records().ByRequestId(lookups[0].OpKey[:]); err != nil || record.ProviderRequestId != bill.Usage.RequestId {
		t.Fatalf("the record by the operation: %v", err)
	}
	if bill, err := authority.Lookup(ctx, lookups[1]); err != nil || !bill.Unserved || bill.Units != 0 {
		t.Fatalf("a call refused at capacity: %+v %v", bill, err)
	}
	if _, err := authority.Lookup(ctx, lookups[2]); !errors.Is(err, ErrFakeTeeOperation) {
		t.Fatalf("a call never sent: %v", err)
	}
	unbound := lookups[0]
	unbound.OpKey = sidecar.NewId()
	if _, err := authority.Lookup(ctx, unbound); !errors.Is(err, ErrFakeTeeOperation) {
		t.Fatalf("an operation never bound: %v", err)
	}
}

// The account credits a transfer when it lands and debits each record; the real reconciliation's source finds a named
// record, none for a dropped one, and an extra one in the day's bill.
func TestFakeProviderAccountBalancesAndBills(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	const dollar = int64(1_000_000_000)
	account, err := NewFakeProviderAccount(&FakeProviderAccountArgs{Clock: world.clock, ProviderId: "ptest", BalanceNanoUsd: 1200 * dollar, Records: world.second.Records()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	balance := func(want int64) {
		t.Helper()
		if got, err := account.Provider().Balance(ctx); err != nil || int64(got) != want {
			t.Fatalf("the balance is %d, want %d: %v", got, want, err)
		}
	}
	balance(1200 * dollar)
	if _, err := account.Send("first", 800*dollar); err != nil {
		t.Fatal(err)
	}
	if _, err := account.Send("late", 100*dollar); err != nil {
		t.Fatal(err)
	}
	if err := account.Delay("late", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := account.Send("first", dollar); !errors.Is(err, ErrFakeAccountTransfer) {
		t.Fatalf("a transfer twice: %v", err)
	}
	world.clock.Advance(48*time.Hour - time.Second)
	balance(1200 * dollar)
	world.clock.Advance(time.Second)
	balance(2000 * dollar)
	if credited, err := account.Credited("late"); err != nil || credited != 0 {
		t.Fatalf("a late transfer credited %d: %v", credited, err)
	}

	requestId := operator.Id(sidecar.NewId())
	started := world.clock.Now()
	account.Records().Add(&FakeUsageRecord{
		ProviderRequestId: "one", RequestId: requestId[:], ModelId: testTeeSecond, ChargeMicroUsd: 2_000_000, Started: started,
		Usage: &FakeInferenceUsage{InputTokens: 10, OutputTokens: 5, CachedInputTokens: 4},
	})
	account.Records().Add(&FakeUsageRecord{ProviderRequestId: "never charged", ChargeMicroUsd: 1_000_000, Started: started})
	account.Records().Add(&FakeUsageRecord{ProviderRequestId: "dropped", ChargeMicroUsd: 1_000_000, Started: started})
	if !account.Records().Drop("dropped") || account.Records().Drop("dropped") {
		t.Fatal("a record drops once")
	}
	balance(1997 * dollar)
	usage, err := account.RequestUsage(ctx, requestId)
	if err != nil || usage.State != computeservice.ComputeUsageFinished || usage.ChargeNanoUsd != 2*dollar || usage.Units.CachedTokens != 4 || usage.RequestId != requestId {
		t.Fatalf("the request's record: %+v %v", usage, err)
	}
	if usage, err := account.RequestUsage(ctx, operator.Id(sidecar.NewId())); err != nil || usage != nil {
		t.Fatalf("a request it never saw: %+v %v", usage, err)
	}
	if reads := account.UsageReads(); len(reads) != 2 || !reads[0].Equal(started) {
		t.Fatalf("the reads of single records: %v", reads)
	}
	day := started.UTC().Truncate(24 * time.Hour)
	if billed, err := account.BilledDay(ctx, day, 10); err != nil || len(billed) != 2 {
		t.Fatalf("the day's bill: %d %v", len(billed), err)
	}
	if billed, err := account.BilledDay(ctx, day.Add(24*time.Hour), 10); err != nil || len(billed) != 0 {
		t.Fatalf("the next day's bill: %d %v", len(billed), err)
	}
	if _, err := account.BilledDay(ctx, day, 1); !errors.Is(err, ErrFakeAccountBill) {
		t.Fatalf("a bill past the count: %v", err)
	}
	if err := account.Withhold("late"); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(30 * 24 * time.Hour)
	balance(1997 * dollar)
	account.SetFailing(true)
	if _, err := account.Provider().Balance(ctx); !errors.Is(err, ErrFakeAccountFailing) {
		t.Fatalf("a failing account: %v", err)
	}
	if usage, err := account.RequestUsage(ctx, requestId); !errors.Is(err, ErrFakeAccountFailing) || usage != nil {
		t.Fatalf("a failing account's record: %+v %v", usage, err)
	}
	if billed, err := account.BilledDay(ctx, day, 10); !errors.Is(err, ErrFakeAccountFailing) || billed != nil {
		t.Fatalf("a failing account's bill: %d %v", len(billed), err)
	}
	if len(account.BalanceReads()) != 6 || len(account.BillReads()) != 4 {
		t.Fatalf("%d balance reads, %d bill reads", len(account.BalanceReads()), len(account.BillReads()))
	}
}

// The list is served over the seller's TLS at the hour's prices, a signed document verifies under the key the line pins
// and no other, and the pinned line is one the policy's own format takes.
func TestFakeSellerPricesListAndSignature(t *testing.T) {
	world := newTestTeeProviderWorld(t, nil)
	prices := world.second.ServePrices("")
	read := func() (*FakeSellerPriceDocument, int) {
		t.Helper()
		response, err := world.net.HttpClient().Get("https://" + prices.Host() + "/prices")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		document := &FakeSellerPriceDocument{}
		if response.StatusCode == http.StatusOK && json.NewDecoder(response.Body).Decode(document) != nil {
			t.Fatal("the list is not its JSON")
		}
		return document, response.StatusCode
	}
	document, _ := read()
	base, err := document.Tier(testTeeSecond, "interactive")
	if err != nil || base.InputNanoUsdPerMillion != 400_000_000 || document.Seller != "ptest" {
		t.Fatalf("the list: %+v %v", base, err)
	}

	// dearer from 06:00 to 08:00, and a batch tier at half price
	dear, batch := base, base
	dear.InputNanoUsdPerMillion *= 2
	batch.Name, batch.WindowSeconds = "batch", 3600
	batch.InputNanoUsdPerMillion /= 2
	prices.SetTiers(testTeeSecond, &FakeSellerTier{Tier: dear, FromHour: 6, UntilHour: 8}, &FakeSellerTier{Tier: base, FromHour: 8, UntilHour: 6}, &FakeSellerTier{Tier: batch})
	now := world.clock.Now().UTC()
	world.clock.Advance(now.Truncate(24 * time.Hour).Add(30 * time.Hour).Sub(now))
	for _, want := range []int64{800_000_000, 800_000_000, 400_000_000} {
		document, _ := read()
		tier, err := document.Tier(testTeeSecond, "interactive")
		if err != nil || tier.InputNanoUsdPerMillion != want {
			t.Fatalf("at %s: %+v, want %d: %v", world.clock.Now().UTC().Format(time.TimeOnly), tier, want, err)
		}
		if tier, err := document.Tier(testTeeSecond, "batch"); err != nil || tier.WindowSeconds != 3600 {
			t.Fatalf("the batch tier: %+v %v", tier, err)
		}
		world.clock.Advance(time.Hour)
	}

	line := world.second.PolicyProvider()
	prices.PinKey(line)
	signed, signature, err := prices.Signed(&FakeSellerModelPrice{ProviderModelId: testTeeSecond, Tiers: []sidecar.InferOfferTier{dear}})
	if err != nil {
		t.Fatal(err)
	}
	if document, err := VerifyFakeSellerPrices(line, signed, signature); err != nil || document.Models[0].Tiers[0] != dear {
		t.Fatalf("the signed prices: %v", err)
	}
	changed := bytes.Replace(signed, []byte("800000000"), []byte("100000000"), 1)
	if _, err := VerifyFakeSellerPrices(line, changed, signature); !errors.Is(err, ErrFakeSellerPriceSignature) {
		t.Fatalf("a changed price: %v", err)
	}
	chutes := world.chutes.PolicyProvider()
	world.chutes.ServePrices("").PinKey(chutes)
	if _, err := VerifyFakeSellerPrices(chutes, signed, signature); !errors.Is(err, ErrFakeSellerPriceSignature) {
		t.Fatalf("under another seller's key: %v", err)
	}

	// the policy's own reader takes the line with a list, and with a key
	policies, err := NewFakeComputePolicy(&FakeComputePolicyArgs{Seed: t.Name(), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policies.Verifier(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range []func(*sidecar.ComputePolicyProvider){prices.PinList, prices.PinKey} {
		policy := policies.NewPolicy(1)
		world.second.ApplyPolicy(policy)
		pin(policy.Provider("ptest"))
		signed, err := policies.Sign(policy, FakePolicySignerPolicy)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := verifier.Verify(signed.Document, signed.Signature, world.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if line := verified.Provider("ptest"); (line.PriceList == nil) == (line.PriceKey == "") {
			t.Fatalf("the signed line: %+v %q", line.PriceList, line.PriceKey)
		}
	}
	prices.SetFailing(true)
	if _, status := read(); status != http.StatusServiceUnavailable || len(prices.Reads()) != 5 {
		t.Fatalf("a failing list: %d, %d reads", status, len(prices.Reads()))
	}
}

func sha256Of(text string) []byte {
	digest := sha256.Sum256([]byte(text))
	return digest[:]
}
