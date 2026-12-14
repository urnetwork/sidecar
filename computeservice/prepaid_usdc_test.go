package computeservice

import (
	"errors"
	"math"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One synthetic account ledger using the same account, amount and request boundaries as the checks.
type testComputeUsdcAccount struct {
	ref                  computeUsdcAccountRef
	balance              *computeUsdcBalance
	exposure             computeUsdcExposure
	heldRequestIdUnits   map[operator.Id]computeUsdcUnits
	reconciledRequestIds map[operator.Id]computeUsdcRequestCharge
	billingKeyRequestIds map[computeUsdcBillingKey]operator.Id
}

func newTestComputeUsdcAccount(provider ComputeProviderId) *testComputeUsdcAccount {
	account := computeUsdcAccountRef{provider: provider, accountId: "test-prepaid-account", unitId: "test-usdc-unit"}
	return &testComputeUsdcAccount{
		ref:                  account,
		exposure:             computeUsdcExposure{account: account},
		heldRequestIdUnits:   map[operator.Id]computeUsdcUnits{},
		reconciledRequestIds: map[operator.Id]computeUsdcRequestCharge{},
		billingKeyRequestIds: map[computeUsdcBillingKey]operator.Id{},
	}
}

func (self *testComputeUsdcAccount) readBalance(now time.Time, units computeUsdcUnits) {
	self.balance = &computeUsdcBalance{account: self.ref, units: units, observedAt: now}
}

func (self *testComputeUsdcAccount) capacity(now time.Time, units computeUsdcUnits) error {
	return computeUsdcCheckCapacity(now, time.Hour, self.ref, self.balance, self.exposure, units)
}

func (self *testComputeUsdcAccount) hold(now time.Time, requestId operator.Id, units computeUsdcUnits) bool {
	if _, exists := self.heldRequestIdUnits[requestId]; exists {
		return false
	}
	if _, exists := self.reconciledRequestIds[requestId]; exists || self.capacity(now, units) != nil {
		return false
	}
	self.heldRequestIdUnits[requestId] = units
	self.exposure.heldUnits += units
	return true
}

func (self *testComputeUsdcAccount) billingRequest(key computeUsdcBillingKey) (operator.Id, error) {
	return self.billingKeyRequestIds[key], nil
}

func (self *testComputeUsdcAccount) reconcile(charge computeUsdcRequestCharge, usage *computeUsdcRequestUsage) bool {
	if charge.key.account != self.ref ||
		computeUsdcReconcileRequest(charge, usage, self.billingRequest) != computeUsdcReconcileMatched {
		return false
	}
	if previous, exists := self.reconciledRequestIds[charge.key.requestId]; exists {
		return previous == charge
	}
	held, exists := self.heldRequestIdUnits[charge.key.requestId]
	if !exists || held < charge.units {
		return false
	}
	delete(self.heldRequestIdUnits, charge.key.requestId)
	self.exposure.heldUnits -= held
	self.exposure.unreflectedUnits += charge.units
	self.reconciledRequestIds[charge.key.requestId] = charge
	self.billingKeyRequestIds[charge.key.billingKey()] = charge.key.requestId
	return true
}

func TestComputeUsdcCapacityUsesOnlyFreshMatchingBalance(t *testing.T) {
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	account := newTestComputeUsdcAccount(ComputeProviderIdReference)
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcBalanceUnavailable) {
		t.Fatalf("missing observation gave %v", err)
	}
	account.readBalance(now.Add(-time.Hour), 12)
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcBalanceUnavailable) {
		t.Fatalf("stale observation gave %v", err)
	}
	account.readBalance(now.Add(time.Nanosecond), 12)
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("future observation gave %v", err)
	}
	account.readBalance(now, -1)
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("negative observation gave %v", err)
	}
	account.readBalance(now, 12)
	account.balance.account.unitId = "different-test-unit"
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("different unit gave %v", err)
	}
	account.readBalance(now, 12)
	account.balance.account.provider = ComputeProviderIdChutes
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("different provider gave %v", err)
	}
	account.readBalance(now, 12)
	account.balance.account.accountId = "other-test-account"
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcInput) {
		t.Fatalf("different account gave %v", err)
	}
	account.readBalance(now, 12)
	if err := account.capacity(now, 12); err != nil {
		t.Fatalf("exact capacity gave %v", err)
	}
	if err := account.capacity(now, 13); !errors.Is(err, errComputeUsdcCapacity) {
		t.Fatalf("insufficient capacity gave %v", err)
	}
	account.exposure.heldUnits = math.MaxInt64
	account.exposure.unreflectedUnits = math.MaxInt64
	if err := account.capacity(now, 1); !errors.Is(err, errComputeUsdcCapacity) {
		t.Fatalf("large outstanding exposure gave %v", err)
	}
}

func TestComputeUsdcFundingCreditRequiresExactAmountAndFreshBalance(t *testing.T) {
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes)
	account.readBalance(now, 5)
	payment := computeUsdcFundingRecord{
		key:                 computeUsdcFundingRef{account: account.ref, railId: "test-rail", reference: "test-credit-ref"},
		expectedCreditUnits: 8,
		paidAt:              now,
	}
	if computeUsdcFundingCreditMatches(now, payment, nil) {
		t.Fatal("a recorded payment alone matched a credit")
	}

	creditedAt := now.Add(time.Minute)
	credit := computeUsdcFundingCredit{key: payment.key, units: 8, creditedAt: creditedAt}
	unknownAmount := payment
	unknownAmount.expectedCreditUnits = 0
	if computeUsdcFundingCreditMatches(creditedAt, unknownAmount, &credit) {
		t.Fatal("credit was matched without an expected account amount")
	}
	for _, variant := range []struct {
		name   string
		change func(*computeUsdcFundingCredit)
	}{
		{name: "different account", change: func(credit *computeUsdcFundingCredit) { credit.key.account.accountId = "another-test-account" }},
		{name: "different unit", change: func(credit *computeUsdcFundingCredit) { credit.key.account.unitId = "another-test-unit" }},
		{name: "different rail", change: func(credit *computeUsdcFundingCredit) { credit.key.railId = "another-test-rail" }},
		{name: "different reference", change: func(credit *computeUsdcFundingCredit) { credit.key.reference = "another-test-reference" }},
		{name: "no credited units", change: func(credit *computeUsdcFundingCredit) { credit.units = 0 }},
		{name: "positive undercredit", change: func(credit *computeUsdcFundingCredit) { credit.units-- }},
		{name: "overcredit", change: func(credit *computeUsdcFundingCredit) { credit.units++ }},
		{name: "credit before payment", change: func(credit *computeUsdcFundingCredit) { credit.creditedAt = now.Add(-time.Second) }},
		{name: "future credit", change: func(credit *computeUsdcFundingCredit) { credit.creditedAt = now.Add(time.Hour) }},
	} {
		refused := credit
		variant.change(&refused)
		if computeUsdcFundingCreditMatches(creditedAt, payment, &refused) {
			t.Errorf("matched %s", variant.name)
		}
	}

	if !computeUsdcFundingCreditMatches(creditedAt, payment, &credit) {
		t.Fatal("matching account credit was refused")
	}
	if err := account.capacity(creditedAt, 6); !errors.Is(err, errComputeUsdcCapacity) {
		t.Fatalf("credit without a new balance granted capacity: %v", err)
	}
	account.readBalance(creditedAt, 13)
	if err := account.capacity(creditedAt, 13); err != nil {
		t.Fatalf("updated account balance gave %v", err)
	}
}

func TestComputeUsdcReconcilesOnlyTheMatchedRequest(t *testing.T) {
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes)
	account.readBalance(now, 10)
	requestId := operator.Id{1}
	if !account.hold(now, requestId, 7) || account.hold(now, requestId, 7) {
		t.Fatal("request hold was refused or duplicated")
	}

	charge := computeUsdcRequestCharge{
		key: computeUsdcRequestRef{
			account:           account.ref,
			railId:            "test-billing-rail",
			requestId:         requestId,
			providerRequestId: "test-provider-request",
		},
		units: 5,
	}
	usage := computeUsdcRequestUsage{key: charge.key, state: ComputeUsageFinished, units: 5}
	if computeUsdcReconcileRequest(charge, nil, account.billingRequest) != computeUsdcReconcileMissing || account.reconcile(charge, nil) {
		t.Fatal("missing record reconciled")
	}
	if computeUsdcReconcileRequest(charge, &usage, nil) != computeUsdcReconcileUnavailable {
		t.Fatal("finished usage matched without a billing claim lookup")
	}
	unavailable := func(computeUsdcBillingKey) (operator.Id, error) {
		return operator.Id{}, errors.New("test billing claim lookup unavailable")
	}
	if computeUsdcReconcileRequest(charge, &usage, unavailable) != computeUsdcReconcileUnavailable {
		t.Fatal("finished usage matched with an unreadable billing claim")
	}
	for _, variant := range []struct {
		name   string
		change func(*computeUsdcRequestUsage)
		want   computeUsdcReconcileResult
	}{
		{name: "unknown", change: func(usage *computeUsdcRequestUsage) { usage.state = ComputeUsageUnknown }, want: computeUsdcReconcileMissing},
		{name: "unfinished", change: func(usage *computeUsdcRequestUsage) { usage.state = ComputeUsageInProgress }, want: computeUsdcReconcilePending},
		{name: "wrong account", change: func(usage *computeUsdcRequestUsage) { usage.key.account.accountId = "other-test-account" }, want: computeUsdcReconcileMismatch},
		{name: "wrong billing rail", change: func(usage *computeUsdcRequestUsage) { usage.key.railId = "other-test-billing-rail" }, want: computeUsdcReconcileMismatch},
		{name: "wrong request", change: func(usage *computeUsdcRequestUsage) { usage.key.requestId = operator.Id{2} }, want: computeUsdcReconcileMismatch},
		{name: "wrong provider id", change: func(usage *computeUsdcRequestUsage) { usage.key.providerRequestId = "another-test-request" }, want: computeUsdcReconcileMismatch},
		{name: "wrong cost", change: func(usage *computeUsdcRequestUsage) { usage.units++ }, want: computeUsdcReconcileMismatch},
	} {
		refused := usage
		variant.change(&refused)
		if got := computeUsdcReconcileRequest(charge, &refused, account.billingRequest); got != variant.want || account.reconcile(charge, &refused) {
			t.Errorf("%s = %v, want %v without reconciliation", variant.name, got, variant.want)
		}
	}
	if err := account.capacity(now, 4); !errors.Is(err, errComputeUsdcCapacity) {
		t.Fatalf("unmatched usage released the reservation: %v", err)
	}
	if !account.reconcile(charge, &usage) || !account.reconcile(charge, &usage) {
		t.Fatal("matching usage or its duplicate was refused")
	}
	conflictingCharge, conflictingUsage := charge, usage
	conflictingCharge.units++
	conflictingUsage.units++
	if account.reconcile(conflictingCharge, &conflictingUsage) {
		t.Fatal("conflicting duplicate replaced the first reconciliation")
	}
	if account.exposure.heldUnits != 0 || account.exposure.unreflectedUnits != 5 {
		t.Fatal("matching usage did not replace the hold exactly once")
	}
	if err := account.capacity(now, 5); err != nil {
		t.Fatalf("matching usage counted twice: %v", err)
	}
	if err := account.capacity(now, 6); !errors.Is(err, errComputeUsdcCapacity) {
		t.Fatalf("reconciliation failed to retain unreflected cost: %v", err)
	}
}

func TestComputeUsdcReconcileRefusesProviderBillingIdReuseInAccountRail(t *testing.T) {
	now := time.Date(2027, time.January, 4, 12, 0, 0, 0, time.UTC)
	account := newTestComputeUsdcAccount(ComputeProviderIdChutes)
	account.readBalance(now, 30)
	firstId, secondId := operator.Id{1}, operator.Id{2}
	if !account.hold(now, firstId, 7) || !account.hold(now, secondId, 7) {
		t.Fatal("setup request holds were refused")
	}
	first := computeUsdcRequestCharge{
		key: computeUsdcRequestRef{
			account:           account.ref,
			railId:            "test-billing-rail",
			requestId:         firstId,
			providerRequestId: "test-provider-request",
		},
		units: 5,
	}
	if !account.reconcile(first, &computeUsdcRequestUsage{key: first.key, state: ComputeUsageFinished, units: first.units}) {
		t.Fatal("initial provider billing claim was refused")
	}
	second := first
	second.key.requestId = secondId
	secondUsage := computeUsdcRequestUsage{key: second.key, state: ComputeUsageFinished, units: second.units}
	if account.reconcile(second, &secondUsage) {
		t.Fatal("another broker request reused a claimed provider billing id")
	}
	if account.heldRequestIdUnits[secondId] != 7 || account.exposure.unreflectedUnits != 5 ||
		account.billingKeyRequestIds[first.key.billingKey()] != firstId {
		t.Fatal("billing id conflict changed the first claim or the second reservation")
	}
	unitChange := second
	unitChange.key.account.unitId = "new-test-usdc-unit"
	unitUsage := secondUsage
	unitUsage.key = unitChange.key
	if computeUsdcReconcileRequest(unitChange, &unitUsage, account.billingRequest) != computeUsdcReconcileMismatch {
		t.Fatal("a unit change reopened a provider billing identity")
	}
	otherAccount := newTestComputeUsdcAccount(ComputeProviderIdChutes)
	otherAccount.ref.accountId = "other-test-account"
	otherAccount.exposure.account = otherAccount.ref
	otherAccount.billingKeyRequestIds = account.billingKeyRequestIds
	otherAccount.readBalance(now, 10)
	thirdId := operator.Id{3}
	other := first
	other.key.account, other.key.requestId = otherAccount.ref, thirdId
	if !otherAccount.hold(now, thirdId, 7) ||
		!otherAccount.reconcile(other, &computeUsdcRequestUsage{key: other.key, state: ComputeUsageFinished, units: other.units}) {
		t.Fatal("an independent account's provider billing identity was refused")
	}
	second.key.railId = "independent-test-billing-rail"
	secondUsage.key = second.key
	if !account.reconcile(second, &secondUsage) {
		t.Fatal("an independent billing scope's provider id was refused")
	}
}
