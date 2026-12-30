//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Kind 19 on a synthetic device. No broker, service token, remote host or real
// provisioning is used. The signed config, sealed action and gate dispatch are real.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The local quote, synthetic approval and one observable provisioning call.
type testEnclaveLaunch struct {
	launch    *EnclaveLauncher
	net       *testEnclaveNet
	vault     *testEnclaveDirectory
	quote     EnclaveLaunchQuote
	runErr    error
	outcomes  bool
	mailboxes int
	// the quoted machine keeps a volume of its own
	persistent bool
	verdict    ComputeDisclosureVerdict
	request    []byte
	deciding   func()
	done       *EnclaveLaunchReview
}

// Replies only from the mutable local offer.
func (self *testEnclaveLaunch) Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error) {
	return self.quote, nil
}

// The signed network's current mailbox count can change during an approval.
func (self *testEnclaveLaunch) QuoteIndexer(ctx context.Context, networkId Id, reserveMonth bool) (EnclaveIndexerQuote, error) {
	if networkId != self.net.networkId {
		return EnclaveIndexerQuote{}, ErrEnclaveIndexerUnavailable
	}
	quote := EnclaveIndexerQuote{
		Tier: enclaveTierPro, Provider: EnclaveProviderCathedral, Shape: EnclaveIndexerShapeFor(nil, self.mailboxes).ShapeId,
		MailboxCount: self.mailboxes, MonthlyNanoUsd: 4_380_000_000, HourNanoUsd: self.quote.HourNanoUsd,
		ReserveOptOut: !reserveMonth, ReserveFunded: true, PinnedHost: true, PersistentVolume: self.persistent, Disclosure: "Synthetic room",
	}
	if reserveMonth {
		quote.ReserveNanoUsd = 4_320_000_000
	}
	return quote, nil
}

// A change of room after the review cannot authorize a different shape.
func TestEnclaveLaunchIndexerShape(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	test.mailboxes = 5
	ctx := t.Context()
	shape, err := test.launch.IndexerShape(ctx)
	if err != nil || shape != "cpu-1" {
		t.Fatal("small network", shape, err)
	}
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Role: "indexer", Shape: shape}
	review, err := test.launch.Plan(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	test.deciding = func() { test.mailboxes++ }
	if err := test.launch.Launch(ctx, spec, *review, SidecarActConfirmed); !errors.Is(err, ErrSidecarEffectNotDone) || test.done != nil {
		t.Fatal("outdated shape reached the provider", err)
	}
	if shape, err := test.launch.IndexerShape(ctx); err != nil || shape != "cpu-2s" {
		t.Fatal("additional mailboxes", shape, err)
	}
	if _, err := newTestEnclaveLaunch(t, false).launch.IndexerShape(ctx); !errors.Is(err, ErrEnclaveIndexerAdmin) {
		t.Fatal("ordinary member received a network quote", err)
	}
}

// The indexer of a Pro network without a compute plan holds the network's store, so it needs a volume; a compute
// plan's indexes the hosted store and needs none.
func TestEnclaveLaunchIndexerHoldsALocalProNetworksStore(t *testing.T) {
	for _, plan := range []struct {
		name       string
		storage    int64
		persistent bool
		offered    bool
		store      bool
	}{
		{name: "a compute plan", storage: -1, offered: true},
		{name: "Pro, no volume", storage: 0},
		{name: "Pro, a volume", storage: 0, persistent: true, offered: true, store: true},
	} {
		test := newTestEnclaveLaunch(t, true)
		test.mailboxes, test.persistent = 5, plan.persistent
		test.launch.device.storage.limits.limits = &QuotaLimits{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: plan.storage}}
		review := &EnclaveLaunchReview{EnclaveId: NewEnclaveId(), Role: "indexer", ReserveMonth: true}
		if err := test.launch.actor(review); err != nil {
			t.Fatal(err)
		}
		offer, err := test.launch.indexerOffer(t.Context(), review)
		if !plan.offered {
			if !errors.Is(err, ErrEnclaveIndexerUnavailable) {
				t.Errorf("%s: %+v, %v", plan.name, offer, err)
			}
			continue
		}
		if err != nil || offer.Store != plan.store {
			t.Errorf("%s: %+v, %v", plan.name, offer, err)
		}
	}
}

// Retain exactly what the approving device was asked to sign. A change
// while waiting for a person can be injected here.
func (self *testEnclaveLaunch) Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
	self.request = bytes.Clone(canonical)
	if self.deciding != nil {
		self.deciding()
	}
	return &bridge.Signed{}, nil
}

// The synthetic host accepts one effect for the reviewed bytes.
func (self *testEnclaveLaunch) Run(ctx context.Context, review EnclaveLaunchReview, canonical []byte, effectKey []byte) ([]byte, error) {
	if self.done != nil || !bytes.Equal(self.request, canonical) || len(effectKey) != sha256.Size {
		return nil, ErrSidecarEffectNotDone
	}
	if !errors.Is(self.runErr, ErrSidecarEffectNotDone) {
		// what this device refuses by itself never reaches the seller
		EnclaveSellerAsked(ctx)
	}
	if self.runErr != nil {
		return nil, self.runErr
	}
	self.done = &review
	return review.EnclaveId.Bytes(), nil
}

// Reconciliation uses the same approved action.
func (self *testEnclaveLaunch) Lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	if self.done == nil || !bytes.Equal(self.request, canonical) {
		return nil, ErrSidecarEffectNotDone
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: self.done.EnclaveId.Bytes()}, nil
}

// Gate dispatch must have the signed decision, the correct risk and all bytes.
func (self *testEnclaveLaunch) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action.Kind != SidecarActionEnclaveCreate || decision == nil || action.Risk != SidecarRiskHigh ||
		!bytes.Equal(self.request, action.Canonical) || action.Effect == nil {
		return ErrSidecarGateDenied
	}
	key := sha256.Sum256(action.Canonical)
	spend := &ApprovalSpend{ApprovalId: testConfigId("launch decision"), Action: action.Canonical, Decisions: [][]byte{[]byte("approved")}}
	ref, err := action.Effect.Run(withApprovalSpend(ctx, spend), key[:])
	if err == nil {
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
	}
	if self.outcomes {
		// as the real gate answers: a failed effect is an outcome, not an error of the gate's
		action.Outcome = approvalOutcomeOfRun(ref, err, false)
		return nil
	}
	return err
}

// A launch that ended before its seller was asked leaves no card of an enclave that never was, though the person had
// approved it (SCOPE-4), and neither does one that the seller refused (ATTACH-16). One whose answer nobody has stays.
func TestEnclaveLaunchLeavesNoCardWhereNobodyWasAsked(t *testing.T) {
	lapsed := &ComputeRemoteLapsedError{Operation: ComputeRemoteEnclaveCreate, Reason: ComputeRemoteLapseTicketUnavailable}
	for _, c := range []struct {
		name   string
		runErr error
		shown  bool
	}{
		{name: "no ticket", runErr: errors.Join(ErrSidecarEffectNotDone, lapsed)},
		{name: "no room at the seller", runErr: &EnclaveCapacityError{}},
		{name: "no answer", runErr: context.DeadlineExceeded, shown: true},
	} {
		test := newTestEnclaveLaunch(t, true)
		test.outcomes, test.runErr = true, c.runErr
		spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Role: "agents", Shape: "cpu-2"}
		review, err := test.launch.Plan(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err == nil {
			t.Fatalf("%s: the launch ended well", c.name)
		}
		if cards := test.launch.startCards(nil, ""); (len(cards) == 1 && cards[0].State == EnclaveStartFailed) != c.shown || !c.shown && len(cards) != 0 {
			t.Errorf("%s: the list shows %+v", c.name, cards)
		}
	}
}

// A start the balance can't cover raises the plan sheet and says why, once for each refusal. A budget's refusal, money
// held by open work and an unanswered broker raise nothing, and only the last leaves the start pending (TIER-1).
func TestEnclaveLaunchBalanceRefusalNeedsCompute(t *testing.T) {
	refused := func(code string, reason string) error {
		return &ComputeServiceError{Route: enclaveCreateRoute, Status: enclaveRefusalStatuses[code], Code: code, Reason: reason}
	}
	for _, c := range []struct {
		runErr  error
		actions []string
		pending bool
	}{
		{runErr: refused("insufficient_quota", InferQuotaReasonBalance), actions: []string{ComputeActionEnclave}},
		{runErr: errors.Join(ErrSidecarEffectNotDone, refused("insufficient_quota", InferQuotaReasonBudget))},
		{runErr: errors.Join(ErrSidecarEffectNotDone, refused("held", ""))},
		{runErr: refused("unavailable", ""), pending: true},
	} {
		test := newTestEnclaveLaunch(t, true)
		test.outcomes, test.runErr = true, c.runErr
		var actions []string
		test.launch.needed = func(action string) { actions = append(actions, action) }
		spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Role: "agents", Shape: "cpu-2"}
		review, err := test.launch.Plan(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		err = test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed)
		if err == nil || errors.Is(err, ErrEnclaveLaunchPending) != c.pending || !c.pending && !errors.Is(err, ErrSidecarEffectNotDone) {
			t.Errorf("%v: launch answered %v", c.runErr, err)
		}
		if !slices.Equal(actions, c.actions) || test.done != nil {
			t.Errorf("%v: raised %v, started %v", c.runErr, actions, test.done)
		}
	}
}

// A start past one of §11.13's limits names it, and when a day's one ends, and leaves nothing pending. A limit this build
// can't name, or a day's with no time, stays the broker's own refusal (IMP-5).
func TestEnclaveLaunchLimitRefusal(t *testing.T) {
	now := time.Date(2031, time.January, 31, 22, 30, 0, 0, time.UTC)
	for _, c := range []struct {
		body string
		says string
	}{
		{body: `{"code":"rate_limited","reason":"enclaves"}`, says: "enclave limit reached, stop another enclave or an idle import first"},
		{body: `{"code":"rate_limited","reason":"starts","retry_after_ms":5400000}`, says: "daily start limit reached, retry at 2031-02-01T00:00:00Z"},
		{body: `{"code":"rate_limited","reason":"failed_starts","retry_after_ms":5400000}`, says: "daily limit of failed starts reached, retry at 2031-02-01T00:00:00Z"},
		{body: `{"code":"rate_limited","reason":"starts"}`},
		{body: `{"code":"rate_limited","reason":"another"}`},
		{body: `{"code":"rate_limited"}`},
	} {
		refused := enclaveRefusal(enclaveCreateRoute, http.StatusTooManyRequests, []byte(c.body), DefaultInferSettings().ComputeServiceRefusalWordMaxByteCount)
		if refused == nil {
			t.Errorf("%s was not read", c.body)
			continue
		}
		err := enclaveLimitRefused(refused, now)
		var limit *EnclaveLimitError
		if errors.As(err, &limit) != (c.says != "") || c.says != "" && err.Error() != c.says || !errors.Is(err, refused) {
			t.Errorf("%s: %v, want %q", c.body, err, c.says)
		}
		test := newTestEnclaveLaunch(t, true)
		test.outcomes, test.runErr = true, err
		spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Role: "agents", Shape: "cpu-2"}
		review, err := test.launch.Plan(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		err = test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed)
		if err == nil || errors.Is(err, ErrEnclaveLaunchPending) != (c.says == "") || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: launch answered %v", c.body, err)
		}
	}
	unavailable := error(&ComputeServiceError{Route: enclaveCreateRoute, Status: http.StatusServiceUnavailable, Code: "unavailable"})
	if err := enclaveLimitRefused(unavailable, now); err != unavailable {
		t.Errorf("another refusal reads as a limit: %v", err)
	}
}

// A provider with no machine for the start leaves nothing pending, and the refusal says so with what to do next
// (ATTACH-16, QD-1698).
func TestEnclaveLaunchCapacityRefusal(t *testing.T) {
	const says = "the provider has no machine open to a new enclave, so nothing started; try again later or choose another provider"
	refused := enclaveRefusal(enclaveCreateRoute, http.StatusServiceUnavailable, []byte(`{"code":"capacity"}`), DefaultInferSettings().ComputeServiceRefusalWordMaxByteCount)
	if refused == nil {
		t.Fatal("the refusal was not read")
	}
	err := enclaveLimitRefused(refused, time.Date(2031, time.January, 31, 22, 30, 0, 0, time.UTC))
	var capacity *EnclaveCapacityError
	if !errors.As(err, &capacity) || err.Error() != says || !errors.Is(err, refused) {
		t.Fatalf("the refusal reads as %v", err)
	}
	test := newTestEnclaveLaunch(t, true)
	test.outcomes, test.runErr = true, err
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Role: "agents", Shape: "cpu-2"}
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err == nil || errors.Is(err, ErrEnclaveLaunchPending) || !strings.Contains(err.Error(), says) {
		t.Errorf("the launch answered %v", err)
	}
}

// A launch and an import's Get both say what stopped a start that never happened, and are pending only where the effect
// isn't known, with what kept it from being known (IMP-4).
func TestEnclaveLaunchOutcome(t *testing.T) {
	stopped := errors.Join(ErrSidecarEffectNotDone, ErrProgramImportChanged)
	unproven := &EnclaveUnprovenStartError{Try: 1, TryMaxCount: 3, cause: ErrEnclaveEvidenceInvalid}
	spent := &EnclaveUnprovenStartError{Try: 3, TryMaxCount: 3, cause: ErrEnclaveEvidenceInvalid}
	for _, c := range []struct {
		outcome *SidecarOutcome
		want    error
		says    string
	}{
		{outcome: &SidecarOutcome{State: ApprovalOutcomeDone}},
		{outcome: &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: stopped}, want: stopped, says: stopped.Error()},
		{outcome: &SidecarOutcome{State: ApprovalOutcomeNotDone}, want: ErrEnclaveLaunchPending, says: ErrEnclaveLaunchPending.Error()},
		{outcome: &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: ErrComputeServiceAnswer}, want: ErrEnclaveLaunchPending,
			says: ErrEnclaveLaunchPending.Error() + ": " + ErrComputeServiceAnswer.Error()},
		{outcome: &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: unproven}, want: ErrEnclaveEvidenceInvalid,
			says: "the new machine did not prove that it runs this enclave, so it was destroyed and nothing is running (try 1 of 3); start the enclave again"},
		{outcome: &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: spent}, want: ErrEnclaveEvidenceInvalid,
			says: "the new machine did not prove that it runs this enclave, so it was destroyed and nothing is running (try 3 of 3); remove the enclave and create a new one"},
		{want: ErrEnclaveLaunchPending, says: ErrEnclaveLaunchPending.Error()},
	} {
		err := enclaveLaunchOutcome(c.outcome)
		if !errors.Is(err, c.want) || errors.Is(err, ErrComputeServiceAnswer) || err != nil && err.Error() != c.says {
			t.Errorf("%+v: %v, want %q", c.outcome, err, c.says)
		}
	}
}

// A real test config and the existing in-memory member settings world.
func newTestEnclaveLaunch(t *testing.T, owner bool) *testEnclaveLaunch {
	t.Helper()
	testStandInsOnly(t)
	net := newTestEnclaveNet(t)
	// Compile both features into the signed base that the real grant
	// reader will use. A non-owner can create only in a Team.
	if !owner {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId("enclave team directory").Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
		})
	}
	sign := func(purpose string, kind bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{Body: body, SignerId: net.owner.sidecarId.Bytes(), Signature: net.owner.signingKey().Sign(purpose, kind, body), Type: uint32(kind)}, nil
	}
	head, err := configHeadWithAuthFeatures(testConfigHead(t, net.testConfigNet), sign, AuthFeatureEnclaves|AuthFeatureComputePolicy|AuthFeatureEnclaveMail)
	if err != nil {
		t.Fatal(err)
	}
	settings, _, err := head.ServiceSettings()
	if err != nil {
		t.Fatal(err)
	}
	next := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(next))] = settings
	net.writerFold(net.owner, head, net.n)
	deviceId := net.sponsorDevice.sidecarId
	if owner {
		deviceId = net.owner.sidecarId
	}
	memberId, ok := configRowMember(net.log.State().SidecarRow(deviceId))
	if !ok {
		t.Fatal("test member missing")
	}
	world := newTestEnclaveStoreWorld()
	world.authority.members[deviceId] = memberId
	world.authority.consented[deviceId], world.authority.approvalCapable[deviceId] = true, true
	world.authority.vaults[memberId] = world.vaultId
	store, directory := testEnclaveDirectoryStore(t, world, deviceId)
	device := newSidecarBase(nil, cheapKeychainSettings())
	clock := newMailReceiverTestClock()
	clock.now = time.UnixMilli(net.timeMs)
	device.clock = clock
	test := &testEnclaveLaunch{
		net: net, vault: directory,
		quote: EnclaveLaunchQuote{Provider: EnclaveProviderCathedral, HourNanoUsd: 6_000_000},
		verdict: ComputeDisclosureVerdict{Id: EnclaveCathedralDisclosureId, Asks: true, Scope: ComputeDisclosureScopePerson,
			Version: 2, Acknowledged: 2, Covered: true},
	}
	test.launch = &EnclaveLauncher{
		device: device, store: store, host: test,
		state: func() (*ConfigState, error) { return net.log.State(), nil },
		check: func(context.Context, string, string) (*ComputeDisclosureVerdict, error) { return &test.verdict, nil },
		seal: func(ctx context.Context, clear *protocol.CanonicalAction, detail *protocol.CanonicalActionDetail5) (*StoredCanonicalAction, error) {
			return NewSealedCanonicalAction5(clear, detail, testConfigSealKey(testActionDetailGeneration), net.log.State().NetworkId(), testActionDetailRandom())
		},
		// a device that can look at the reader itself (TestADeviceThatCantLookRentsNoEnclaveForTheMail has another)
		mailOpen: func() bool { return true },
		mailOn:   func(context.Context) (bool, error) { return true, nil },
	}
	t.Cleanup(device.InstallGate(test))
	t.Cleanup(device.RegisterEffectLookup(SidecarActionEnclaveCreate, test.Lookup))
	return test
}

// The sealed name and role, clear price and exact reservation are the ones
// shown before the person confirmed. No Cathedral trust label is invented.
func TestEnclaveLaunchBindsPriceReserveAndRole(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "indexer"}
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || review.ReserveNanoUsd != 4_320_000_000 || !review.ReserveMonth || review.Incarnation != 1 {
		t.Fatal("review", review, err)
	}
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if test.done == nil || *test.done != *review || bytes.Contains(test.request, []byte("studio")) {
		t.Fatal("wrong effect or cleartext name")
	}
	stored, err := ParseStoredCanonicalAction(test.request)
	if err != nil {
		t.Fatal(err)
	}
	fields := stored.Action.GetEnclave()
	if !bytes.Equal(fields.GetEnclaveId(), review.EnclaveId.Bytes()) || fields.GetIncarnation() != 1 ||
		fields.GetProvider() != EnclaveProviderCathedral || fields.GetLabel() != "" ||
		fields.GetReserveNanoUsd() != review.ReserveNanoUsd || fields.GetPricePerHour() != uint64(review.HourNanoUsd) {
		t.Fatal("wrong signed terms")
	}
	detail, err := OpenCanonicalActionDetail5(stored, review.NetworkId, func(generation uint64) *EvsRepoKey {
		return testConfigSealKey(generation)
	})
	if err != nil || detail.GetName() != spec.Name || detail.GetRole() != approvalComputeDetailRoleIndexer {
		t.Fatal("sealed name and role", err)
	}
}

// Only a current acknowledgment of the as-offered version qualifies. A previous
// version's grace and an offer claiming a TEE both fail before any decision.
func TestEnclaveCathedralAsOfferedNeedsItsDisclosure(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1"}
	test.verdict.Version, test.verdict.Acknowledged = 1, 1
	if _, err := test.launch.Plan(t.Context(), spec); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatal("old policy", err)
	}
	test.verdict.Version = 2
	test.verdict.InGrace = true
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || !review.NeedsDisclosure || review.ReserveMonth {
		t.Fatal("expected personal acknowledgment", review, err)
	}
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatal("accepted previous disclosure", err)
	}
	test.verdict.InGrace, test.verdict.Acknowledged = false, 2
	test.quote.Label = "AP"
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveShapeUnoffered) || test.request != nil {
		t.Fatal("accepted Cathedral with a trust label", err)
	}
	test.quote.Label = ""
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err != nil || test.done == nil {
		t.Fatal("personal acknowledgment was lost", err)
	}
}

// A member may not set up an indexer. Neither an unconfirmed request nor a
// changed price can reach a provider. Recheck even after the approval returned.
func TestEnclaveLaunchRechecksActorAndPrice(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1", Role: "indexer"}
	if _, err := test.launch.Plan(t.Context(), spec); !errors.Is(err, ErrEnclaveIndexerAdmin) {
		t.Fatal("ordinary member chose indexer", err)
	}
	spec.Role = "agents"
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActUnconfirmed); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatal("unconfirmed request", err)
	}
	test.quote.HourNanoUsd++
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveLaunchChanged) || test.request != nil {
		t.Fatal("new price before approval", err)
	}
	test.quote.HourNanoUsd--
	test.deciding = func() { test.quote.HourNanoUsd++ }
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveLaunchChanged) ||
		!errors.Is(err, ErrSidecarEffectNotDone) || test.request == nil || test.done != nil {
		t.Fatal("new price during approval", err)
	}
}

// A keeper defaults to reserving a month, but an explicit opt-out remains
// off on the signed action. Only the exact stopped incarnation may start.
func TestEnclaveLaunchStartRechecksStoppedIncarnation(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.save(t, test.net.sponsorDevice.sidecarId, file.EnclaveId, file.Name)
	test.vault.put(EnclaveSettingsPath(file.EnclaveId), test.net.sponsorDevice.sidecarId, data)
	test.quote.StoppedIncarnation = file.Incarnations[0].Incarnation
	spec := EnclaveLaunchSpec{Name: file.Name, StartId: file.EnclaveId}
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || !review.ReserveMonth || !review.Keeper || review.Incarnation != test.quote.StoppedIncarnation+1 {
		t.Fatal("keeper start", review, err)
	}
	off := false
	spec.ReserveMonth = &off
	review, err = test.launch.Plan(t.Context(), spec)
	if err != nil || review.ReserveMonth || review.ReserveNanoUsd != 0 {
		t.Fatal("explicit opt-out", review, err)
	}
	test.quote.StoppedIncarnation++
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveLaunchChanged) || test.request != nil {
		t.Fatal("raced start", err)
	}
	// a new review follows the room a cut off launch left at the broker, by its number, and nothing below the settings'
	if raised, err := test.launch.Plan(t.Context(), spec); err != nil || raised.Incarnation != review.Incarnation+1 {
		t.Fatal("a start after a room the settings never named", raised, err)
	}
	for _, stopped := range []uint64{0, ^uint64(0)} {
		kept := test.quote.StoppedIncarnation
		test.quote.StoppedIncarnation = stopped
		if refused, err := test.launch.Plan(t.Context(), spec); !errors.Is(err, ErrEnclaveLaunchChanged) {
			t.Fatal("a start after incarnation", stopped, refused, err)
		}
		test.quote.StoppedIncarnation = kept
	}
	test.quote.StoppedIncarnation--
	// this process made the enclave itself: its later start is no launch on its way, which the list would never lose
	test.launch.starts.add(EnclaveLaunchReview{EnclaveId: file.EnclaveId, Name: file.Name, Incarnation: 1}, 0)
	test.launch.starts.end(file.EnclaveId, nil, "", 1)
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if shown := test.launch.starts.shown(1); len(shown) != 0 {
		t.Fatalf("a started enclave is on its way for good: %+v", shown)
	}
	stored, err := ParseStoredCanonicalAction(test.request)
	if err != nil || stored.Action.GetEnclave().GetReserveMonth() != 2 || stored.Action.GetEnclave().GetReserveNanoUsd() != 0 {
		t.Fatal("opt-out did not reach kind 19", err)
	}
}

// A direct ends with the incarnation its approval named (§11.8): the start that follows is reviewed and signed at auto,
// and the write that claims its incarnation takes the direct and its key out of the settings, so the new machine leaves
// by URnetwork's network until its sponsor approves another direct. A row before it still holds the enclave.
func TestEnclaveLaunchStartEndsADirect(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	key := sha256.Sum256([]byte("the direct's approval"))
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	file.Egress, file.EgressOffEffectKey = string(EnclaveEgressDirect), hex.EncodeToString(key[:])
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.save(t, test.net.sponsorDevice.sidecarId, file.EnclaveId, file.Name)
	test.vault.put(EnclaveSettingsPath(file.EnclaveId), test.net.sponsorDevice.sidecarId, data)
	test.quote.StoppedIncarnation = file.Incarnations[0].Incarnation
	spec := EnclaveLaunchSpec{Name: file.Name, StartId: file.EnclaveId}
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || review.Egress != string(EnclaveEgressAuto) || review.Incarnation != test.quote.StoppedIncarnation+1 {
		t.Fatalf("the start of a direct enclave: %+v, %v", review, err)
	}
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	stored, err := ParseStoredCanonicalAction(test.request)
	if err != nil || stored.Action.GetEgressMode() != uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO) {
		t.Fatalf("the signed start: %v, %v", stored, err)
	}

	// what both provisioners write with the next incarnation's name
	file.endDirect()
	if _, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings()); err != nil {
		t.Fatal(err)
	}
	if file.Egress != string(EnclaveEgressAuto) || file.EgressOffEffectKey != "" {
		t.Fatalf("the settings of the next incarnation: %s, %q", file.Egress, file.EgressOffEffectKey)
	}
	next := NewId()
	if state := enclaveEgressStateIn(nil, file.EnclaveId, next, file); state.Mode != EnclaveEgressAuto {
		t.Errorf("the next incarnation leaves by %s", state.Mode)
	}
	none := []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(file.EnclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}
	if state := enclaveEgressStateIn(none, file.EnclaveId, next, file); state.Mode != EnclaveEgressNone {
		t.Errorf("the next incarnation leaves by %s under its sponsor's none", state.Mode)
	}
}

// Publishing a config head is a broader permission than administering
// network mail. An IT admin still cannot request the indexer role.
func TestEnclaveLaunchRefusesItAdminIndexer(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	net := test.net
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, ItAdmins: [][]byte{net.member.Bytes()},
	})
	if !net.log.State().IsConfigWriter(net.sponsorDevice.sidecarId) {
		t.Fatal("expected an IT admin config writer")
	}
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "indexer", Shape: "cpu-1", Role: "indexer"}
	if _, err := test.launch.Plan(t.Context(), spec); !errors.Is(err, ErrEnclaveIndexerAdmin) || test.request != nil {
		t.Fatal("an IT admin reached indexer approval", err)
	}
}

// Seller selection is part of the quote request and cannot be silently
// replaced at review or while the person decides.
func TestEnclaveLaunchSelectedProvider(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	spec := EnclaveLaunchSpec{Name: "studio", Shape: "cpu-1", Provider: "another"}
	if _, err := test.launch.Plan(t.Context(), spec); !errors.Is(err, ErrEnclaveLaunchChanged) {
		t.Fatal("price from a different seller", err)
	}
	spec.Provider = EnclaveProviderCathedral
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || review.Provider != spec.Provider {
		t.Fatal("selected seller", review, err)
	}
	test.quote.Provider = "replacement"
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveLaunchChanged) || test.request != nil {
		t.Fatal("a seller change reached approval", err)
	}
}

// Bind offers to the same synthetic host that counts approval and launch.
type testEnclaveMachineHost struct {
	*testEnclaveLaunch
	shapes []*EnclaveShape
}

// Return the host's own slice to exercise copy isolation.
func (self *testEnclaveMachineHost) EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error) {
	return self.shapes, nil
}

// A display preference confers no attestation and never changes a label.
func TestLabelUnchanged(t *testing.T) {
	test := newTestEnclaveLaunch(t, false)
	host := &testEnclaveMachineHost{testEnclaveLaunch: test}
	test.launch.host = host
	if _, err := test.launch.Machines(t.Context()); !errors.Is(err, ErrEnclaveNoProvider) {
		t.Fatal("offered an unverified machine", err)
	}
	host.shapes = []*EnclaveShape{
		{Provider: "first", ShapeId: "cpu-4", Label: "A1", Cpu: ComputePolicyCpuTdx},
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-1"},
		{Provider: "second", ShapeId: "cpu-2", Label: "AP", Cpu: ComputePolicyCpuSnp},
		{Provider: "third", ShapeId: "cpu-8", Label: "A1", Cpu: ComputePolicyCpuSnp},
	}
	offers, err := test.launch.Machines(t.Context())
	if err != nil || len(offers) != len(host.shapes) {
		t.Fatal(offers, err)
	}
	for i, original := range []int{2, 3, 0, 1} {
		if *offers[i] != *host.shapes[original] || offers[i] == host.shapes[original] {
			t.Fatalf("offer %d changed or exposed its catalog", i)
		}
	}
	host.shapes[1].Label = "A1"
	if _, err := test.launch.Machines(t.Context()); !errors.Is(err, ErrEnclaveShapeUnoffered) {
		t.Fatal("upgraded an unattested room", err)
	}
	if test.request != nil || test.done != nil {
		t.Fatal("a listing attempted an approval or launch")
	}
}

// QD-2123 applies only to a proven implicit floor. The policy view's
// normal AP default stays in force for every other provider.
func TestEnclaveLaunchImplicitFloor(t *testing.T) {
	if !cathedralPolicyAllows(nil, "cpu-2") || !cathedralPolicyAllows(&protocol.AclComputeRows{}, "cpu-2") {
		t.Fatal("absent compute block or floor")
	}
	if NewComputePolicyView(nil, true).EnclaveFloor() != ComputeLabelAp {
		t.Fatal("changed ordinary floor")
	}
	for _, floor := range []protocol.ComputeAssurance{
		protocol.ComputeAssurance_COMPUTE_ASSURANCE_NONE, protocol.ComputeAssurance_COMPUTE_ASSURANCE_AP,
		protocol.ComputeAssurance_COMPUTE_ASSURANCE_A1, protocol.ComputeAssurance_COMPUTE_ASSURANCE_A2, protocol.ComputeAssurance(99),
	} {
		if cathedralPolicyAllows(&protocol.AclComputeRows{EnclaveAssuranceFloor: floor}, "cpu-2") {
			t.Fatal("ignored configured floor", floor)
		}
	}
	rows := &protocol.AclComputeRows{EnclaveShapes: []string{"cpu-1"}}
	if !cathedralPolicyAllows(rows, "cpu-1") || cathedralPolicyAllows(rows, "cpu-2") || cathedralPolicyAllows(nil, "") {
		t.Fatal("shape list")
	}
	id := NewId()
	local := &AclLocalPolicy{HasDocument: true, Rules: []AclLocalRule{{RuleId: id, Shapes: []string{"cpu-2"}}, {RuleId: NewId()}}}
	if !enclaveLocalShapeAllowed(local, id, "cpu-2") || enclaveLocalShapeAllowed(local, id, "cpu-1") || enclaveLocalShapeAllowed(local, NewId(), "cpu-2") {
		t.Fatal("crossed local shape permissions")
	}
	local.Rules = append(local.Rules, AclLocalRule{RuleId: id})
	if enclaveLocalShapeAllowed(local, id, "cpu-2") {
		t.Fatal("duplicate rule")
	}
}

// A real authenticated enclaves-only base makes no create grant. A
// missing projection is never proof of a blank policy or an owner.
func TestEnclaveLaunchNoPolicyProof(t *testing.T) {
	net := newTestEnclaveNet(t)
	for _, state := range []*ConfigState{nil, net.log.State()} {
		if _, err := state.CathedralLaunchRule(net.owner.sidecarId, "cpu-1", false, aclTestNow); err == nil {
			t.Fatal("accepted absent permission")
		}
	}
	f := newTestEnclaveLaunch(t, true)
	spec := EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1"}
	plan, err := f.launch.Plan(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	f.launch.state = func() (*ConfigState, error) { return net.log.State(), nil }
	if f.launch.Launch(t.Context(), spec, *plan, SidecarActConfirmed) == nil || f.request != nil || f.done != nil {
		t.Fatal("stale grant reached spend")
	}
}

// A policy an Owner saved replaces the rules a network starts with, so nobody creates an enclave until it names
// compute:enclave, and the refusal says that it is the policy's.
func TestEnclaveLaunchSavedPolicy(t *testing.T) {
	for policy, allowed := range map[string]bool{
		`{"grants": [{"src": ["autogroup:member"], "dst": ["mail:*"], "allow": ["listen"]}]}`:          false,
		`{"grants": [{"src": ["autogroup:member"], "dst": ["compute:enclave"], "allow": ["create"]}]}`: true,
		// a rule that names shapes creates those alone, and hides no other rule that names this one
		`{"grants": [{"src": ["autogroup:member"], "dst": ["compute:enclave"], "allow": ["create"], "shapes": ["cpu-2"]}]}`: false,
		`{"grants": [
			{"src": ["autogroup:member"], "dst": ["compute:enclave"], "allow": ["create"], "shapes": ["cpu-2"]},
			{"src": ["autogroup:member"], "dst": ["compute:enclave"], "allow": ["create"], "shapes": ["cpu-1"]}
		]}`: true,
	} {
		net := newTestEnclaveLaunch(t, true).net
		head, err := testConfigHead(t, net.testConfigNet).WithFile(ConfigHeadPolicyPath, []byte(policy))
		if err != nil {
			t.Fatal(err)
		}
		document, err := ParseAclPolicy([]byte(policy))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := AclPolicyRuleKeys(document)
		if err != nil {
			t.Fatal(err)
		}
		rules := &protocol.ConfigRuleTable{}
		// the last rule has the last id, so the evaluation meets the ones before it first
		for i, key := range keys {
			ruleId := NewId()
			ruleId[0] = byte(i)
			rules.Rules = append(rules.Rules, &protocol.ConfigRuleId{CanonicalSha256: key.CanonicalSha256[:], RuleId: ruleId.Bytes()})
		}
		if head, err = head.WithFile(ConfigHeadRulesPath, testConfigMarshal(t, rules)); err != nil {
			t.Fatal(err)
		}
		sign := func(purpose string, kind bridge.SignedType, body []byte) (*bridge.Signed, error) {
			return &bridge.Signed{Body: body, SignerId: net.owner.sidecarId.Bytes(), Signature: net.owner.signingKey().Sign(purpose, kind, body), Type: uint32(kind)}, nil
		}
		// no base clears a feature that the one before it turned on (newTestEnclaveLaunch)
		if head, err = configHeadWithAuthFeatures(head, sign, AuthFeatureEnclaves|AuthFeatureComputePolicy|AuthFeatureEnclaveMail); err != nil {
			t.Fatal(err)
		}
		settings, _, err := head.ServiceSettings()
		if err != nil {
			t.Fatal(err)
		}
		net.source.settings[[sha256.Size]byte(testConfigHeadSha256(net.log.State().Base().GetConfigVersion()+1))] = settings
		net.writerFold(net.owner, head, net.n)
		rule, err := net.log.State().CathedralLaunchRule(net.owner.sidecarId, "cpu-1", false, time.UnixMilli(net.timeMs))
		if allowed && (err != nil || rule == (Id{})) || !allowed && !errors.Is(err, ErrSidecarActionPolicy) {
			t.Errorf("under %s: rule %v, %v", policy, rule, err)
		}
	}
}
