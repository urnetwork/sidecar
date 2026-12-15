package computeservice

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A gate's results pass until the earliest of them, and any absent one passes nothing.
func TestComputeCatalogGateUntil(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	for _, tc := range []struct {
		name    string
		results []time.Time
		want    time.Time
	}{
		{name: "no results"},
		{name: "the account alone", results: []time.Time{at.Add(time.Hour), {}}},
		{name: "the technical check alone", results: []time.Time{{}, at.Add(time.Hour)}},
		{name: "both, the earlier expiry", results: []time.Time{at.Add(2 * time.Hour), at.Add(time.Hour)}, want: at.Add(time.Hour)},
		{name: "one result", results: []time.Time{at.Add(time.Hour)}, want: at.Add(time.Hour)},
	} {
		if got := ComputeCatalogGateUntil(tc.results...); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Settings that hold no catalog version are refused.
func TestComputeBrokerSettingsHoldACatalogVersion(t *testing.T) {
	settings := DefaultComputeBrokerSettings()
	if settings.CatalogVersionsHeld != 2 || settings.Validate() != nil {
		t.Fatalf("the defaults hold %d versions: %v", settings.CatalogVersionsHeld, settings.Validate())
	}
	settings.CatalogVersionsHeld = 0
	if err := settings.Validate(); err == nil {
		t.Fatal("settings holding no version validated")
	}
}

// Under a production policy a pinned TEE provider's rows are built only while its own production gate passes at the
// build's clock; a staging policy asks no gate; every refusal is logged under its fixed reason alone.
func TestCatalogTeeProductionGateDecidesVisibility(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	passUntil := func(until time.Time) ComputeCatalogTeeEligibility {
		return func(_ context.Context, _ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
			if provider.Id != string(testCatalogTeeProvider) {
				return time.Time{}
			}
			return until
		}
	}
	for _, tc := range []struct {
		name        string
		staging     bool
		eligibility ComputeCatalogTeeEligibility
		listed      bool
	}{
		{name: "no gate installed"},
		{name: "the gate fails", eligibility: passUntil(time.Time{})},
		{name: "the gate expires at the build's clock", eligibility: passUntil(at)},
		{name: "the gate answers for no pinned provider", eligibility: func(context.Context, *sidecar.ComputePolicy, *sidecar.ComputePolicyProvider) time.Time {
			return time.Time{}
		}},
		{name: "the gate passes", eligibility: passUntil(at.Add(time.Hour)), listed: true},
		{name: "a staging policy asks no gate", staging: true, listed: true},
	} {
		func() {
			policy := testCatalogSignedTeePolicy(t, at, tc.staging, nil)
			job := newTestCatalogJob(t, policy, nil)
			job.job.args.TeeEligibility = tc.eligibility
			tee := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)
			tee.ServingCodeUnmeasured = true
			job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, tee),
				testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)))
			answer := job.store.newest(t).Answer
			if testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
				t.Fatalf("%s: the direct control disappeared", tc.name)
			}
			row := testCatalogModel(answer, string(testCatalogTeeProvider), testCatalogTeePart)
			log := job.log.text()
			if !tc.listed {
				if row != nil || !strings.Contains(log, computeCatalogTeeEligibilityReason) || strings.Contains(log, testCatalogTeeId) {
					t.Fatalf("%s: a TEE row was built without its production gate, or its refusal named it: %v", tc.name, row)
				}
				return
			}
			if row == nil || row.GetLabel() != string(sidecar.ComputeLabelAp) || !row.GetServingCodeUnmeasured() ||
				row.GetProviderModelId() != testCatalogTeeId || strings.Contains(log, computeCatalogTeeEligibilityReason) {
				t.Fatalf("%s: the eligible pinned row was not built as signed: %v", tc.name, row)
			}
		}()
	}
}

// TEEP-11's catalog legs on synthetic inputs: Chutes' rows stay out of the production catalog while either of K-112's
// results is absent or the signed policy has no line for it, join at the next build once a signed policy update pins it
// and both results pass, with no change to the broker's code or a device's, and leave every reply at once when a
// result fails or expires, the next hourly read taking them out of the stored catalog too.
func TestCatalogTeeChutesJoinsBySignedPolicyAndGateAlone(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	// signed policies that stay current through the test's three days
	lasting := func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		policy.NotAfterMs = at.Add(72 * time.Hour).UnixMilli()
		p.Profiles[0].ExpiresMs = at.Add(72 * time.Hour).UnixMilli()
	}
	withoutChutes := testCatalogVerifiedTeePolicy(t, at, func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		lasting(policy, p)
		p.Id = "teetest"
	})
	pinsChutes := testCatalogVerifiedTeePolicy(t, at, func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		lasting(policy, p)
		policy.Version++
		p.Id = string(ComputeProviderIdChutes)
	})
	// K-112's two independent results, each the instant its verification stops being current, zero while absent
	var account, technical time.Time
	gateCalls := 0
	gate := func(_ context.Context, _ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
		gateCalls++
		if provider.Id != string(ComputeProviderIdChutes) {
			return time.Time{}
		}
		return ComputeCatalogGateUntil(account, technical)
	}
	chutesModel := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)
	chutesModel.ServingCodeUnmeasured = true
	reads := []*computeProviderCatalogRead{
		testCatalogCheckedRead(t, ComputeProviderIdChutes, chutesModel),
		testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)),
	}

	// Refused at a build while either result is absent, and while the policy has no line for Chutes.
	for _, refused := range []struct {
		name               string
		policy             *sidecar.ComputePolicy
		account, technical time.Time
		reason             string
	}{
		{name: "the account alone", policy: pinsChutes, account: at.Add(time.Hour), reason: computeCatalogTeeEligibilityReason},
		{name: "the technical check alone", policy: pinsChutes, technical: at.Add(time.Hour), reason: computeCatalogTeeEligibilityReason},
		{name: "no signed line", policy: withoutChutes, account: at.Add(time.Hour), technical: at.Add(time.Hour), reason: computeCatalogTeePolicyReason},
	} {
		account, technical = refused.account, refused.technical
		job := newTestCatalogJob(t, refused.policy, nil)
		job.job.args.TeeEligibility = gate
		job.run(reads...)
		answer := job.store.newest(t).Answer
		if testCatalogModel(answer, string(ComputeProviderIdChutes), testCatalogTeePart) != nil ||
			testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
			t.Fatalf("%s: Chutes' row was built, or the direct control was not", refused.name)
		}
		if log := job.log.text(); !strings.Contains(log, refused.reason) || strings.Contains(log, testCatalogTeeId) {
			t.Fatalf("%s: the refusal was not logged under its fixed reason alone", refused.name)
		}
	}

	// One broker through the transition: its job and its GET route, configured once.
	account, technical = at.Add(48*time.Hour), at.Add(25*time.Hour)
	policy := withoutChutes
	job := newTestCatalogJob(t, nil, nil)
	job.job.args.Policy = func() *sidecar.ComputePolicy { return policy }
	job.job.args.TeeEligibility = gate
	fixture := newComputeFixture(t, &computeFixtureOptions{
		handlers:     map[string]ComputeHandler{ComputeRouteCatalog: serveComputeCatalog},
		catalogStore: job.store,
		editDeps: func(deps *ComputeEngineDeps) {
			deps.Policy = func() *sidecar.ComputePolicy { return policy }
		},
	})
	fixture.engine.SetCatalogTeeEligibility(gate)
	advance := func(duration time.Duration) {
		job.clock.Advance(duration)
		fixture.clock.AdvanceTo(job.clock.Now())
	}
	get := func(step string) *protocol.InferCatalogAnswer {
		t.Helper()
		response := fixture.serve(http.MethodGet, "/v1/catalog", fixture.token(), "", nil)
		if response.Code != http.StatusOK {
			t.Fatalf("%s: the catalog answered %d", step, response.Code)
		}
		answer := &protocol.InferCatalogAnswer{}
		if err := proto.Unmarshal(response.Body.Bytes(), answer); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
			t.Fatalf("%s: the direct control left the reply", step)
		}
		return answer
	}
	chutesRow := func(answer *protocol.InferCatalogAnswer) *protocol.InferCatalogModel {
		return testCatalogModel(answer, string(ComputeProviderIdChutes), testCatalogTeePart)
	}

	job.run(reads...)
	if chutesRow(job.store.newest(t).Answer) != nil || chutesRow(get("before the policy update")) != nil {
		t.Fatal("Chutes was listed before a signed policy pinned it")
	}
	// The signed policy update reaches the broker between builds: the standing version stands (§6.3), adding nothing.
	advance(time.Hour)
	policy = pinsChutes
	job.run(reads...)
	if version := job.store.newest(t); version.Version != 1 || chutesRow(version.Answer) != nil {
		t.Fatalf("an hourly read added Chutes to version %d", version.Version)
	}
	// The next build, a day after the standing version, lists it as the policy signs it, with AP's limit.
	advance(DefaultComputeBrokerSettings().CatalogRebuildInterval - time.Hour)
	job.run(reads...)
	built := job.store.newest(t)
	row := chutesRow(built.Answer)
	if built.Version != 2 || row == nil || row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE ||
		row.GetLabel() != string(sidecar.ComputeLabelAp) || !row.GetServingCodeUnmeasured() || row.GetProviderModelId() != testCatalogTeeId ||
		row.GetHost() != "" || row.GetReceiverHotkey() != "" || len(row.GetTargets()) != 0 {
		t.Fatalf("the build after the update did not list Chutes as signed: version %d, %v", built.Version, row)
	}
	if served := chutesRow(get("after the build")); served == nil || !proto.Equal(served, row) {
		t.Fatal("the reply did not list the built Chutes row")
	}
	if reason := fixture.engine.computeCatalogTeeRefusal(context.Background(), row); reason != "" {
		t.Fatalf("an admission would refuse the eligible row: %s", reason)
	}

	// A failed result withdraws it from the next reply, though the stored version still lists it, and its return
	// restores it.
	advance(10 * time.Minute)
	account = time.Time{}
	if chutesRow(get("the account check failed")) != nil {
		t.Fatal("a reply listed Chutes after its account check failed")
	}
	if reason := fixture.engine.computeCatalogTeeRefusal(context.Background(), row); reason != computeCatalogTeeEligibilityReason {
		t.Fatalf("an admission would take the row after its account check failed: %q", reason)
	}
	if chutesRow(job.store.newest(t).Answer) == nil {
		t.Fatal("a reply's filter changed the stored version")
	}
	account = at.Add(48 * time.Hour)
	if chutesRow(get("the account check passed again")) == nil {
		t.Fatal("the reply did not restore Chutes once both results passed again")
	}

	// The technical result expires: every reply leaves the row out from that instant, and the next hourly read takes it
	// out of the stored catalog under the fixed reason.
	advance(technical.Sub(job.clock.Now()))
	if chutesRow(get("the technical check expired")) != nil {
		t.Fatal("a reply listed Chutes once its technical check expired")
	}
	job.run(reads...)
	pruned := job.store.newest(t)
	if pruned.Version != 3 || chutesRow(pruned.Answer) != nil || testCatalogModel(pruned.Answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
		t.Fatalf("the hourly read did not take Chutes out: version %d", pruned.Version)
	}
	if log := job.log.text(); !strings.Contains(log, computeCatalogTeeEligibilityReason) || strings.Contains(log, testCatalogTeeId) {
		t.Fatal("the withdrawal was not logged under its fixed reason alone")
	}
	if gateCalls == 0 {
		t.Fatal("no boundary asked the gate")
	}
}

// A stored TEE row the build could not have written, one with a direct route or a label other than the signed one, is
// left out of every reply, and a direct row never passes the TEE admission check.
func TestCatalogTeeReplyRefusesMisroutedAndMislabeledRows(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	policy := testCatalogVerifiedTeePolicy(t, at, nil)
	job := newTestCatalogTeeJob(t, policy, nil)
	tee := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)
	tee.ServingCodeUnmeasured = true
	job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, tee),
		testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)))
	stored := job.store.newest(t)
	row := testCatalogModel(stored.Answer, string(testCatalogTeeProvider), testCatalogTeePart)
	direct := testCatalogModel(stored.Answer, string(ComputeProviderIdSaygm), "plain-model")
	if row == nil || direct == nil {
		t.Fatal("the starting catalog lacks its TEE or direct row")
	}
	fixture := newComputeFixture(t, &computeFixtureOptions{editDeps: func(deps *ComputeEngineDeps) {
		deps.Policy = func() *sidecar.ComputePolicy { return policy }
	}})
	fixture.engine.SetCatalogTeeEligibility(testCatalogTeeGatesPass)
	if reason := fixture.engine.computeCatalogTeeRefusal(context.Background(), row); reason != "" {
		t.Fatalf("the built row was refused: %s", reason)
	}
	if reason := fixture.engine.computeCatalogTeeRefusal(context.Background(), direct); reason == "" {
		t.Fatal("a direct row passed the TEE admission check")
	}
	for _, tc := range []struct {
		name   string
		change func(row *protocol.InferCatalogModel)
	}{
		{name: "a host", change: func(row *protocol.InferCatalogModel) { row.Host = "provider.example" }},
		{name: "a receiver", change: func(row *protocol.InferCatalogModel) { row.ReceiverHotkey = "synthetic-receiver" }},
		{name: "a target", change: func(row *protocol.InferCatalogModel) {
			row.Targets = []*protocol.InferCatalogTarget{{Method: http.MethodPost, Path: "/v1/chat/completions"}}
		}},
		{name: "a higher label", change: func(row *protocol.InferCatalogModel) { row.Label = string(sidecar.ComputeLabelA1) }},
		{name: "no serving-code limit", change: func(row *protocol.InferCatalogModel) { row.ServingCodeUnmeasured = false }},
	} {
		changed := proto.Clone(row).(*protocol.InferCatalogModel)
		tc.change(changed)
		answer := &protocol.InferCatalogAnswer{Version: stored.Version, Models: []*protocol.InferCatalogModel{changed, direct}}
		view := computeCatalogReadPolicyView(context.Background(), func() *sidecar.ComputePolicy { return policy }, testCatalogTeeGatesPass, fixture.clock.Now)
		view.filter(answer)
		if len(answer.GetModels()) != 1 || !proto.Equal(answer.GetModels()[0], direct) {
			t.Errorf("%s: a reply kept the TEE row", tc.name)
		}
		if reason := fixture.engine.computeCatalogTeeRefusal(context.Background(), changed); reason != computeCatalogTeePolicyReason {
			t.Errorf("%s: an admission would take the row: %q", tc.name, reason)
		}
	}
}

// Version 0's hold (TEE-LAUNCH-M12B: the launch takes one TEE provider passing its own production gate) on a production
// policy that pins two TEE providers: while neither gate passes the catalog lists no TEE row and its direct rows stand,
// and a provider whose gate passes joins alone, whichever it is.
func TestCatalogTeeLaunchHoldsUntilAProviderQualifies(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	// the part is the id as §6.3 normalizes it, which the policy pins
	const chutesPart, chutesId = "held-model", "Held_Model"
	policy := testCatalogVerifiedTeePolicy(t, at, func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		profile := *p.Profiles[0]
		profile.Id = "synthetic-chute-profile"
		chutes := *p
		chutes.Id = string(ComputeProviderIdChutes)
		chutes.Models = []*sidecar.ComputePolicyModel{{Model: chutesPart, ProviderModelId: chutesId}}
		chutes.Profiles = []*sidecar.ComputePolicyProfile{&profile}
		policy.Providers = append(policy.Providers, &chutes)
		// the fixture's disclosure for its TEE provider, which the helper renames after this change
		for _, disclosure := range slices.Clone(policy.Disclosures) {
			if disclosure.Id == "inference:teetest" {
				copied := *disclosure
				copied.Id = "inference:" + chutes.Id
				policy.Disclosures = append(policy.Disclosures, &copied)
			}
		}
	})
	teeModel := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)
	teeModel.ServingCodeUnmeasured = true
	chutesModel := testCatalogProviderModel(chutesId, sidecar.ComputeLabelAp, 1, 2, 1)
	chutesModel.ServingCodeUnmeasured = true
	reads := []*computeProviderCatalogRead{
		testCatalogCheckedRead(t, testCatalogTeeProvider, teeModel),
		testCatalogCheckedRead(t, ComputeProviderIdChutes, chutesModel),
		testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)),
	}
	rows := []struct {
		provider ComputeProviderId
		part     string
	}{{testCatalogTeeProvider, testCatalogTeePart}, {ComputeProviderIdChutes, chutesPart}}
	for _, tc := range []struct {
		name    string
		passing []ComputeProviderId
	}{
		{name: "neither provider qualifies"},
		{name: "Chutes alone qualifies", passing: []ComputeProviderId{ComputeProviderIdChutes}},
		{name: "the other TEE provider alone qualifies", passing: []ComputeProviderId{testCatalogTeeProvider}},
		{name: "both qualify", passing: []ComputeProviderId{ComputeProviderIdChutes, testCatalogTeeProvider}},
	} {
		job := newTestCatalogJob(t, policy, nil)
		job.job.args.TeeEligibility = func(_ context.Context, _ *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
			if slices.Contains(tc.passing, ComputeProviderId(provider.Id)) {
				return at.Add(time.Hour)
			}
			return time.Time{}
		}
		job.run(reads...)
		answer := job.store.newest(t).Answer
		if testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
			t.Fatalf("%s: the direct control disappeared", tc.name)
		}
		for _, row := range rows {
			listed := testCatalogModel(answer, string(row.provider), row.part) != nil
			if listed != slices.Contains(tc.passing, row.provider) {
				t.Fatalf("%s: %s's row listed: %v", tc.name, row.provider, listed)
			}
		}
		log := job.log.text()
		if held := len(tc.passing) < len(rows); held != strings.Contains(log, computeCatalogTeeEligibilityReason) ||
			strings.Contains(log, testCatalogTeeId) || strings.Contains(log, chutesId) {
			t.Fatalf("%s: the hold was not logged under its fixed reason alone", tc.name)
		}
	}
}

// The engine's own Chutes gate (ComputeEngine.ChutesUsdcGateUntil, K-112's two results) is the eligibility a compute
// host installs at each catalog boundary. With no K-112 authorities or account installed, as no deployment has yet, a
// production policy's signed Chutes line leaves every reply at once and the stored catalog at the next hourly read, under
// the fixed reason alone, while the direct rows stand.
func TestCatalogTeeEngineChutesGateHoldsChutesUntilK112(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	policy := testCatalogVerifiedTeePolicy(t, at, func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		p.Id = string(ComputeProviderIdChutes)
	})
	chutesModel := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)
	chutesModel.ServingCodeUnmeasured = true
	reads := []*computeProviderCatalogRead{
		testCatalogCheckedRead(t, ComputeProviderIdChutes, chutesModel),
		testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)),
	}
	// a version built while a gate passed Chutes, as a deployment holds once its gate lapses
	job := newTestCatalogTeeJob(t, policy, nil)
	job.run(reads...)
	listed := job.store.newest(t)
	row := testCatalogModel(listed.Answer, string(ComputeProviderIdChutes), testCatalogTeePart)
	if row == nil {
		t.Fatal("the passing gate's build did not list Chutes")
	}

	fixture := newComputeFixture(t, &computeFixtureOptions{
		handlers:     map[string]ComputeHandler{ComputeRouteCatalog: serveComputeCatalog},
		catalogStore: job.store,
		editDeps: func(deps *ComputeEngineDeps) {
			deps.Policy = func() *sidecar.ComputePolicy { return policy }
		},
	})
	fixture.engine.SetCatalogTeeEligibility(fixture.engine.ChutesUsdcGateUntil)
	response := fixture.serve(http.MethodGet, "/v1/catalog", fixture.token(), "", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("the catalog answered %d", response.Code)
	}
	answer := &protocol.InferCatalogAnswer{}
	if err := proto.Unmarshal(response.Body.Bytes(), answer); err != nil {
		t.Fatal(err)
	}
	if testCatalogModel(answer, string(ComputeProviderIdChutes), testCatalogTeePart) != nil ||
		testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
		t.Fatal("the reply listed Chutes without K-112's results, or dropped the direct control")
	}
	if reason := fixture.engine.computeCatalogTeeRefusal(context.Background(), row); reason != computeCatalogTeeEligibilityReason {
		t.Fatalf("an admission would take Chutes' row without K-112's results: %q", reason)
	}

	job.job.args.TeeEligibility = fixture.engine.ChutesUsdcGateUntil
	job.clock.Advance(time.Hour)
	job.run(reads...)
	pruned := job.store.newest(t)
	if pruned.Version != listed.Version+1 || testCatalogModel(pruned.Answer, string(ComputeProviderIdChutes), testCatalogTeePart) != nil ||
		testCatalogModel(pruned.Answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
		t.Fatalf("the hourly read under the engine's gate kept Chutes: version %d", pruned.Version)
	}
	if log := job.log.text(); !strings.Contains(log, computeCatalogTeeEligibilityReason) || strings.Contains(log, testCatalogTeeId) {
		t.Fatal("the hold was not logged under its fixed reason alone")
	}
}
