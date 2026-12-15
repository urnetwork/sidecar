package computeservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testCatalogTeeProvider = ComputeProviderIdEngy
	testCatalogTeePart     = "pinned-model"
	testCatalogTeeId       = "Pinned_Model"
)

func testCatalogCheckedRead(t *testing.T, provider ComputeProviderId, models ...*ComputeProviderModel) *computeProviderCatalogRead {
	t.Helper()
	read := testCatalogRead(provider, 1_000_000_000, models...)
	if err := computeProviderCheckCatalog(provider, read.Catalog, DefaultComputeProviderSettings()); err != nil {
		t.Fatal(err)
	}
	return read
}

// Every TEE provider's production gate passing for a year past the clock's start, as a deployment's verified gates
// answer once the provider's gate passes.
func testCatalogTeeGatesPass(context.Context, *sidecar.ComputePolicy, *sidecar.ComputePolicyProvider) time.Time {
	return sidecartest.DefaultClockStart().Add(365 * 24 * time.Hour)
}

// A catalog job over policy whose TEE providers' production gates pass (testCatalogTeeGatesPass).
func newTestCatalogTeeJob(t testing.TB, policy *sidecar.ComputePolicy, sections []*computeCatalogSection) *testCatalogJob {
	job := newTestCatalogJob(t, policy, sections)
	job.job.args.TeeEligibility = testCatalogTeeGatesPass
	return job
}

// The synthetic TEE policy, its provider renamed to testCatalogTeeProvider and pinning one model, changed by change and
// signed under the production namespace with a synthetic release key, verified at at.
func testCatalogVerifiedTeePolicy(t *testing.T, at time.Time, change func(*sidecar.ComputePolicy, *sidecar.ComputePolicyProvider)) *sidecar.ComputePolicy {
	t.Helper()
	return testCatalogSignedTeePolicy(t, at, false, change)
}

// testCatalogVerifiedTeePolicy's policy, signed under the staging namespace where staging is set.
func testCatalogSignedTeePolicy(t *testing.T, at time.Time, staging bool, change func(*sidecar.ComputePolicy, *sidecar.ComputePolicyProvider)) *sidecar.ComputePolicy {
	t.Helper()
	namespace := sidecar.ComputePolicyNamespace
	if staging {
		namespace = sidecar.ComputePolicyStagingNamespace
	}
	fixture, err := os.ReadFile("../testdata/attest/policy/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy sidecar.ComputePolicy
	if err := json.Unmarshal(fixture, &policy); err != nil {
		t.Fatal(err)
	}
	policy.NotAfterMs = at.Add(8 * time.Hour).UnixMilli()
	provider := policy.Provider("teetest")
	if provider == nil || len(provider.Profiles) != 1 {
		t.Fatal("missing synthetic TEE provider and profile")
	}
	fixtureProvider := provider.Id
	provider.Id = string(testCatalogTeeProvider)
	provider.Models = []*sidecar.ComputePolicyModel{{Model: testCatalogTeePart, ProviderModelId: testCatalogTeeId}}
	provider.Profiles[0].ExpiresMs = at.Add(4 * time.Hour).UnixMilli()
	policy.Direct.LimitedUse = []string{"directtest-test-model-35b"}
	if change != nil {
		change(&policy, provider)
	}
	for _, custody := range policy.Custody {
		if custody.Provider == fixtureProvider {
			custody.Provider = provider.Id
		}
	}
	for _, disclosure := range policy.Disclosures {
		if disclosure.Id == "inference:"+fixtureProvider {
			disclosure.Id = "inference:" + provider.Id
		}
	}
	document, err := json.Marshal(&policy)
	if err != nil {
		t.Fatal(err)
	}
	newSigner := func(text string) ssh.Signer {
		t.Helper()
		seed := sha256.Sum256([]byte(text))
		signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	release := newSigner("synthetic broker catalog release")
	key := newSigner("synthetic broker catalog policy")
	certificate := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           "broker-catalog-test",
		ValidPrincipals: []string{namespace},
		ValidAfter:      uint64(at.Add(-time.Hour).Unix()),
		ValidBefore:     uint64(at.Add(24 * time.Hour).Unix()),
	}
	if err := certificate.SignCert(rand.Reader, release); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := sidecar.ComputeSshsigSign(rand.Reader, signer, namespace, document)
	if err != nil {
		t.Fatal(err)
	}
	verifier := sidecar.NewComputePolicyBuilder(&sidecar.ComputePolicyBuilderArgs{
		Staging:     staging,
		ReleaseKeys: []ssh.PublicKey{release.PublicKey()},
		Clock:       sidecartest.NewFakeClock(at),
	})
	verified, err := verifier.Verify(document, signature, certificate)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestCatalogTeeBuildRequiresVerifiedCoverage(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	promiseA1 := func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		p.Label = sidecar.ComputeLabelA1
	}
	for _, tc := range []struct {
		name   string
		change func(*sidecar.ComputePolicy, *sidecar.ComputePolicyProvider)
		input  sidecar.ComputeLabel
		id     string
		want   sidecar.ComputeLabel
		// the adapter reports its serving code unmeasured whatever its label
		unmeasured bool
		// the fixed reason a refused row is logged under, computeCatalogTeePolicyReason where empty
		reason string
	}{
		{name: "AP disclosure from policy", input: sidecar.ComputeLabelA1, want: sidecar.ComputeLabelAp},
		{name: "A1 from policy", input: sidecar.ComputeLabelA1, want: sidecar.ComputeLabelA1, change: promiseA1},
		{name: "A1 promised over an AP offer", input: sidecar.ComputeLabelAp, change: promiseA1, reason: computeCatalogTeeIsolationReason},
		{name: "A1 promised over unmeasured serving code", input: sidecar.ComputeLabelA1, unmeasured: true, change: promiseA1,
			reason: computeCatalogTeeIsolationReason},
		{name: "exact upstream id", id: "PINNED_MODEL"},
		{name: "exact model part", change: func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			p.Models[0].Model = "different-model"
		}},
		{name: "exact provider", change: func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			p.Id = "catalogother"
		}},
		{name: "no profile", change: func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			p.Profiles = []*sidecar.ComputePolicyProfile{}
		}},
		{name: "profile revoked", change: func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			policy.Revoked.Profiles = append(policy.Revoked.Profiles, p.Profiles[0].Id)
		}},
		{name: "a second live profile", want: sidecar.ComputeLabelAp, change: func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			policy.Revoked.Profiles = append(policy.Revoked.Profiles, p.Profiles[0].Id)
			live := *p.Profiles[0]
			live.Id = "another-synthetic-profile"
			p.Profiles = append(p.Profiles, &live)
		}},
		{name: "profile expires at now", change: func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			p.Profiles[0].ExpiresMs = at.UnixMilli()
		}},
		{name: "policy expires at now", change: func(policy *sidecar.ComputePolicy, _ *sidecar.ComputePolicyProvider) {
			policy.NotAfterMs = at.UnixMilli()
		}},
		{name: "unsigned fields"},
		{name: "no policy"},
	} {
		func() {
			policy := testCatalogVerifiedTeePolicy(t, at, tc.change)
			switch tc.name {
			case "unsigned fields":
				var unsigned sidecar.ComputePolicy
				if err := json.Unmarshal(policy.Document(), &unsigned); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				policy = &unsigned
			case "no policy":
				policy = nil
			}
			id := tc.id
			if id == "" {
				id = testCatalogTeeId
			}
			input := tc.input
			if input == "" {
				input = sidecar.ComputeLabelAp
			}
			model := testCatalogProviderModel(id, input, 1, 2, 1)
			model.ServingCodeUnmeasured = input == sidecar.ComputeLabelAp || tc.unmeasured
			job := newTestCatalogTeeJob(t, policy, nil)
			job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, model),
				testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)))
			answer := job.store.newest(t).Answer
			if direct := testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model"); direct == nil ||
				direct.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT {
				t.Fatalf("%s: the direct control disappeared", tc.name)
			}
			row := testCatalogModel(answer, string(testCatalogTeeProvider), testCatalogTeePart)
			if tc.want == "" {
				if row != nil || len(answer.GetModels()) != 1 {
					t.Fatalf("%s: published a model without current verified coverage", tc.name)
				}
				reason := tc.reason
				if reason == "" {
					reason = computeCatalogTeePolicyReason
				}
				log := job.log.text()
				if !strings.Contains(log, reason) || strings.Contains(log, id) {
					t.Fatalf("%s: the refusal did not use the fixed reason", tc.name)
				}
				return
			}
			if row == nil || row.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE ||
				row.GetProviderModelId() != id || row.GetLabel() != string(tc.want) ||
				row.GetServingCodeUnmeasured() != (tc.want == sidecar.ComputeLabelAp) {
				t.Fatalf("%s: published TEE metadata differs from the signed policy", tc.name)
			}
		}()
	}
}

func TestCatalogTeeSuppressesContradictoryDirectRows(t *testing.T) {
	const unpinnedId = "Unpinned_Model"
	at := sidecartest.DefaultClockStart()
	for _, expires := range []time.Time{at.Add(time.Hour), at} {
		job := newTestCatalogJob(t, nil, nil)
		read := testCatalogCheckedRead(t, testCatalogTeeProvider,
			testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelNone, 1, 2, 1),
			testCatalogProviderModel(unpinnedId, sidecar.ComputeLabelNone, 1, 2, 1))
		direct := testCatalogCheckedRead(t, ComputeProviderIdSaygm,
			testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1))
		job.run(read, direct)
		first := job.store.newest(t).Answer
		if len(first.GetModels()) != 3 {
			t.Fatal("the starting direct controls did not publish")
		}
		want := testCatalogModel(first, string(ComputeProviderIdSaygm), "plain-model")
		policy := testCatalogVerifiedTeePolicy(t, at, func(policy *sidecar.ComputePolicy, _ *sidecar.ComputePolicyProvider) {
			policy.NotAfterMs = expires.UnixMilli()
		})
		job.job.args.Policy = func() *sidecar.ComputePolicy { return policy }
		// The stored rows of the newly verified TEE provider are ineligible even when its adapter cannot read.
		job.run(&computeProviderCatalogRead{Provider: testCatalogTeeProvider, Err: errors.New("synthetic read failed")}, direct)
		// A fresh build reaches the same decision for an adapter's false direct labels.
		fresh := newTestCatalogTeeJob(t, policy, nil)
		fresh.run(read, direct)
		for _, checked := range []*testCatalogJob{job, fresh} {
			answer := checked.store.newest(t).Answer
			if len(answer.GetModels()) != 1 || want == nil || !proto.Equal(answer.GetModels()[0], want) {
				t.Fatal("the check should exclude the contradictory rows and preserve the unrelated direct row")
			}
			if log := checked.log.text(); !strings.Contains(log, computeCatalogDirectTeeReason) || strings.Contains(log, unpinnedId) {
				t.Fatal("the direct refusal did not use the fixed reason")
			}
		}
	}
}

// A production gate's answer belongs to the exact policy it saw. A second copy of the same verified snapshot
// works. A different signed document at the same version, a namespace change or a missing confirmation does not.
func TestCatalogTeeGateConfirmsPolicyIdentity(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	first := testCatalogVerifiedTeePolicy(t, at, nil)
	same := *first
	updated := testCatalogVerifiedTeePolicy(t, at, func(policy *sidecar.ComputePolicy, _ *sidecar.ComputePolicyProvider) {
		policy.NotAfterMs = at.Add(7 * time.Hour).UnixMilli()
	})
	staging := testCatalogSignedTeePolicy(t, at, true, nil)
	var unsigned sidecar.ComputePolicy
	if err := json.Unmarshal(first.Document(), &unsigned); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		next   *sidecar.ComputePolicy
		expiry bool
		cancel bool
		want   sidecar.ComputeLabel
	}{
		{name: "same policy", next: first, want: sidecar.ComputeLabelAp},
		{name: "same signed bytes", next: &same, want: sidecar.ComputeLabelAp},
		{name: "same version, different document", next: updated},
		{name: "different namespace", next: staging},
		{name: "unsigned", next: &unsigned},
		{name: "unavailable"},
		{name: "canceled during confirmation", next: first, cancel: true},
		{name: "gate expires during confirmation", next: first, expiry: true},
	} {
		reads := 0
		asked := map[string]bool{}
		until := at.Add(time.Hour)
		now := at
		current := first
		ctx, cancel := context.WithCancel(context.Background())
		view := computeCatalogReadPolicyView(ctx, func() *sidecar.ComputePolicy {
			reads++
			if tc.expiry && reads == 2 {
				now = until
			}
			if tc.cancel && reads == 2 {
				cancel()
			}
			return current
		}, func(_ context.Context, policy *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
			if reads != 1 || policy != first || provider != first.Provider(provider.Id) || asked[provider.Id] {
				t.Fatalf("%s: expected one gate per provider from the initial snapshot", tc.name)
			}
			asked[provider.Id] = true
			current = tc.next
			return until
		}, func() time.Time { return now })
		cancel()
		label, _ := view.teeLabel(view.teeProvider(testCatalogTeeProvider), testCatalogTeePart, testCatalogTeeId)
		if reads != 2 || len(asked) != len(first.Providers) || label != tc.want || view.given != computeCatalogVerifiedPolicy(tc.next) {
			t.Fatalf("%s: got %d reads, %d gates and label %q", tc.name, reads, len(asked), label)
		}
		if tc.want == "" && !tc.expiry && len(view.eligibleUntils) != 0 {
			t.Fatalf("%s: retained gate results after a policy change", tc.name)
		}
		direct := &protocol.InferCatalogModel{Provider: string(testCatalogTeeProvider), Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT}
		if view.refusal(direct) != computeCatalogDirectTeeReason {
			t.Fatalf("%s: the original TEE provider was eligible for Direct fallback", tc.name)
		}
	}
}

// A policy transition reserves the TEE ids from both snapshots in a build and in an existing catalog. Neither
// provider's model names may appear in normalization diagnostics.
func TestCatalogTeeGateReservesProvidersFromBothPolicies(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	current := testCatalogVerifiedTeePolicy(t, at, nil)
	next := testCatalogVerifiedTeePolicy(t, at, func(policy *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		policy.Version++
		provider.Id = string(ComputeProviderIdChutes)
	})
	view := computeCatalogReadPolicyView(context.Background(), func() *sidecar.ComputePolicy { return current },
		func(context.Context, *sidecar.ComputePolicy, *sidecar.ComputePolicyProvider) time.Time {
			current = next
			return at.Add(time.Hour)
		}, func() time.Time { return at })
	args := &computeCatalogBuildArgs{Policy: view, Settings: DefaultComputeBrokerSettings(), InferSettings: sidecar.DefaultInferSettings()}
	for _, provider := range []ComputeProviderId{testCatalogTeeProvider, ComputeProviderIdChutes} {
		read := testCatalogCheckedRead(t, provider,
			testCatalogProviderModel("Private_Model", sidecar.ComputeLabelNone, 1, 2, 1),
			testCatalogProviderModel("private-model", sidecar.ComputeLabelNone, 1, 2, 1),
			testCatalogProviderModel("other-model", sidecar.ComputeLabelNone, 1, 2, 1))
		rows, faults := computeCatalogProviderModels(read, args, view)
		if len(rows) != 0 || len(faults) != 3 || faults[0] != computeCatalogTeeNameReason ||
			faults[1] != computeCatalogTeeNameReason || faults[2] != computeCatalogDirectTeeReason {
			t.Fatal("expected two redacted collisions and a Direct refusal for each TEE provider")
		}
		row := &protocol.InferCatalogModel{Provider: string(provider), Kind: protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT}
		if view.refusal(row) != computeCatalogDirectTeeReason {
			t.Fatal("a TEE provider in one of the snapshots was allowed a Direct row")
		}
	}
}

func TestCatalogTeePrunesFailedReadsAgainstCurrentPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*sidecar.ComputePolicy, *sidecar.ComputePolicyProvider)
	}{
		{name: "model pin changed", change: func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			p.Models[0].ProviderModelId = "replacement-model"
		}},
		{name: "profile revoked", change: func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			policy.Revoked.Profiles = append(policy.Revoked.Profiles, p.Profiles[0].Id)
		}},
		{name: "signed label changed", change: func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
			p.Label = sidecar.ComputeLabelA1
		}},
		{name: "policy unavailable"},
	} {
		func() {
			at := sidecartest.DefaultClockStart()
			policy := testCatalogVerifiedTeePolicy(t, at, nil)
			sections := []*computeCatalogSection{{name: "search", build: func(context.Context, *ComputeCatalogSectionArgs) ([]byte, error) {
				return []byte("synthetic search section"), nil
			}}}
			job := newTestCatalogTeeJob(t, policy, sections)
			calls := 0
			job.job.args.Policy = func() *sidecar.ComputePolicy {
				calls++
				return policy
			}
			tee := testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)
			plain := testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)
			direct := testCatalogCheckedRead(t, ComputeProviderIdSaygm, plain)
			failed := &computeProviderCatalogRead{Provider: testCatalogTeeProvider, Err: errors.New("synthetic read failed")}
			job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, tee), direct)
			first := job.store.newest(t)
			if len(first.Answer.GetModels()) != 2 || len(first.Answer.GetSections()) != 1 {
				t.Fatalf("%s: missing starting TEE, direct or Search coverage", tc.name)
			}
			job.clock.Advance(time.Hour)
			job.run(failed, direct)
			if same := job.store.newest(t); same.Version != first.Version || !proto.Equal(same.Answer, first.Answer) {
				t.Fatalf("%s: a failed read discarded covered prices", tc.name)
			}
			job.clock.Advance(time.Hour)
			policy = nil
			if tc.change != nil {
				policy = testCatalogVerifiedTeePolicy(t, job.clock.Now(), func(policy *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
					policy.Version++
					tc.change(policy, p)
				})
			}
			job.run(failed, direct)
			versions, err := job.store.Newest(context.Background(), 2)
			if err != nil || len(versions) != 2 {
				t.Fatalf("%s: missing previous and current versions: %v", tc.name, err)
			}
			newest := versions[0]
			if newest.Version != first.Version+1 || !newest.PublishedTime.Equal(job.clock.Now()) ||
				len(newest.Answer.GetModels()) != 1 || testCatalogModel(newest.Answer, string(testCatalogTeeProvider), testCatalogTeePart) != nil ||
				!proto.Equal(testCatalogModel(newest.Answer, string(ComputeProviderIdSaygm), "plain-model"), testCatalogModel(first.Answer, string(ComputeProviderIdSaygm), "plain-model")) ||
				len(newest.Answer.GetSections()) != 1 || !proto.Equal(newest.Answer.GetSections()[0], first.Answer.GetSections()[0]) ||
				versions[1].Version != first.Version || !proto.Equal(versions[1].Answer, first.Answer) {
				t.Fatalf("%s: the prune changed unrelated prices, Search or the previous version", tc.name)
			}
			// Three runs and two publications. Each gate adds a confirmation, except when the final run and
			// publication see no policy and ask no gate.
			wantCalls := 10
			if policy == nil {
				wantCalls = 8
			}
			if calls != wantCalls {
				t.Fatalf("%s: policy callback ran %d times, want %d", tc.name, calls, wantCalls)
			}
		}()
	}
}

func TestCatalogTeeUsesPolicyTimeAfterReads(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	expires := at.Add(time.Minute)
	policy := testCatalogVerifiedTeePolicy(t, at, func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		p.Profiles[0].ExpiresMs = expires.UnixMilli()
	})
	var sectionTime time.Time
	sections := []*computeCatalogSection{{name: "search", build: func(_ context.Context, args *ComputeCatalogSectionArgs) ([]byte, error) {
		sectionTime = args.Now
		return []byte("synthetic search section"), nil
	}}}
	job := newTestCatalogTeeJob(t, policy, sections)
	readPrices := job.job.readPrices
	job.job.readPrices = func(ctx context.Context, now time.Time) ([]*computeProviderCatalogRead, error) {
		if !now.Equal(at) {
			t.Fatal("the price read time changed")
		}
		job.clock.AdvanceTo(expires)
		return readPrices(ctx, now)
	}
	job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)))
	version := job.store.newest(t)
	if len(version.Answer.GetModels()) != 0 {
		t.Fatal("published a row whose profile expired during the reads")
	}
	if !version.PublishedTime.Equal(at) || version.Answer.GetPublishedMs() != at.UnixMilli() || !sectionTime.Equal(at) {
		t.Fatal("the later policy time changed price or Search timestamps")
	}
}

func TestCatalogTeePruneDropsAdapterKindChanges(t *testing.T) {
	const steadyTeeId = "Steady_Model"
	policy := testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
		p.Models = append(p.Models, &sidecar.ComputePolicyModel{Model: "steady-model", ProviderModelId: steadyTeeId})
	})
	job := newTestCatalogTeeJob(t, policy, nil)
	steadyDirect := testCatalogProviderModel("steady-direct", sidecar.ComputeLabelNone, 1, 2, 1)
	job.run(testCatalogCheckedRead(t, testCatalogTeeProvider,
		testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1),
		testCatalogProviderModel(steadyTeeId, sidecar.ComputeLabelAp, 1, 2, 1)),
		testCatalogCheckedRead(t, ComputeProviderIdSaygm, steadyDirect,
			testCatalogProviderModel("switching-direct", sidecar.ComputeLabelNone, 1, 2, 1)))
	first := job.store.newest(t)
	if len(first.Answer.GetModels()) != 4 {
		t.Fatal("the two changing rows and two controls must start published")
	}
	job.clock.Advance(time.Hour)
	job.run(testCatalogCheckedRead(t, testCatalogTeeProvider,
		testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelNone, 1, 2, 1),
		testCatalogProviderModel(steadyTeeId, sidecar.ComputeLabelA1, 1, 2, 1)),
		testCatalogCheckedRead(t, ComputeProviderIdSaygm, steadyDirect,
			testCatalogProviderModel("switching-direct", sidecar.ComputeLabelAp, 1, 2, 1)))
	versions, err := job.store.Newest(context.Background(), 2)
	if err != nil || len(versions) != 2 {
		t.Fatalf("missing previous and current versions: %v", err)
	}
	current := versions[0]
	tee := testCatalogModel(current.Answer, string(testCatalogTeeProvider), "steady-model")
	direct := testCatalogModel(current.Answer, string(ComputeProviderIdSaygm), "steady-direct")
	if current.Version != first.Version+1 || len(current.Answer.GetModels()) != 2 || tee == nil || direct == nil ||
		!proto.Equal(tee, testCatalogModel(first.Answer, string(testCatalogTeeProvider), "steady-model")) ||
		!proto.Equal(direct, testCatalogModel(first.Answer, string(ComputeProviderIdSaygm), "steady-direct")) ||
		!proto.Equal(versions[1].Answer, first.Answer) {
		t.Fatal("retain the exact stored prices for stable kinds and omit both kind changes")
	}
	if strings.Count(job.log.text(), computeCatalogAdapterKindReason) != 2 {
		t.Fatal("both adapter kind changes must use the fixed reason")
	}
}

func TestCatalogTeeBuildRedactsWithheldModelNames(t *testing.T) {
	const knownId = "Known_Private"
	const untrustedId = "Untrusted_Private"
	const malformedId = "%^&()"
	const directId = "Direct_Debug"
	policy := testCatalogVerifiedTeePolicy(t, sidecartest.DefaultClockStart(), nil)
	job := newTestCatalogTeeJob(t, policy, nil)
	known := testCatalogCheckedRead(t, testCatalogTeeProvider,
		testCatalogProviderModel(knownId, sidecar.ComputeLabelNone, 1, 2, 1),
		testCatalogProviderModel("known-private", sidecar.ComputeLabelNone, 1, 2, 1))
	job.run(known, testCatalogCheckedRead(t, ComputeProviderIdSaygm,
		testCatalogProviderModel(untrustedId, sidecar.ComputeLabelAp, 1, 2, 1),
		testCatalogProviderModel("untrusted-private", sidecar.ComputeLabelNone, 1, 2, 1),
		testCatalogProviderModel(malformedId, sidecar.ComputeLabelAp, 1, 2, 1),
		testCatalogProviderModel(directId, sidecar.ComputeLabelNone, 1, 2, 1),
		testCatalogProviderModel("direct-debug", sidecar.ComputeLabelNone, 1, 2, 1)))
	log := job.log.text()
	if len(job.store.newest(t).Answer.GetModels()) != 0 || strings.Count(log, computeCatalogTeeNameReason) != 5 ||
		!strings.Contains(log, directId) || !strings.Contains(log, "collides as direct-debug") {
		t.Fatal("expected fixed TEE reasons and the established unrelated direct collision reason")
	}
	for _, name := range []string{knownId, "known-private", untrustedId, "untrusted-private", malformedId, string(testCatalogTeeProvider)} {
		if strings.Contains(log, name) {
			t.Fatal("a withheld provider or model identifier leaked through name validation")
		}
	}

	// A provider-wide normalization refusal also withholds its slug.
	bounded := newTestCatalogTeeJob(t, policy, nil)
	settings := *bounded.job.inferSettings
	settings.ProviderModelIdMaxCount = 1
	bounded.job.inferSettings = &settings
	bounded.run(known)
	if log := bounded.log.text(); !strings.Contains(log, computeCatalogTeeNameReason) || strings.Contains(log, string(testCatalogTeeProvider)) {
		t.Fatal("a provider-wide normalization refusal leaked the verified TEE slug")
	}
}

func TestCatalogTeePublicationRechecksPolicyAndClock(t *testing.T) {
	for _, tc := range []struct {
		name       string
		expiry     bool
		duringGate bool
	}{
		{name: "revocation after build"},
		{name: "expiry after build", expiry: true},
		{name: "revocation during the publication gate", duringGate: true},
	} {
		func() {
			at := sidecartest.DefaultClockStart()
			expires := at.Add(time.Minute)
			policy := testCatalogVerifiedTeePolicy(t, at, func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
				p.Profiles[0].ExpiresMs = expires.UnixMilli()
			})
			revoked := testCatalogVerifiedTeePolicy(t, at, func(p *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
				p.Version++
				p.Revoked.Profiles = append(p.Revoked.Profiles, provider.Profiles[0].Id)
			})
			var job *testCatalogJob
			changed := false
			change := func() {
				changed = true
				if tc.expiry {
					job.clock.AdvanceTo(expires)
				} else {
					policy = revoked
				}
			}
			const section = "synthetic search section"
			sections := []*computeCatalogSection{{name: "search", build: func(_ context.Context, args *ComputeCatalogSectionArgs) ([]byte, error) {
				if !args.Now.Equal(at) {
					t.Fatalf("%s: section time differs from the price read", tc.name)
				}
				if !sidecartest.HooksLinked && !tc.duringGate {
					change()
				}
				return []byte(section), nil
			}}}
			job = newTestCatalogTeeJob(t, policy, sections)
			calls := 0
			job.job.args.Policy = func() *sidecar.ComputePolicy {
				calls++
				return policy
			}
			if tc.duringGate {
				job.job.args.TeeEligibility = func(ctx context.Context, initial *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
					// Reads one and two enclose the build gates. Read three starts the publication gates.
					if calls == 3 && provider.Id == string(testCatalogTeeProvider) {
						change()
					}
					return testCatalogTeeGatesPass(ctx, initial, provider)
				}
			} else if sidecartest.HooksLinked {
				remove, err := sidecartest.InstallTestHooks(nil, func(name string, key string) {
					if name == BarrierComputeCatalogPublishBefore && key == "1" {
						change()
					}
				})
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				defer remove()
			}
			job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)),
				testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)))
			version := job.store.newest(t)
			answer := version.Answer
			if !changed || calls != 4 || len(answer.GetModels()) != 1 || testCatalogModel(answer, string(ComputeProviderIdSaygm), "plain-model") == nil {
				t.Fatalf("%s: publication missed the final policy or clock sample", tc.name)
			}
			if !version.PublishedTime.Equal(at) || !version.ExposureTime.Equal(at) || answer.GetPublishedMs() != at.UnixMilli() ||
				len(answer.GetSections()) != 1 || string(answer.GetSections()[0].GetBody()) != section {
				t.Fatalf("%s: publication changed the original price times or Search section", tc.name)
			}
		}()
	}
}

func TestCatalogTeeFailedRebuildPublishesOnlySafeRemovals(t *testing.T) {
	at := sidecartest.DefaultClockStart()
	policy := testCatalogVerifiedTeePolicy(t, at, nil)
	revoked := testCatalogVerifiedTeePolicy(t, at, func(p *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
		p.Version++
		p.Revoked.Profiles = append(p.Revoked.Profiles, provider.Profiles[0].Id)
	})
	builds := 0
	sections := []*computeCatalogSection{{name: "search", build: func(context.Context, *ComputeCatalogSectionArgs) ([]byte, error) {
		builds++
		if builds == 1 {
			return []byte("original search prices"), nil
		}
		policy = revoked
		return []byte("replacement search prices"), nil
	}}}
	job := newTestCatalogTeeJob(t, policy, sections)
	job.job.args.Policy = func() *sidecar.ComputePolicy { return policy }
	settings := *job.job.settings
	settings.CatalogRebuildInterval = time.Minute
	settings.CatalogModelMaxCount = 3
	job.job.settings = &settings
	tee := testCatalogCheckedRead(t, testCatalogTeeProvider, testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1))
	steady := testCatalogProviderModel("steady-direct", sidecar.ComputeLabelNone, 1, 2, 1)
	rising := testCatalogProviderModel("rising-direct", sidecar.ComputeLabelNone, 1, 2, 1)
	job.run(tee, testCatalogCheckedRead(t, ComputeProviderIdSaygm, steady, rising))
	first := job.store.newest(t)
	if len(first.Answer.GetModels()) != 3 || len(first.Answer.GetSections()) != 1 {
		t.Fatal("missing the original priced models and Search section")
	}
	tooCostly := testCatalogProviderModel("rising-direct", sidecar.ComputeLabelNone, 2_000_000_000, 2, 1)
	oversize := testCatalogCheckedRead(t, ComputeProviderIdSaygm, steady, tooCostly,
		testCatalogProviderModel("new-one", sidecar.ComputeLabelNone, 1, 2, 1),
		testCatalogProviderModel("new-two", sidecar.ComputeLabelNone, 1, 2, 1))
	job.clock.Advance(time.Hour)
	job.run(tee, oversize)
	versions, err := job.store.Newest(context.Background(), 2)
	if err != nil || len(versions) != 2 || builds != 2 || !strings.Contains(job.log.text(), "the catalog did not build") {
		t.Fatalf("the failed rebuild did not publish its safety removals: %v", err)
	}
	got := versions[0]
	want := testCatalogModel(first.Answer, string(ComputeProviderIdSaygm), "steady-direct")
	if got.Version != first.Version+1 || !got.PublishedTime.Equal(job.clock.Now()) || len(got.Answer.GetModels()) != 1 ||
		want == nil || !proto.Equal(got.Answer.GetModels()[0], want) || len(got.Answer.GetSections()) != 1 ||
		!proto.Equal(got.Answer.GetSections()[0], first.Answer.GetSections()[0]) || !proto.Equal(versions[1].Answer, first.Answer) {
		t.Fatal("the failed rebuild changed stable prices, added models or updated the previous version")
	}
	job.clock.Advance(time.Hour)
	job.run(tee, oversize)
	if same := job.store.newest(t); builds != 3 || same.Version != got.Version || !proto.Equal(same.Answer, got.Answer) {
		t.Fatal("an unchanged failed rebuild published another price version")
	}
}

func TestCatalogTeeRouteFiltersCachedAndStoredReplies(t *testing.T) {
	for _, tc := range []struct {
		name       string
		expiry     bool
		missing    bool
		duringGate bool
	}{
		{name: "latest policy revoked the profile"},
		{name: "policy refreshed during eligibility", duringGate: true},
		{name: "profile expires during policy callback", expiry: true},
		{name: "no current policy", missing: true},
	} {
		func() {
			at := sidecartest.DefaultClockStart()
			expires := at.Add(5 * time.Second)
			policy := testCatalogVerifiedTeePolicy(t, at, func(_ *sidecar.ComputePolicy, p *sidecar.ComputePolicyProvider) {
				p.Profiles[0].ExpiresMs = expires.UnixMilli()
			})
			revoked := testCatalogVerifiedTeePolicy(t, at, func(p *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) {
				p.Version++
				p.Revoked.Profiles = append(p.Revoked.Profiles, provider.Profiles[0].Id)
			})
			sections := []*computeCatalogSection{{name: "search", build: func(context.Context, *ComputeCatalogSectionArgs) ([]byte, error) {
				return []byte("synthetic search prices"), nil
			}}}
			job := newTestCatalogTeeJob(t, policy, sections)
			job.run(testCatalogCheckedRead(t, testCatalogTeeProvider, testCatalogProviderModel(testCatalogTeeId, sidecar.ComputeLabelAp, 1, 2, 1)),
				testCatalogCheckedRead(t, ComputeProviderIdSaygm, testCatalogProviderModel("plain-model", sidecar.ComputeLabelNone, 1, 2, 1)))
			stored := job.store.newest(t)
			var duringRead func()
			fixture := newComputeFixture(t, &computeFixtureOptions{
				handlers:     map[string]ComputeHandler{ComputeRouteCatalog: serveComputeCatalog},
				catalogStore: job.store,
				editDeps: func(deps *ComputeEngineDeps) {
					deps.Policy = func() *sidecar.ComputePolicy {
						if duringRead != nil {
							duringRead()
						}
						return policy
					}
				},
			})
			fixture.engine.SetCatalogTeeEligibility(testCatalogTeeGatesPass)
			get := func() *protocol.InferCatalogAnswer {
				t.Helper()
				response := fixture.serve(http.MethodGet, "/v1/catalog", fixture.token(), "", nil)
				if response.Code != http.StatusOK {
					t.Fatalf("%s: catalog answered %d", tc.name, response.Code)
				}
				answer := &protocol.InferCatalogAnswer{}
				if err := proto.Unmarshal(response.Body.Bytes(), answer); err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				return answer
			}
			warm := get()
			if len(warm.GetModels()) != 2 || testCatalogModel(warm, string(testCatalogTeeProvider), testCatalogTeePart) == nil || len(warm.GetSections()) != 1 {
				t.Fatalf("%s: the initial GET did not include covered TEE, Direct and Search", tc.name)
			}
			readCount := func() int {
				job.store.stateLock.Lock()
				defer job.store.stateLock.Unlock()
				return job.store.reads
			}
			checkFiltered := func(answer *protocol.InferCatalogAnswer) {
				t.Helper()
				direct := testCatalogModel(warm, string(ComputeProviderIdSaygm), "plain-model")
				if answer.GetVersion() != warm.GetVersion() || answer.GetPublishedMs() != warm.GetPublishedMs() ||
					answer.GetBrokerTimeMs() != fixture.clock.Now().UnixMilli() || direct == nil ||
					len(answer.GetModels()) != 1 || !proto.Equal(answer.GetModels()[0], direct) ||
					len(answer.GetSections()) != 1 || !proto.Equal(answer.GetSections()[0], warm.GetSections()[0]) {
					t.Fatalf("%s: the GET must only omit the uncovered TEE row and set the current reply time", tc.name)
				}
				raw, refusal := fixture.engine.computeCatalogAt(context.Background(), stored.Version)
				if refusal != nil || !proto.Equal(raw.Answer, stored.Answer) {
					t.Fatalf("%s: filtering a GET changed the immutable cached pricing version", tc.name)
				}
			}
			before := readCount()
			switch {
			case tc.duringGate:
				fixture.engine.SetCatalogTeeEligibility(func(ctx context.Context, initial *sidecar.ComputePolicy, provider *sidecar.ComputePolicyProvider) time.Time {
					policy = revoked
					return testCatalogTeeGatesPass(ctx, initial, provider)
				})
			case tc.expiry:
				duringRead = func() { fixture.clock.AdvanceTo(expires) }
			case tc.missing:
				policy = nil
			default:
				policy = revoked
			}
			checkFiltered(get())
			duringRead = nil
			if readCount() != before {
				t.Fatalf("%s: the warm-cache control unexpectedly read the store", tc.name)
			}
			fixture.clock.Advance(DefaultComputeBrokerSettings().CatalogCacheMaxAge)
			checkFiltered(get())
			if readCount() != before+1 || !proto.Equal(job.store.newest(t).Answer, stored.Answer) {
				t.Fatalf("%s: the reloaded answer did not preserve the stored pricing version", tc.name)
			}
		}()
	}
}
