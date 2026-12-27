// Chutes' provider adapter (provider_chutes.go) against the synthetic Chutes API of broker_chutes_test.go, on the relay
// world's signed policy: the registered constructor refusing the defaults, the instance list and the invoke on the
// route the policy pins alone, one instance's evidence relayed as fetched, and the usage lookup it refuses. The API
// answers in the provider's published shapes; it is no capture of Chutes' live API.
package computeservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Chutes' section of compute-providers.yml as the tests' block holds it.
const testChutesProviderCredentials = "api_key: " + testChutesTeeApiKey + "\n"

// The provider over the relay world's policy and the synthetic API, its settings confirming the API's invocation id
// header, its clock the world's.
func newTestChutesProvider(t *testing.T, w *testTeeRelay, api *testChutesTeeApi, credentials string) *chutesProvider {
	t.Helper()
	settings := DefaultComputeChutesProviderSettings()
	settings.Tee = testChutesTeeSettings()
	settings.UsdcFallback = true
	provider, err := newChutesProvider(&ComputeProviderArgs{
		paymentStopped: func(context.Context) (bool, error) { return false, nil },
		Id:             ComputeProviderIdChutes,
		Settings:       DefaultComputeProviderSettings(),
		Policy:         func() *sidecar.ComputePolicy { return w.policy },
		Credentials:    func() ([]byte, error) { return []byte(credentials), nil },
		HttpClient:     &http.Client{Transport: api.transport()},
		Clock:          sidecartest.NewFakeClock(w.now),
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// The registered constructor refuses the defaults, whose invocation id header no capture confirms, so a deployment that
// enabled Chutes would serve nothing of it; the provider refuses args without a policy or credentials, and settings
// whose evidence bounds are not positive.
func TestComputeChutesProviderDoesNotBuildOnTheDefaults(t *testing.T) {
	construct := ComputeProviderConstructorForTest(ComputeProviderIdChutes)
	if construct == nil {
		t.Fatal("this build registers no Chutes adapter")
	}
	args := &ComputeProviderArgs{
		Id: ComputeProviderIdChutes, Settings: DefaultComputeProviderSettings(),
		Policy:      func() *sidecar.ComputePolicy { return nil },
		Credentials: func() ([]byte, error) { return []byte(testChutesProviderCredentials), nil },
	}
	if provider, err := construct(args); err == nil || provider != nil || !strings.Contains(err.Error(), "invocation id") {
		t.Fatalf("the registered constructor built %v on the defaults: %v", provider, err)
	}
	settings := DefaultComputeChutesProviderSettings()
	settings.Tee = testChutesTeeSettings()
	if _, err := newChutesProvider(args, settings); err != nil {
		t.Fatal(err)
	}
	for i, change := range []func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings){
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) { args.Policy = nil },
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) { args.Credentials = nil },
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) { args.Settings = nil },
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) {
			settings.Attest.ChutesEvidenceTimeout = 0
		},
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) {
			settings.Attest.ChutesEvidenceMaxByteCount = 0
		},
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) {
			settings.Broker.PrepareTimeout = 0
		},
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) {
			settings.ModelsUrl = "http://models.example/v1/models"
		},
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) {
			settings.CatalogMaxByteCount = 0
		},
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) { settings.Instances = nil },
		func(args *ComputeProviderArgs, settings *ComputeChutesProviderSettings) { settings.Tee = nil },
	} {
		changedArgs := *args
		changedSettings := DefaultComputeChutesProviderSettings()
		changedSettings.Tee = testChutesTeeSettings()
		change(&changedArgs, changedSettings)
		if provider, err := newChutesProvider(&changedArgs, changedSettings); err == nil || provider != nil {
			t.Errorf("change %d built a provider", i)
		}
	}
}

// InstanceKeys reads the chute's list once on the route the signed policy pins, with URnetwork's key, and answers every
// instance's key and nonces; Invoke sends the call once to the pinned invoke route with the envelope unread and the four
// headers, and answers the provider's body under the invocation id it named. A chute the policy does not pin, a policy
// missing or without Chutes' line or its transport, a section holding no key, and a call not whole each send nothing.
func TestComputeChutesProviderReachesTheSignedRoute(t *testing.T) {
	ctx := context.Background()
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	provider := newTestChutesProvider(t, w, api, testChutesProviderCredentials)

	keys, err := provider.InstanceKeys(ctx, w.pinned.modelId)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].InstanceId != "first" || !bytes.Equal(keys[0].E2ePublicKey, []byte{3}) ||
		!slices.Equal(keys[0].Nonces, []string{"same", "second"}) || keys[1].InstanceId != "other" {
		t.Fatalf("the instances read %+v", keys)
	}
	stream, err := provider.Invoke(ctx, &ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same",
		Stream: true, Envelope: []byte{255, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(stream.Body)
	stream.Body.Close()
	if err != nil || string(body) != w.body || stream.RequestId != "served" {
		t.Fatalf("the call answered %q under %q: %v", body, stream.RequestId, err)
	}
	received := api.requests()
	if len(received) != 2 || received[0].method != http.MethodGet || received[0].path != "/e2e/instances/chute-test-0001" ||
		received[0].header.Get("Authorization") != "Bearer "+testChutesTeeApiKey {
		t.Fatalf("the API received %d requests", len(received))
	}
	invoke := received[1]
	if invoke.method != http.MethodPost || invoke.path != "/e2e/invoke" || !bytes.Equal(invoke.body, []byte{255, 0, 1}) ||
		invoke.header.Get("X-Chute-Id") != w.pinned.modelId || invoke.header.Get("X-Instance-Id") != "first" ||
		invoke.header.Get("X-E2E-Nonce") != "same" || invoke.header.Get("X-E2E-Stream") != "true" ||
		invoke.header.Get("Authorization") != "Bearer "+testChutesTeeApiKey {
		t.Fatalf("the invoke went as %s %s with %v", invoke.method, invoke.path, invoke.header)
	}

	call := func() *ComputeInvoke {
		return &ComputeInvoke{ModelId: w.pinned.modelId, InstanceId: "first", E2eNonce: "same", Envelope: []byte{1}}
	}
	for name, refused := range map[string]func(provider *chutesProvider) error{
		"an unpinned chute's list": func(provider *chutesProvider) error {
			_, err := provider.InstanceKeys(ctx, "chute-not-pinned")
			return err
		},
		"an unpinned chute's call": func(provider *chutesProvider) error {
			changed := call()
			changed.ModelId = "chute-not-pinned"
			_, err := provider.Invoke(ctx, changed)
			return err
		},
		"no call": func(provider *chutesProvider) error {
			_, err := provider.Invoke(ctx, nil)
			return err
		},
		"a call without its envelope": func(provider *chutesProvider) error {
			changed := call()
			changed.Envelope = nil
			_, err := provider.Invoke(ctx, changed)
			return err
		},
		"a call without its nonce": func(provider *chutesProvider) error {
			changed := call()
			changed.E2eNonce = ""
			_, err := provider.Invoke(ctx, changed)
			return err
		},
		"no key": func(provider *chutesProvider) error {
			provider.args.Credentials = func() ([]byte, error) { return []byte("api_key: \"\"\n"), nil }
			_, err := provider.InstanceKeys(ctx, w.pinned.modelId)
			return err
		},
		"a section with another member": func(provider *chutesProvider) error {
			provider.args.Credentials = func() ([]byte, error) { return []byte(testChutesProviderCredentials + "other: x\n"), nil }
			_, err := provider.Invoke(ctx, call())
			return err
		},
		"no policy": func(provider *chutesProvider) error {
			provider.args.Policy = func() *sidecar.ComputePolicy { return nil }
			_, err := provider.InstanceKeys(ctx, w.pinned.modelId)
			return err
		},
		"a policy without Chutes' transport": func(provider *chutesProvider) error {
			policy := *w.policy
			line := *policy.Providers[0]
			line.Transport = nil
			policy.Providers = []*sidecar.ComputePolicyProvider{&line}
			provider.args.Policy = func() *sidecar.ComputePolicy { return &policy }
			_, err := provider.Invoke(ctx, call())
			return err
		},
		"a policy without Chutes' line": func(provider *chutesProvider) error {
			policy := *w.policy
			policy.Providers = nil
			provider.args.Policy = func() *sidecar.ComputePolicy { return &policy }
			_, err := provider.InstanceKeys(ctx, w.pinned.modelId)
			return err
		},
	} {
		before := len(api.requests())
		if err := refused(newTestChutesProvider(t, w, api, testChutesProviderCredentials)); err == nil {
			t.Errorf("%s: answered", name)
		}
		if after := len(api.requests()); after != before {
			t.Errorf("%s: sent %d requests", name, after-before)
		}
	}
}

// Evidence asks the pinned evidence route for the chute with the nonce in hex and without URnetwork's key, as a device
// asks, and answers the asked instance's entry byte for byte under chutes-e2e-v1, unverified. An instance the answer
// names in no entry or twice, an entry without its instance id, an answer that is not Chutes', an error status or a
// redirect, an answer past its bound, a chute the policy does not pin, no evidence route, and no instance or nonce each
// answer no evidence.
func TestComputeChutesProviderRelaysOneInstancesEvidence(t *testing.T) {
	ctx := context.Background()
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	provider := newTestChutesProvider(t, w, api, testChutesProviderCredentials)
	nonce := bytes.Repeat([]byte{0xab}, 32)

	evidence, err := provider.Evidence(ctx, w.pinned.modelId, "other", nonce)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(testChutesTeeEvidenceEntry("other", hex.EncodeToString(nonce)))
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Scheme != sidecar.ComputePolicySchemeChutesE2e || !bytes.Equal(evidence.Document, want) {
		t.Fatalf("the evidence relayed %s under %s", evidence.Document, evidence.Scheme)
	}
	received := api.requests()
	if len(received) != 1 || received[0].method != http.MethodGet || received[0].path != "/chutes/chute-test-0001/evidence" ||
		received[0].header.Get("Authorization") != "" || received[0].header.Get("Accept") != "application/json" {
		t.Fatalf("the API received %d requests", len(received))
	}

	answer := func(status int, document string) func(writer http.ResponseWriter, request *http.Request) {
		return func(writer http.ResponseWriter, request *http.Request) {
			if status == http.StatusFound {
				writer.Header().Set("Location", "https://"+testChutesTeeHost+"/elsewhere")
			}
			writer.WriteHeader(status)
			io.WriteString(writer, document)
		}
	}
	entry := func(instanceId string) string {
		encoded, _ := json.Marshal(testChutesTeeEvidenceEntry(instanceId, hex.EncodeToString(nonce)))
		return string(encoded)
	}
	for name, served := range map[string]func(writer http.ResponseWriter, request *http.Request){
		"no such instance":       answer(http.StatusOK, `{"evidence": [`+entry("first")+`]}`),
		"the instance twice":     answer(http.StatusOK, `{"evidence": [`+entry("other")+`, `+entry("other")+`]}`),
		"an entry without an id": answer(http.StatusOK, `{"evidence": [{"tee_type": "tdx"}, `+entry("other")+`]}`),
		"not Chutes' answer":     answer(http.StatusOK, `[`+entry("other")+`]`),
		"no evidence member":     answer(http.StatusOK, `{"instances": []}`),
		"an error status":        answer(http.StatusTooManyRequests, `{"evidence": [`+entry("other")+`]}`),
		"a redirect":             answer(http.StatusFound, ""),
	} {
		api.setEvidence(served)
		if evidence, err := provider.Evidence(ctx, w.pinned.modelId, "other", nonce); err == nil || evidence != nil {
			t.Errorf("%s: relayed %v", name, evidence)
		}
	}
	api.setEvidence(nil)
	small := newTestChutesProvider(t, w, api, testChutesProviderCredentials)
	small.settings.Attest = sidecar.DefaultAttestSettings()
	small.settings.Attest.ChutesEvidenceMaxByteCount = len(want)
	if evidence, err := small.Evidence(ctx, w.pinned.modelId, "other", nonce); err == nil || evidence != nil {
		t.Error("an answer past its bound was relayed")
	}

	before := len(api.requests())
	for name, refused := range map[string]func(provider *chutesProvider) error{
		"an unpinned chute": func(provider *chutesProvider) error {
			_, err := provider.Evidence(ctx, "chute-not-pinned", "other", nonce)
			return err
		},
		"no instance": func(provider *chutesProvider) error {
			_, err := provider.Evidence(ctx, w.pinned.modelId, "", nonce)
			return err
		},
		"no nonce": func(provider *chutesProvider) error {
			_, err := provider.Evidence(ctx, w.pinned.modelId, "other", nil)
			return err
		},
		"no evidence route": func(provider *chutesProvider) error {
			policy := *w.policy
			line := *policy.Providers[0]
			transport := *line.Transport
			transport.Evidence = sidecar.ComputePolicyTeeEndpoint{}
			line.Transport = &transport
			policy.Providers = []*sidecar.ComputePolicyProvider{&line}
			provider.args.Policy = func() *sidecar.ComputePolicy { return &policy }
			_, err := provider.Evidence(ctx, w.pinned.modelId, "other", nonce)
			return err
		},
	} {
		if err := refused(newTestChutesProvider(t, w, api, testChutesProviderCredentials)); err == nil {
			t.Errorf("%s: answered", name)
		}
	}
	if after := len(api.requests()); after != before {
		t.Errorf("the refusals sent %d requests", after-before)
	}
}

// The usage lookup is refused, never answered unknown, and Chutes' payment and balance stay unbuilt here: no payment,
// the balance not offered.
func TestComputeChutesProviderRefusesItsUnbuiltCalls(t *testing.T) {
	ctx := context.Background()
	w := newTestTeeRelay(t)
	api := testChutesTeeOnRelay(t, w)
	provider := newTestChutesProvider(t, w, api, testChutesProviderCredentials)
	if usage, err := provider.Usage(ctx, "served"); err == nil || usage != nil || !errors.Is(err, errComputeChutesProvider) {
		t.Errorf("the usage lookup answered %v, %v", usage, err)
	}
	if provider.Payment().Method != ComputeProviderPaymentDirect {
		t.Error("Chutes lost the explicit fallback")
	}
	if _, err := provider.Balance(ctx); !errors.Is(err, ErrComputeNotOffered) {
		t.Errorf("the balance read %v", err)
	}
	if _, err := provider.DirectTarget(w.pinned.modelId); !errors.Is(err, ErrComputeNotOffered) {
		t.Errorf("a direct target answered %v", err)
	}
	if len(api.requests()) != 0 {
		t.Error("an unbuilt call reached the API")
	}
}
