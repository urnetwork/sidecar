//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func testComputePolicyTeeTransport() *ComputePolicyTeeTransport {
	return &ComputePolicyTeeTransport{
		Evidence:      ComputePolicyTeeEndpoint{Host: "evidence.example.test", Path: "/evidence/{model}"},
		InstanceList:  ComputePolicyTeeEndpoint{Host: "instances.example.test", Path: "/instances/{model}"},
		Invoke:        ComputePolicyTeeEndpoint{Host: "invoke.example.test", Path: "/e2e/invoke"},
		BindingScheme: ComputePolicySchemeChutesE2e,
		Envelope:      "test-tee-envelope-v1",
		InvokeHeaders: []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"},
	}
}

func testComputePolicyTeeTransportDocument(t *testing.T, transport string) []byte {
	t.Helper()
	return testAttestPolicyEdit(t, `"id": "teetest",`, `"id": "teetest", "transport": `+transport+`, `)
}

func TestComputePolicyTeeTransportReadsLegacyProviders(t *testing.T) {
	remoteDocument := testAttestPolicyDocument(t)
	enclaveDocument := testAttestPolicyEdit(t,
		`"schemes": ["`+ComputePolicySchemeChutesE2e+`"]`,
		`"schemes": ["`+ComputePolicySchemeEnclave+`"]`,
	)
	for _, document := range [][]byte{remoteDocument, enclaveDocument} {
		policy, err := testAttestVerifyDocument(t, document)
		if err != nil {
			t.Fatal(err)
		}
		provider := policy.Provider("teetest")
		if provider == nil || provider.Transport != nil {
			t.Fatalf("legacy provider did not read without a transport: %+v", provider)
		}
	}
}

func TestComputePolicyTeeTransportValidatesSignedDescriptor(t *testing.T) {
	transport := testComputePolicyTeeTransport()
	encoded, err := json.Marshal(transport)
	if err != nil {
		t.Fatal(err)
	}
	expected := string(encoded)
	policy, err := testAttestVerifyDocument(t, testComputePolicyTeeTransportDocument(t, expected))
	if err != nil {
		t.Fatal(err)
	}
	provider := policy.Provider("teetest")
	if provider == nil || !reflect.DeepEqual(provider.Transport, transport) {
		t.Fatalf("verified provider did not carry its transport: %+v", provider)
	}

	for _, test := range []struct {
		name        string
		old         string
		replacement string
	}{
		{"unknown method", `"evidence":{`, `"evidence":{"method":"POST",`},
		{"duplicate binding", `"binding_scheme":`, `"binding_scheme":"other","binding_scheme":`},
		{"device enclave binding", `"` + ComputePolicySchemeChutesE2e + `"`, `"` + ComputePolicySchemeEnclave + `"`},
		{"invalid envelope id", `"test-tee-envelope-v1"`, `"test envelope"`},
		{"insecure authority", `"evidence.example.test"`, `"http://evidence.example.test"`},
		{"authority userinfo", `"evidence.example.test"`, `"user@evidence.example.test"`},
		{"authority port", `"evidence.example.test"`, `"evidence.example.test:444"`},
		{"authority wildcard", `"evidence.example.test"`, `"*.example.test"`},
		{"authority uppercase", `"evidence.example.test"`, `"Evidence.example.test"`},
		{"IP authority", `"evidence.example.test"`, `"127.0.0.1"`},
		{"overlong DNS label", `"evidence.example.test"`, `"` + strings.Repeat("a", 64) + `.example.test"`},
		{"relative path", `"/evidence/{model}"`, `"evidence/{model}"`},
		{"empty segment", `"/evidence/{model}"`, `"//evidence/{model}"`},
		{"dot segment", `"/evidence/{model}"`, `"/evidence/../{model}"`},
		{"encoded segment", `"/evidence/{model}"`, `"/evidence/%2e/{model}"`},
		{"query in path", `"/evidence/{model}"`, `"/evidence/{model}?x=y"`},
		{"fragment in path", `"/e2e/invoke"`, `"/e2e/invoke#other"`},
		{"unknown substitution", `"/instances/{model}"`, `"/instances/{instance}"`},
		{"partial substitution", `"/instances/{model}"`, `"/instances/model-{model}"`},
		{"repeated substitution", `"/instances/{model}"`, `"/instances/{model}/{model}"`},
		{"missing model", `"/instances/{model}"`, `"/instances"`},
		{"invoke substitution", `"/e2e/invoke"`, `"/e2e/{model}/invoke"`},
		{"credential header", `"x-e2e-stream"`, `"authorization"`},
		{"connection header", `"x-e2e-stream"`, `"connection"`},
		{"header alias", `"x-e2e-stream"`, `"X-E2E-Nonce"`},
		{"duplicate header", `"x-e2e-stream"`, `"x-e2e-nonce"`},
		{"missing required header", `,"x-e2e-nonce"`, ``},
	} {
		if strings.Count(expected, test.old) != 1 {
			t.Fatalf("%s: invalid fixture anchor", test.name)
		}
		document := testComputePolicyTeeTransportDocument(t, strings.Replace(expected, test.old, test.replacement, 1))
		testAttestWantFormatRefusal(t, test.name, document)
	}
	testAttestWantFormatRefusal(t, "null transport", testComputePolicyTeeTransportDocument(t, "null"))

	// Legacy policies need no path-safe model id. A transport substitutes
	// it as one whole segment and therefore checks that property.
	modelId, err := json.Marshal(provider.ProviderModelId("test-model-27b"))
	if err != nil {
		t.Fatal(err)
	}
	anchor := append([]byte(`"provider_model_id": `), modelId...)
	replacement := []byte(`"provider_model_id": "group/model"`)
	legacy := testAttestPolicyDocument(t)
	if bytes.Count(legacy, anchor) != 1 {
		t.Fatal("invalid provider model fixture anchor")
	}
	if _, err := testAttestVerifyDocument(t, bytes.Replace(legacy, anchor, replacement, 1)); err != nil {
		t.Fatalf("legacy provider refused an opaque model id: %v", err)
	}
	withTransport := testComputePolicyTeeTransportDocument(t, expected)
	testAttestWantFormatRefusal(t, "model id spanning segments", bytes.Replace(withTransport, anchor, replacement, 1))
}

func TestPolicyBuilderPreservesTeeTransport(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	legacy := testAttestBuildFirst(t, builder)
	provider := legacy.Policy.Provider("teetest")
	if provider == nil || provider.Transport != nil || bytes.Contains(legacy.Document, []byte(`"transport"`)) {
		t.Fatal("legacy builder output changed")
	}
	withTransport := *provider
	withTransport.Transport = testComputePolicyTeeTransport()
	build, err := builder.Build(&ComputePolicyBuildArgs{
		Previous: legacy.Policy,
		Changes:  &ComputePolicyChangeSet{Providers: []*ComputePolicyProvider{&withTransport}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.CheckSignable(build.Document); err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.policy, ComputePolicyNamespace, build.Document)
	verified, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	verifiedProvider := verified.Provider("teetest")
	if verifiedProvider == nil || verified.Version != legacy.Policy.Version+1 || !reflect.DeepEqual(verifiedProvider.Transport, withTransport.Transport) {
		t.Fatal("provider replacement did not carry the transport at a new policy version")
	}
	reissued, err := builder.Build(&ComputePolicyBuildArgs{Previous: verified})
	if err != nil {
		t.Fatal(err)
	}
	reissuedProvider := reissued.Policy.Provider("teetest")
	if reissuedProvider == nil || !reflect.DeepEqual(reissuedProvider.Transport, withTransport.Transport) {
		t.Fatal("policy reissue did not keep the transport")
	}
}
