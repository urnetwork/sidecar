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
		{name: "unknown method", old: `"evidence":{`, replacement: `"evidence":{"method":"POST",`},
		{name: "duplicate binding", old: `"binding_scheme":`, replacement: `"binding_scheme":"other","binding_scheme":`},
		{name: "device enclave binding", old: `"` + ComputePolicySchemeChutesE2e + `"`, replacement: `"` + ComputePolicySchemeEnclave + `"`},
		{name: "invalid envelope id", old: `"test-tee-envelope-v1"`, replacement: `"test envelope"`},
		{name: "insecure authority", old: `"evidence.example.test"`, replacement: `"http://evidence.example.test"`},
		{name: "authority userinfo", old: `"evidence.example.test"`, replacement: `"user@evidence.example.test"`},
		{name: "authority port", old: `"evidence.example.test"`, replacement: `"evidence.example.test:444"`},
		{name: "authority wildcard", old: `"evidence.example.test"`, replacement: `"*.example.test"`},
		{name: "authority uppercase", old: `"evidence.example.test"`, replacement: `"Evidence.example.test"`},
		{name: "IP authority", old: `"evidence.example.test"`, replacement: `"127.0.0.1"`},
		{name: "overlong DNS label", old: `"evidence.example.test"`, replacement: `"` + strings.Repeat("a", 64) + `.example.test"`},
		{name: "overlong DNS name", old: `"evidence.example.test"`, replacement: `"` + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 62) + `"`},
		{name: "relative path", old: `"/evidence/{model}"`, replacement: `"evidence/{model}"`},
		{name: "empty segment", old: `"/evidence/{model}"`, replacement: `"//evidence/{model}"`},
		{name: "dot segment", old: `"/evidence/{model}"`, replacement: `"/evidence/../{model}"`},
		{name: "encoded segment", old: `"/evidence/{model}"`, replacement: `"/evidence/%2e/{model}"`},
		{name: "query in path", old: `"/evidence/{model}"`, replacement: `"/evidence/{model}?x=y"`},
		{name: "fragment in path", old: `"/e2e/invoke"`, replacement: `"/e2e/invoke#other"`},
		{name: "unknown substitution", old: `"/instances/{model}"`, replacement: `"/instances/{instance}"`},
		{name: "partial substitution", old: `"/instances/{model}"`, replacement: `"/instances/model-{model}"`},
		{name: "repeated substitution", old: `"/instances/{model}"`, replacement: `"/instances/{model}/{model}"`},
		{name: "missing model", old: `"/instances/{model}"`, replacement: `"/instances"`},
		{name: "invoke substitution", old: `"/e2e/invoke"`, replacement: `"/e2e/{model}/invoke"`},
		{name: "credential header", old: `"x-e2e-stream"`, replacement: `"authorization"`},
		{name: "connection header", old: `"x-e2e-stream"`, replacement: `"connection"`},
		{name: "header alias", old: `"x-e2e-stream"`, replacement: `"X-E2E-Nonce"`},
		{name: "duplicate header", old: `"x-e2e-stream"`, replacement: `"x-e2e-nonce"`},
		{name: "missing required header", old: `,"x-e2e-nonce"`, replacement: ``},
	} {
		if strings.Count(expected, test.old) != 1 {
			t.Fatalf("%s: invalid fixture anchor", test.name)
		}
		document := testComputePolicyTeeTransportDocument(t, strings.Replace(expected, test.old, test.replacement, 1))
		testAttestWantFormatRefusal(t, test.name, document)
	}
	testAttestWantFormatRefusal(t, "null transport", testComputePolicyTeeTransportDocument(t, "null"))

	// DNS's longest name, 253 bytes in labels of 63 or fewer, still verifies: the
	// refusal above is the name's bound, one byte past it.
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61)
	if len(longest) != DefaultAttestSettings().PolicyMaxHostByteCount {
		t.Fatalf("the longest host fixture is %d bytes", len(longest))
	}
	longestDocument := testComputePolicyTeeTransportDocument(t, strings.Replace(expected, `"evidence.example.test"`, `"`+longest+`"`, 1))
	if _, err := testAttestVerifyDocument(t, longestDocument); err != nil {
		t.Fatalf("a host at DNS's longest name was refused: %v", err)
	}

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

// With TeeTransportSignable set, as a sitting sets it once the release that reads the descriptor is the oldest in use
// (QD-1794), a provider's replacement carrying transport builds, checks as signable and signs, a device verifies it
// and a reissue keeps it; the default builder, which would refuse to sign it, still verifies what was signed.
func TestPolicyBuilderPreservesTeeTransport(t *testing.T) {
	guarded, keys, clock := newTestAttestBuilder(t, false, testAttestNow)
	legacy := testAttestBuildFirst(t, guarded)
	provider := legacy.Policy.Provider("teetest")
	if provider == nil || provider.Transport != nil || bytes.Contains(legacy.Document, []byte(`"transport"`)) {
		t.Fatal("legacy builder output changed")
	}
	withTransport := *provider
	withTransport.Transport = testComputePolicyTeeTransport()
	settings := DefaultComputePolicyBuildSettings()
	settings.TeeTransportSignable = true
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Settings: settings, Clock: clock})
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
	if _, err := guarded.Verify(build.Document, signature, testAttestCertificateOf(t, keys.policy)); err != nil {
		t.Fatalf("the signing gate prevented verification of a valid signature: %v", err)
	}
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
