//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// The adapter's view of the default settings with a synthetic release template url, which no default carries.
func cloudAwsTestSettings() *cloudAwsConfig {
	settings := DefaultCloudSettings()
	settings.Aws.TemplateUrl = "https://templates.example/ur-cloud/v1/cloud_aws_stack.json"
	config, err := newCloudAwsConfig(settings)
	if err != nil {
		panic(err)
	}
	return config
}

// An enclave's link values for a fresh stack, with the device's CA and its key.
func cloudAwsTestEnclaveValues(t *testing.T) (*cloudAwsLinkValues, *ecdsa.PrivateKey) {
	t.Helper()
	stackId := NewId()
	key, deviceCa := cloudAwsTestDeviceCertificate(t, stackId)
	nonce := bytes.Repeat([]byte{0x5a}, cloudAwsNonceByteCount)
	return &cloudAwsLinkValues{
		stackId:     stackId,
		region:      "us-east-2",
		kind:        cloudAwsKindAgentsEnclave,
		shape:       "cpu-4",
		dataDiskGiB: 64,
		bootstrap:   []byte("synthetic bootstrap bundle"),
		nonce:       nonce,
		invite:      "ur-auth-synthetic-invite-0001#c3ludGhldGljLWJ1bmRsZQ",
		deviceCa:    deviceCa,
	}, key
}

func TestCloudAwsLinkCarriesNoCredential(t *testing.T) {
	settings := cloudAwsTestSettings()
	values, key := cloudAwsTestEnclaveValues(t)
	link, err := cloudAwsQuickCreateLink(settings, values)
	if err != nil {
		t.Fatal(err)
	}
	page, fragment, found := strings.Cut(link, "#")
	if !found || page != "https://console.aws.amazon.com/cloudformation/home?region=us-east-2" {
		t.Fatalf("the link's page part carries more than the console and region: %s", page)
	}
	route, rawQuery, found := strings.Cut(fragment, "?")
	if !found || route != "/stacks/create/review" {
		t.Fatalf("route %q", route)
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for name, values := range query {
		if len(values) != 1 {
			t.Errorf("%s is set %d times", name, len(values))
		}
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{"param_AnchorTagConditioned", "param_AttributeConditioned", "param_Bootstrap", "param_DataDiskGiB",
		"param_DeviceCa", "param_InstanceType", "param_Invite", "param_Kind", "param_Nonce", "stackName", "templateURL"}
	if !slices.Equal(names, want) {
		t.Fatalf("the link sets %q", names)
	}
	if query.Get("templateURL") != settings.TemplateUrl || query.Get("stackName") != cloudAwsStackName(values.stackId) ||
		query.Get("param_InstanceType") != "m6a.xlarge" || query.Get("param_Kind") != "agents_enclave" ||
		query.Get("param_DataDiskGiB") != "64" || query.Get("param_Invite") != values.invite {
		t.Errorf("the link's values: %v", query)
	}

	// the CA parameter is the device's public certificate, no more
	der, err := base64.StdEncoding.DecodeString(query.Get("param_DeviceCa"))
	if err != nil || !bytes.Equal(der, values.deviceCa.Raw) {
		t.Fatalf("the CA parameter is not the device CA's DER: %v", err)
	}
	// nothing of the device's private key, in any of the encodings a careless build might use
	private := key.D.FillBytes(make([]byte, 32))
	for _, encoded := range []string{hex.EncodeToString(private), base64.StdEncoding.EncodeToString(private),
		base64.RawURLEncoding.EncodeToString(private), "PRIVATE KEY"} {
		if strings.Contains(link, encoded) || strings.Contains(link, url.QueryEscape(encoded)) {
			t.Errorf("the link carries the device key as %q", encoded)
		}
	}
	// no AWS credential or session part, which the device has none of at this point and must never put in a link
	for _, name := range []string{"X-Amz-", "AccessKeyId", "SecretAccessKey", "SessionToken", "Signature="} {
		if strings.Contains(strings.ToLower(link), strings.ToLower(name)) {
			t.Errorf("the link names %s", name)
		}
	}
	// the invite and B travel in the fragment alone, which a browser does not send to a server
	if strings.Contains(page, url.QueryEscape(values.invite)) || strings.Contains(page, "param_") {
		t.Error("a parameter reached the part of the link a browser sends")
	}
}

func TestCloudAwsLinkRefusesWhatAwsDoesNotOffer(t *testing.T) {
	for _, change := range []struct {
		name     string
		want     error
		settings func(settings *cloudAwsConfig)
		values   func(t *testing.T, values *cloudAwsLinkValues)
	}{
		{name: "no release template", want: errCloudAwsSettings,
			settings: func(settings *cloudAwsConfig) { settings.TemplateUrl = "" }},
		{name: "a plain-http template", want: errCloudAwsSettings,
			settings: func(settings *cloudAwsConfig) { settings.TemplateUrl = "http://templates.example/t.json" }},
		{name: "an unknown kind", want: errCloudAwsNotOffered,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.kind = "gpu_enclave" }},
		{name: "an unknown shape", want: errCloudAwsNotOffered,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.shape = "cpu-64" }},
		{name: "no disk", want: errCloudAwsNotOffered,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.dataDiskGiB = 0 }},
		{name: "a disk past gp3's largest", want: errCloudAwsNotOffered,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.dataDiskGiB = 16*1024 + 1 }},
		{name: "a malformed region", want: errCloudAwsNotOffered,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.region = "us-east-2.example" }},
		{name: "an enclave with no nonce", want: errCloudAwsSettings,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.nonce = nil }},
		{name: "an enclave with a short nonce", want: errCloudAwsSettings,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.nonce = values.nonce[:16] }},
		{name: "an enclave with no bootstrap", want: errCloudAwsSettings,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.bootstrap = nil }},
		{name: "an indexer with a bootstrap", want: errCloudAwsSettings,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.kind = cloudAwsKindIndexer }},
		{name: "an invite with a space", want: errCloudAwsSettings,
			values: func(t *testing.T, values *cloudAwsLinkValues) { values.invite = "ur-auth synthetic" }},
		{name: "another stack's CA", want: errCloudAwsSettings, values: func(t *testing.T, values *cloudAwsLinkValues) {
			_, values.deviceCa = cloudAwsTestDeviceCertificate(t, NewId())
		}},
		{name: "a CA on P-384", want: errCloudAwsSettings, values: func(t *testing.T, values *cloudAwsLinkValues) {
			values.deviceCa = cloudAwsTestCertificate(t, values.stackId, elliptic.P384(), true)
		}},
		{name: "a leaf, not a CA", want: errCloudAwsSettings, values: func(t *testing.T, values *cloudAwsLinkValues) {
			values.deviceCa = cloudAwsTestCertificate(t, values.stackId, elliptic.P256(), false)
		}},
	} {
		settings := cloudAwsTestSettings()
		values, _ := cloudAwsTestEnclaveValues(t)
		if change.settings != nil {
			change.settings(settings)
		}
		if change.values != nil {
			change.values(t, values)
		}
		if link, err := cloudAwsQuickCreateLink(settings, values); !errors.Is(err, change.want) || link != "" {
			t.Errorf("%s: %v, link %q", change.name, err, link)
		}
	}

	// a cloud indexer takes no bootstrap and no nonce, and may be anywhere AWS has a region
	settings := cloudAwsTestSettings()
	values, _ := cloudAwsTestEnclaveValues(t)
	values.kind, values.bootstrap, values.nonce, values.region = cloudAwsKindIndexer, nil, nil, "ap-southeast-3"
	link, err := cloudAwsQuickCreateLink(settings, values)
	if err != nil {
		t.Fatal(err)
	}
	_, fragment, _ := strings.Cut(link, "#")
	_, rawQuery, _ := strings.Cut(fragment, "?")
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatal(err)
	}
	if !query.Has("param_Bootstrap") || query.Get("param_Bootstrap") != "" || !query.Has("param_Nonce") ||
		query.Get("param_Nonce") != "" || query.Get("param_Kind") != cloudAwsKindIndexer {
		t.Errorf("an indexer's link: %s", link)
	}
}

// A self-signed certificate for stackId on curve, a CA or not.
func cloudAwsTestCertificate(t *testing.T, stackId Id, curve elliptic.Curve, ca bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "device.example", OrganizationalUnit: []string{stackId.String()}},
		NotBefore:             cloudAwsTestSuiteTime,
		NotAfter:              cloudAwsTestSuiteTime.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// A Return to the app link as the template renders one, for AWS's documentation account, with fragment values
// changed by change.
func cloudAwsTestReturnLink(stackName string, change func(values map[string]string)) string {
	values := map[string]string{
		"account": "123456789012",
		"region":  "us-east-2",
		"stack":   stackName,
		"anchor":  "arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/0f0e0d0c-0b0a-4909-8807-060504030201",
		"profile": "arn:aws:rolesanywhere:us-east-2:123456789012:profile/01020304-0506-4708-8900-0a0b0c0d0e0f",
		"role":    "arn:aws:iam::123456789012:role/" + stackName + "-devices",
	}
	if change != nil {
		change(values)
	}
	pairs := []string{}
	for _, name := range []string{"account", "region", "stack", "anchor", "profile", "role"} {
		if value, found := values[name]; found {
			pairs = append(pairs, name+"="+value)
		}
	}
	return "ur://cloud/aws#" + strings.Join(pairs, "&")
}

func TestCloudAwsReturnLinkFragmentOnly(t *testing.T) {
	settings := cloudAwsTestSettings()
	stackName := cloudAwsStackName(NewId())
	returned, err := cloudAwsParseReturnLink(settings, cloudAwsTestReturnLink(stackName, nil), stackName)
	if err != nil {
		t.Fatal(err)
	}
	if returned.account != "123456789012" || returned.region != "us-east-2" || returned.stackName != stackName ||
		!strings.HasSuffix(returned.trustAnchorArn, ":trust-anchor/0f0e0d0c-0b0a-4909-8807-060504030201") ||
		!strings.HasSuffix(returned.profileArn, ":profile/01020304-0506-4708-8900-0a0b0c0d0e0f") ||
		returned.roleArn != "arn:aws:iam::123456789012:role/"+stackName+"-devices" {
		t.Errorf("returned %+v", returned)
	}

	good := cloudAwsTestReturnLink(stackName, nil)
	_, fragment, _ := strings.Cut(good, "#")
	for _, refused := range []struct {
		name string
		link string
	}{
		{name: "values in a query", link: "ur://cloud/aws?" + fragment},
		{name: "values in a query and a fragment", link: "ur://cloud/aws?" + fragment + "#" + fragment},
		{name: "another path", link: "ur://cloud/aws/other#" + fragment},
		{name: "an https rewrite", link: "https://app.example/cloud/aws#" + fragment},
		{name: "no fragment", link: "ur://cloud/aws"},
		{name: "a repeated value", link: good + "&account=123456789012"},
		{name: "an extra value", link: good + "&token=synthetic"},
		{name: "a missing value", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			delete(values, "profile")
		})},
		{name: "an escaped value", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["role"] = strings.ReplaceAll(values["role"], "/", "%2F")
		})},
		{name: "a short account", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["account"] = "12345678901"
		})},
		{name: "another stack", link: cloudAwsTestReturnLink(cloudAwsStackName(NewId()), nil)},
		{name: "an anchor in another account", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["anchor"] = strings.Replace(values["anchor"], "123456789012", "210987654321", 1)
		})},
		{name: "a profile in another region", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["profile"] = strings.Replace(values["profile"], "us-east-2", "eu-west-1", 1)
		})},
		{name: "an anchor that is a profile", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["anchor"] = values["profile"]
		})},
		{name: "another role", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["role"] = "arn:aws:iam::123456789012:role/Admin"
		})},
		{name: "a role in another account", link: cloudAwsTestReturnLink(stackName, func(values map[string]string) {
			values["role"] = strings.Replace(values["role"], "123456789012", "210987654321", 1)
		})},
	} {
		if returned, err := cloudAwsParseReturnLink(settings, refused.link, stackName); !errors.Is(err, errCloudAwsReturnLink) ||
			returned != nil {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
}

func TestCloudAwsEnclaveRegions(t *testing.T) {
	settings := cloudAwsTestSettings()
	enclaveRegions := settings.offer.KindRegions[cloudAwsKindIndexerEnclave]
	if !slices.Equal(enclaveRegions, []string{"us-east-2", "eu-west-1"}) ||
		!slices.Equal(settings.offer.KindRegions[cloudAwsKindAgentsEnclave], enclaveRegions) {
		t.Fatalf("enclave regions %q, §11.3 has US East (Ohio) and Europe (Ireland) alone", enclaveRegions)
	}
	for _, kind := range []string{cloudAwsKindIndexerEnclave, cloudAwsKindAgentsEnclave} {
		for _, region := range []string{"us-east-2", "eu-west-1", "us-east-1", "us-west-2", "eu-central-1"} {
			values, _ := cloudAwsTestEnclaveValues(t)
			values.kind, values.region = kind, region
			_, err := cloudAwsQuickCreateLink(settings, values)
			offered := region == "us-east-2" || region == "eu-west-1"
			if offered && err != nil || !offered && !errors.Is(err, errCloudAwsNotOffered) {
				t.Errorf("%s in %s: %v", kind, region, err)
			}
		}
	}

	// the template refuses an enclave elsewhere too, with the same two regions
	template := cloudAwsTestTemplate(t)
	rule := template["Rules"].(map[string]any)["Enclaves"].(map[string]any)
	condition := rule["RuleCondition"].(map[string]any)["Fn::Not"].([]any)[0].(map[string]any)["Fn::Equals"].([]any)
	if !cloudAwsTemplateTestRef(condition[0], "Kind") || condition[1] != "indexer" {
		t.Fatalf("the rule's condition %v is not every enclave kind", condition)
	}
	regionAssertion := rule["Assertions"].([]any)[0].(map[string]any)["Assert"].(map[string]any)["Fn::Contains"].([]any)
	templateRegions := []string{}
	for _, region := range regionAssertion[0].([]any) {
		templateRegions = append(templateRegions, region.(string))
	}
	if !slices.Equal(templateRegions, enclaveRegions) || !cloudAwsTemplateTestRef(regionAssertion[1], "AWS::Region") {
		t.Errorf("the template's enclave regions %q", templateRegions)
	}
}
