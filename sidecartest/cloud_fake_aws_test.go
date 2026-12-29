//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The AWS fake itself (§22.4, STORAGE-814 T67): its console takes only a link for the release's template whose
// parameters the template allows, and its IAM refuses every call that is not signed by a live session or, for
// CreateSession, by a certificate of a trust anchor; each refusal is kept with its code and nothing secret.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The release's template url these tests' console takes; no real bucket.
const fakeAwsTestTemplateUrl = "https://templates.example/ur-cloud/v1/cloud_aws_stack.json"

// A self-signed P-256 CA whose OU is the stack id, as a device makes for a stack.
func fakeAwsTestDeviceCa(t *testing.T, stackId sidecar.Id) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{OrganizationalUnit: []string{stackId.String()}},
		NotBefore: now, NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A quick-create link for stackId in region, its parameters values over a plain indexer's.
func fakeAwsTestLink(t *testing.T, templateUrl string, stackId sidecar.Id, region string, change func(values url.Values)) string {
	t.Helper()
	values := url.Values{
		"templateURL":                {templateUrl},
		"stackName":                  {"ur-" + stackId.String()},
		"param_Invite":               {"ur-authkey-synthetic#bundle"},
		"param_DeviceCa":             {base64.StdEncoding.EncodeToString(fakeAwsTestDeviceCa(t, stackId))},
		"param_InstanceType":         {"m6a.large"},
		"param_DataDiskGiB":          {"10"},
		"param_Kind":                 {"indexer"},
		"param_Bootstrap":            {""},
		"param_Nonce":                {""},
		"param_AttributeConditioned": {"true"},
		"param_AnchorTagConditioned": {"true"},
	}
	if change != nil {
		change(values)
	}
	return "https://console.aws.example/cloudformation/home?region=" + region + "#" + fakeAwsQuickCreateRoute + "?" + values.Encode()
}

// The console makes a stack from a link the template allows, answering its Return to the app link with the stack's
// identities, and refuses another template, a parameter off its pattern or bounds, a missing one with no default, one
// the template lacks, an enclave outside the Enclaves rule's regions, and a stack name a live stack holds.
func TestFakeCloudAwsConsoleChecksTheTemplate(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	aws := NewFakeAws(func() time.Time { return now }, fakeAwsTestTemplateUrl)
	stackId := sidecar.NewId()
	for _, refused := range []struct {
		name   string
		link   string
		reason string
	}{
		{name: "another template", link: fakeAwsTestLink(t, "https://templates.example/other.json", stackId, "us-east-2", nil), reason: "another template"},
		{name: "an invite with a space", reason: "Invite", link: fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", func(values url.Values) {
			values.Set("param_Invite", "ur-authkey synthetic")
		})},
		{name: "a disk past gp3's largest", reason: "DataDiskGiB", link: fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", func(values url.Values) {
			values.Set("param_DataDiskGiB", "16385")
		})},
		{name: "an instance type no shape names", reason: "InstanceType", link: fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", func(values url.Values) {
			values.Set("param_InstanceType", "m6a.48xlarge")
		})},
		{name: "no invite", reason: "Invite", link: fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", func(values url.Values) {
			values.Del("param_Invite")
		})},
		{name: "a parameter the template lacks", reason: "Password", link: fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", func(values url.Values) {
			values.Set("param_Password", "x")
		})},
		{name: "an enclave in another region", reason: "Enclaves", link: fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "ap-southeast-3", func(values url.Values) {
			values.Set("param_Kind", "agents_enclave")
			values.Set("param_Bootstrap", "AAAA")
			values.Set("param_Nonce", strings.Repeat("A", 43))
		})},
	} {
		if _, err := aws.ApproveQuickCreate(refused.link); err == nil || !strings.Contains(err.Error(), refused.reason) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
	returnLink, err := aws.ApproveQuickCreate(fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", nil))
	if err != nil {
		t.Fatal(err)
	}
	fragment, found := strings.CutPrefix(returnLink, "ur://cloud/aws#")
	values, err := url.ParseQuery(fragment)
	if !found || err != nil || values.Get("account") != aws.Account() || values.Get("region") != "us-east-2" ||
		values.Get("stack") != "ur-"+stackId.String() || !strings.HasPrefix(values.Get("anchor"), "arn:aws:rolesanywhere:us-east-2:") ||
		values.Get("role") != "arn:aws:iam::"+aws.Account()+":role/ur-"+stackId.String()+"-devices" {
		t.Fatalf("the return link: %q", returnLink)
	}
	if userData, ok := aws.UserData(stackId); !ok || userData != "ur-authkey-synthetic#bundle" {
		t.Fatalf("the user data: %q", userData)
	}
	if state, instanceType, sizeGiB, ok := aws.Vm(stackId); !ok || state != "running" || instanceType != "m6a.large" || sizeGiB != 10 {
		t.Fatalf("the VM: %s %s %d", state, instanceType, sizeGiB)
	}
	if _, err := aws.ApproveQuickCreate(fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", nil)); err == nil ||
		!strings.Contains(err.Error(), "AlreadyExists") {
		t.Fatalf("a second stack of the same name: %v", err)
	}
}

// Calls with no signature, a forged session, an X.509 signature of no anchor's certificate, or to a host that is not
// the fake's are refused, and each refusal is kept with its code and no credential.
func TestFakeCloudAwsRefusesUnsignedCalls(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	aws := NewFakeAws(func() time.Time { return now }, fakeAwsTestTemplateUrl)
	client := &http.Client{Transport: aws.Transport()}
	send := func(rawUrl string, body string, header map[string]string) *http.Response {
		request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rawUrl, bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range header {
			request.Header.Set(name, value)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response
	}
	stamp := now.Format(fakeAwsStampLayout)
	day := now.Format(fakeAwsDayLayout)
	query := "Action=DescribeInstances&Version=2016-11-15"
	if response := send("https://ec2.us-east-2.aws.example/", query, nil); response.StatusCode != http.StatusForbidden {
		t.Errorf("an unsigned call: %d", response.StatusCode)
	}
	forged := map[string]string{
		"X-Amz-Date":           stamp,
		"X-Amz-Security-Token": "synthetic-token",
		"Authorization": "AWS4-HMAC-SHA256 Credential=ASIASYNTHETIC/" + day + "/us-east-2/ec2/aws4_request, " +
			"SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=" + strings.Repeat("00", 32),
	}
	if response := send("https://ec2.us-east-2.aws.example/", query, forged); response.StatusCode != http.StatusUnauthorized ||
		response.Header.Get("Content-Type") != "text/xml" {
		t.Errorf("a forged session: %d", response.StatusCode)
	}
	if response := send("https://cloudformation.us-east-2.aws.example/", "Action=DescribeStacks&StackName=ur-x", forged); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("a forged CloudFormation call: %d", response.StatusCode)
	}
	if response := send("https://rolesanywhere.us-east-2.aws.example/sessions", `{"durationSeconds":900}`, map[string]string{
		"X-Amz-Date": stamp, "X-Amz-X509": base64.StdEncoding.EncodeToString(fakeAwsTestDeviceCa(t, sidecar.NewId())),
		"Authorization": "AWS4-X509-ECDSA-SHA256 Credential=1/" + day + "/us-east-2/rolesanywhere/aws4_request, " +
			"SignedHeaders=host;x-amz-date;x-amz-x509, Signature=" + strings.Repeat("00", 32),
	}); response.StatusCode != http.StatusForbidden || response.Header.Get("X-Amzn-ErrorType") != "AccessDeniedException" {
		t.Errorf("a session for a CA of no anchor: %d", response.StatusCode)
	}
	if _, err := client.Post("https://ec2.us-east-2.elsewhere.example/", "application/x-www-form-urlencoded", strings.NewReader(query)); err == nil {
		t.Error("the fake answered a host that is not its own")
	}
	calls := aws.Calls()
	if len(calls) != 4 {
		t.Fatalf("%d calls kept", len(calls))
	}
	for _, call := range calls {
		if call.Refused == "" || call.StackId != (sidecar.Id{}) || strings.Contains(call.Resource+call.Action, "synthetic-token") {
			t.Errorf("a refused call kept as %+v", call)
		}
	}
}

// The release's template opens nothing on a stack's VM, and each way a template could open one, or bill a NAT gateway by
// the hour, is named. A stack the account does not hold has no answer.
func TestFakeCloudAwsReadsWhatATemplateLetsIn(t *testing.T) {
	aws := NewFakeAws(time.Now, fakeAwsTestTemplateUrl)
	stackId := sidecar.NewId()
	if openings, ok := aws.Openings(stackId); ok || len(openings) != 0 {
		t.Errorf("a stack nobody made answers %q", openings)
	}
	if _, err := aws.ApproveQuickCreate(fakeAwsTestLink(t, fakeAwsTestTemplateUrl, stackId, "us-east-2", nil)); err != nil {
		t.Fatal(err)
	}
	if openings, ok := aws.Openings(stackId); !ok || len(openings) != 0 {
		t.Errorf("the release's template lets in %q, found %t", openings, ok)
	}

	// as json.Marshal writes it back
	const rule = `{"IpProtocol":"tcp","FromPort":25,"ToPort":25,"CidrIp":"0.0.0.0/0"}`
	for _, c := range []struct {
		name string
		// what the template's resources get, by name, over the release's
		resources map[string]string
		want      []string
	}{
		{name: "an inline rule", resources: map[string]string{
			"EgressOnly": `{"Type": "AWS::EC2::SecurityGroup", "Properties": {"SecurityGroupIngress": [` + rule + `]}}`,
		}, want: []string{"EgressOnly lets in [" + rule + "]"}},
		{name: "a rule of its own", resources: map[string]string{
			"Mail": `{"Type": "AWS::EC2::SecurityGroupIngress", "Properties": ` + rule + `}`,
		}, want: []string{"Mail is an AWS::EC2::SecurityGroupIngress"}},
		{name: "a NAT gateway", resources: map[string]string{
			"Nat": `{"Type": "AWS::EC2::NatGateway", "Properties": {"SubnetId": {"Ref": "Subnet"}}}`,
		}, want: []string{"Nat is an AWS::EC2::NatGateway"}},
		{name: "the network's default group", resources: map[string]string{
			"Vm": `{"Type": "AWS::EC2::Instance", "Properties": {"SubnetId": {"Ref": "Subnet"}}}`,
		}, want: []string{"Vm is outside the template's own security groups"}},
		{name: "a group from elsewhere", resources: map[string]string{
			"Vm": `{"Type": "AWS::EC2::Instance", "Properties": {"SecurityGroupIds": [{"Ref": "EgressOnly"}, "sg-0a1b2c3d"]}}`,
		}, want: []string{"Vm is outside the template's own security groups"}},
	} {
		template := map[string]any{}
		if err := json.Unmarshal(sidecar.CloudAwsStackTemplate(), &template); err != nil {
			t.Fatal(err)
		}
		resources, _ := template["Resources"].(map[string]any)
		for name, resource := range c.resources {
			resources[name] = json.RawMessage(resource)
		}
		encoded, err := json.Marshal(template)
		if err != nil {
			t.Fatal(err)
		}
		if openings := fakeAwsTemplateOpenings(encoded); !slices.Equal(openings, c.want) {
			t.Errorf("%s: %q, want %q", c.name, openings, c.want)
		}
	}
	if openings := fakeAwsTemplateOpenings([]byte("no template")); len(openings) != 1 || !strings.Contains(openings[0], "does not read") {
		t.Errorf("a template that does not read: %q", openings)
	}
}
