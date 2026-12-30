//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A session's credentials, valid for the suite's quarter hour.
func cloudAwsTestCredentials() *cloudAwsCredentials {
	return &cloudAwsCredentials{
		accessKeyId:     cloudAwsTestAccessKeyId,
		secretAccessKey: cloudAwsTestSecretAccessKey,
		sessionToken:    "synthetic-session-token",
		expiration:      cloudAwsTestSuiteTime.Add(15 * time.Minute),
	}
}

// Checks request is a Query call signed under cloudAwsTestCredentials for ec2 in us-east-2, recomputing the signature
// over the headers it names, and returns its form.
func cloudAwsTestVerifyQuery(t *testing.T, request *http.Request) url.Values {
	t.Helper()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	if request.Method != http.MethodPost || request.URL.Path != "/" ||
		request.Header.Get("X-Amz-Security-Token") != "synthetic-session-token" {
		t.Errorf("%s %s, token %q", request.Method, request.URL.Path, request.Header.Get("X-Amz-Security-Token"))
	}
	authorization := request.Header.Get("Authorization")
	resigned, err := http.NewRequest(request.Method, "https://"+request.Host+"/", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resigned.Header.Set("Content-Type", request.Header.Get("Content-Type"))
	if err := cloudAwsSignHmac(resigned, body, cloudAwsTestCredentials(), "us-east-2", "ec2",
		cloudAwsTestSuiteTime); err != nil {
		t.Fatal(err)
	}
	if resigned.Header.Get("Authorization") != authorization || !strings.Contains(authorization,
		"SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,") {
		t.Errorf("EC2 would refuse the signature %s", authorization)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	return form
}

// An EC2 GetConsoleOutput answer for instanceId carrying output.
func cloudAwsTestConsoleAnswer(instanceId string, output []byte) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<GetConsoleOutputResponse xmlns="http://ec2.aws.example/doc/2016-11-15/">
    <requestId>00000000-0000-4000-8000-000000000000</requestId>
    <instanceId>%s</instanceId>
    <timestamp>2015-08-30T12:35:00.000Z</timestamp>
    <output>%s</output>
</GetConsoleOutputResponse>`, instanceId, base64.StdEncoding.EncodeToString(output))
}

func TestCloudAwsConsoleOutputBounded(t *testing.T) {
	instanceId := "i-0123456789abcdef0"
	bootLine := []byte("ur-cloud-v1 boot sidecar_id=00112233445566778899aabbccddeeff safety=" +
		strings.Repeat("0123456789", 6) + "\n")
	var answer string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		form := cloudAwsTestVerifyQuery(t, request)
		if form.Get("Action") != "GetConsoleOutput" || form.Get("Version") != "2016-11-15" ||
			form.Get("InstanceId") != instanceId || form.Get("Latest") != "true" || len(form) != 4 {
			t.Errorf("asked %v", form)
		}
		io.WriteString(writer, answer)
	}))
	defer server.Close()
	settings := cloudAwsTestServerSettings(server)
	read := func() ([]byte, error) {
		return cloudAwsConsoleOutput(context.Background(), server.Client(), settings, cloudAwsTestCredentials(),
			"us-east-2", instanceId, settings.ConsoleOutputByteCount, cloudAwsTestSuiteTime)
	}

	answer = cloudAwsTestConsoleAnswer(instanceId, bootLine)
	output, err := read()
	if err != nil || !bytes.Equal(output, bootLine) {
		t.Fatalf("output %q, %v", output, err)
	}
	// exactly the bound is kept whole
	full := bytes.Repeat([]byte("e"), int(settings.ConsoleOutputByteCount))
	answer = cloudAwsTestConsoleAnswer(instanceId, full)
	if output, err := read(); err != nil || !bytes.Equal(output, full) {
		t.Fatalf("a full console: %d bytes, %v", len(output), err)
	}
	for _, refused := range []struct {
		name   string
		answer string
	}{
		{name: "one byte past the bound", answer: cloudAwsTestConsoleAnswer(instanceId, append(full, 'x'))},
		{name: "another instance's", answer: cloudAwsTestConsoleAnswer("i-0fedcba9876543210", bootLine)},
		{name: "not base64", answer: strings.Replace(cloudAwsTestConsoleAnswer(instanceId, bootLine), "<output>",
			"<output>*", 1)},
		{name: "another answer", answer: `<DescribeInstancesResponse><instanceId>` + instanceId +
			`</instanceId></DescribeInstancesResponse>`},
		{name: "an answer past the response bound", answer: cloudAwsTestConsoleAnswer(instanceId, bootLine) +
			strings.Repeat(" ", int(settings.ResponseByteCount))},
	} {
		answer = refused.answer
		if output, err := read(); !errors.Is(err, errCloudAwsResponse) || output != nil {
			t.Errorf("%s: %d bytes, %v", refused.name, len(output), err)
		}
	}
}

func TestCloudAwsQueryRefusals(t *testing.T) {
	testStandInsOnly(t)
	status, sent := http.StatusForbidden, atomic.Int32{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sent.Add(1)
		writer.WriteHeader(status)
		io.WriteString(writer, `<?xml version="1.0" encoding="UTF-8"?><Response><Errors><Error><Code>UnauthorizedOperation</Code>`+
			`<Message>You are not authorized to perform this operation.</Message></Error></Errors>`+
			`<RequestID>00000000-0000-4000-8000-000000000000</RequestID></Response>`)
	}))
	defer server.Close()
	settings := cloudAwsTestServerSettings(server)
	query := func(credentials *cloudAwsCredentials, instanceId string) error {
		_, err := cloudAwsConsoleOutput(context.Background(), server.Client(), settings, credentials, "us-east-2",
			instanceId, settings.ConsoleOutputByteCount, cloudAwsTestSuiteTime)
		return err
	}

	// the role removed in the console: access removed, with EC2's code and no message
	err := query(cloudAwsTestCredentials(), "i-0123456789abcdef0")
	statusError := &cloudAwsStatusError{}
	if !errors.Is(err, errCloudAwsAccessRemoved) || !errors.As(err, &statusError) ||
		statusError.code != "UnauthorizedOperation" || strings.Contains(err.Error(), "not authorized") {
		t.Errorf("a refused session: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := query(cloudAwsTestCredentials(), "i-0123456789abcdef0"); !errors.Is(err, errCloudAwsResponse) ||
		errors.Is(err, errCloudAwsAccessRemoved) {
		t.Errorf("an outage: %v", err)
	}

	// refused before anything is sent
	before := sent.Load()
	expired := cloudAwsTestCredentials()
	expired.expiration = cloudAwsTestSuiteTime
	if err := query(expired, "i-0123456789abcdef0"); !errors.Is(err, errCloudAwsSign) {
		t.Errorf("an expired session: %v", err)
	}
	for _, instanceId := range []string{"", "i-", "i-0123456789ABCDEF0", "vol-0123456789abcdef0", "i-01234567&Latest=false"} {
		if err := query(cloudAwsTestCredentials(), instanceId); !errors.Is(err, errCloudAwsSettings) {
			t.Errorf("instance %q: %v", instanceId, err)
		}
	}
	for _, call := range [][2]string{{"s3", "ListBuckets"}, {"sts", "GetCallerIdentity"}, {cloudAwsServiceIam, "ListUsers"}, {cloudAwsServiceRolesAnywhere, "ListProfiles"}} {
		if _, err := cloudAwsQuery(context.Background(), server.Client(), settings, cloudAwsTestCredentials(), call[0],
			"us-east-2", call[1], nil, cloudAwsTestSuiteTime); !errors.Is(err, errCloudAwsSettings) {
			t.Errorf("%s, which the adapter does not call: %v", strings.Join(call[:], " "), err)
		}
	}
	if after := sent.Load(); after != before {
		t.Errorf("%d refused calls were sent", after-before)
	}
}

// A transport that reaches nothing: a test whose adapter must not call AWS fails if it does.
type cloudAwsTestNoTransport struct {
	t *testing.T
}

func (self cloudAwsTestNoTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.t.Errorf("AWS was called: %s %s", request.Method, request.URL.Host)
	return nil, errors.New("no network in this test")
}

// An adapter over a keychain in memory on *now, with the synthetic release template, the settings as change leaves
// them, and no network.
func newCloudAwsTestAdapter(t *testing.T, now *time.Time, change func(settings *CloudSettings)) (*cloudAwsAdapter, error) {
	t.Helper()
	testStandInsOnly(t)
	settings := DefaultCloudSettings()
	settings.Aws.TemplateUrl = "https://templates.example/ur-cloud/v1/cloud_aws_stack.json"
	if change != nil {
		change(settings)
	}
	secrets := newGkmTestSecrets()
	clock := func() time.Time { return *now }
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Now: clock, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewCloudAwsAdapter(&CloudAwsAdapterArgs{
		Keyring: keyring, Credentials: NewCloudCredentialStore(secrets), Client: &http.Client{Transport: cloudAwsTestNoTransport{t: t}},
		Now: clock, Settings: settings,
	})
	if err != nil {
		return nil, err
	}
	return adapter.(*cloudAwsAdapter), nil
}

// The plan's instance type is the shape's and its disk the offer's least where none is asked; its price comes from
// the build's table, an enclave's with the 10% SEV-SNP fee, and is none where the table lists not the region or there is
// none; what AWS does not offer is refused, and a malformed table refuses the adapter.
func TestCloudAwsPlanPricesFromTheReleaseTable(t *testing.T) {
	ctx := context.Background()
	now := cloudAwsTestSuiteTime
	built, err := newCloudAwsTestAdapter(t, &now, nil)
	if err != nil {
		t.Fatal(err)
	}
	indexer := &CloudPlanArgs{Cloud: CloudAws, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-east-2"}
	plan, err := built.Plan(ctx, indexer)
	if err != nil || plan.Price == nil || plan.Price.VmNanoUsdPerHour <= 0 || plan.Price.Source != CloudPriceSourceTable || plan.Price.TableDate == "" {
		t.Fatalf("a plan with the build's own table: %+v, %v", plan, err)
	}
	bare, err := newCloudAwsTestAdapter(t, &now, func(settings *CloudSettings) { settings.Aws.PriceTable = CloudPriceTable{} })
	if err != nil {
		t.Fatal(err)
	}
	plan, err = bare.Plan(ctx, indexer)
	if err != nil || plan.MachineType != "m6a.large" || plan.DataDiskGiB != 10 || plan.Price != nil {
		t.Fatalf("a plan with no table: %+v, %v", plan, err)
	}
	table := &CloudPriceTable{
		Date:                  "2026-12-01",
		VmNanoUsdPerHour:      map[string]map[string]int64{"us-east-2": {"m6a.large": 86_400_000, "m6a.xlarge": 172_800_000}},
		DiskGibNanoUsdPerHour: map[string]int64{"us-east-2": 110_000},
	}
	priced, err := newCloudAwsTestAdapter(t, &now, func(settings *CloudSettings) { settings.Aws.PriceTable = *table })
	if err != nil {
		t.Fatal(err)
	}
	plan, err = priced.Plan(ctx, indexer)
	if err != nil || plan.Price == nil || plan.Price.VmNanoUsdPerHour != 86_400_000 || plan.Price.DiskNanoUsdPerHour != 1_100_000 ||
		plan.Price.Source != CloudPriceSourceTable || plan.Price.TableDate != "2026-12-01" {
		t.Fatalf("an indexer's price: %+v, %v", plan, err)
	}
	enclave := *indexer
	enclave.Kind, enclave.DataDiskGiB = CloudKindAgentsEnclave, 20
	if plan, err = priced.Plan(ctx, &enclave); err != nil || plan.Price.VmNanoUsdPerHour != 95_040_000 || plan.Price.DiskNanoUsdPerHour != 2_200_000 {
		t.Fatalf("an enclave's price: %+v, %v", plan, err)
	}
	unlisted := *indexer
	unlisted.Region = "eu-west-1"
	if plan, err = priced.Plan(ctx, &unlisted); err != nil || plan.Price != nil {
		t.Fatalf("a region the table lists not: %+v, %v", plan, err)
	}
	for _, change := range []func(args *CloudPlanArgs){
		func(args *CloudPlanArgs) { args.Cloud = CloudGcp },
		func(args *CloudPlanArgs) { args.Region = "ap-south-1" },
		func(args *CloudPlanArgs) { args.Shape = "cpu-64" },
		func(args *CloudPlanArgs) { args.Kind = "gpu_enclave" },
		func(args *CloudPlanArgs) { args.DataDiskGiB = 16*1024 + 1 },
		func(args *CloudPlanArgs) { args.DataDiskGiB = 9 },
	} {
		args := *indexer
		change(&args)
		if _, err := priced.Plan(ctx, &args); CloudErrorCode(err) != CloudCodeNotOffered {
			t.Errorf("%+v: %v", args, err)
		}
	}
	for _, malformed := range []func(table *CloudPriceTable){
		func(table *CloudPriceTable) { table.Date = "December 2026" },
		func(table *CloudPriceTable) { table.VmNanoUsdPerHour["us-east-2"]["m6a.large"] = -1 },
		func(table *CloudPriceTable) { table.VmNanoUsdPerHour["US-EAST-2"] = map[string]int64{} },
		func(table *CloudPriceTable) { table.VmNanoUsdPerHour["us-east-2"]["M6A large"] = 1 },
		func(table *CloudPriceTable) { table.DiskGibNanoUsdPerHour["us-east-2"] = -1 },
		func(table *CloudPriceTable) { table.Date = "" },
	} {
		copied := &CloudPriceTable{Date: table.Date, VmNanoUsdPerHour: map[string]map[string]int64{"us-east-2": {"m6a.large": 1}},
			DiskGibNanoUsdPerHour: map[string]int64{"us-east-2": 1}}
		malformed(copied)
		if _, err := newCloudAwsTestAdapter(t, &now, func(settings *CloudSettings) { settings.Aws.PriceTable = *copied }); !errors.Is(err, errCloudAwsSettings) {
			t.Errorf("a malformed table %+v: %v", copied, err)
		}
	}
}

// A console create is the quick-create link for a cloud indexer, which holds the stack until the person returns or the
// sign-in lapses, and is refused for an enclave, whose bootstrap this build does not make, and where no release set a
// template; a sign-in for an existing stack is its outputs page, and none is begun for a new stack; a Return to the
// app link of another stack or region is refused before AWS is asked; and the adapter never makes a stack itself.
func TestCloudAwsConsoleCreateAndSignIn(t *testing.T) {
	ctx := context.Background()
	now := cloudAwsTestSuiteTime
	adapter, err := newCloudAwsTestAdapter(t, &now, nil)
	if err != nil {
		t.Fatal(err)
	}
	stackId := NewId()
	identity, err := adapter.args.Keyring.Identity(stackId, NewId(), true)
	if err != nil {
		t.Fatal(err)
	}
	plan := &CloudPlan{Cloud: CloudAws, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-east-2", MachineType: "m6a.large", DataDiskGiB: 10}
	args := &CloudCreateArgs{StackId: stackId, Plan: plan, Invite: "ur-authkey-synthetic#bundle", Identity: identity}
	if _, err := adapter.CreateStack(ctx, args); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("the adapter made a stack: %v", err)
	}
	enclavePlan := *plan
	enclavePlan.Kind = CloudKindIndexerEnclave
	if _, err := adapter.BeginConsoleCreate(ctx, &CloudCreateArgs{StackId: stackId, Plan: &enclavePlan, Invite: args.Invite, Identity: identity}); CloudErrorCode(err) != CloudCodeEvidence {
		t.Fatalf("an enclave's console create with no bootstrap bundle: %v", err)
	}
	bootstrap, nonce := []byte("a synthetic bootstrap bundle\xff"), bytes.Repeat([]byte{0x5a}, cloudAwsNonceByteCount)
	enclaveStart, err := adapter.BeginConsoleCreate(ctx, &CloudCreateArgs{
		StackId: stackId, Plan: &enclavePlan, Invite: args.Invite, Identity: identity, Bootstrap: bootstrap, Nonce: nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string][]byte{cloudAwsParameterBootstrap: bootstrap, cloudAwsParameterNonce: nonce} {
		if want := "&param_" + name + "=" + base64.RawURLEncoding.EncodeToString(value); !strings.Contains(enclaveStart.Url, want+"&") && !strings.HasSuffix(enclaveStart.Url, want) {
			t.Errorf("an enclave's link carries no %s: %s", name, enclaveStart.Url)
		}
	}
	untemplated, err := newCloudAwsTestAdapter(t, &now, func(settings *CloudSettings) { settings.Aws.TemplateUrl = "" })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untemplated.BeginConsoleCreate(ctx, args); CloudErrorCode(err) != CloudCodeNotOffered {
		t.Fatalf("a console create with no release template: %v", err)
	}

	start, err := adapter.BeginConsoleCreate(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(start.Url)
	if err != nil || link.Query().Get("region") != "us-east-2" || !strings.Contains(link.Fragment, "stackName=ur-"+stackId.String()) {
		t.Fatalf("the quick-create link: %q", start.Url)
	}
	if _, err := adapter.FindStack(ctx, stackId); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("a find while the link is open: %v", err)
	}
	now = now.Add(DefaultCloudSettings().SignInLifetime)
	if found, err := adapter.FindStack(ctx, stackId); err != nil || found != nil {
		t.Fatalf("a find once the link lapsed: %+v, %v", found, err)
	}

	// Return to the app links refused before any session
	for _, answer := range []string{
		"ur://cloud/aws#account=123456789012&region=us-east-2&stack=ur-" + NewId().String() +
			"&anchor=arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/0f0e0d0c-0b0a-4909-8807-060504030201" +
			"&profile=arn:aws:rolesanywhere:us-east-2:123456789012:profile/01020304-0506-4708-8900-0a0b0c0d0e0f" +
			"&role=arn:aws:iam::123456789012:role/ur-" + stackId.String() + "-devices",
		"https://cloud.example/aws#account=123456789012",
	} {
		if _, err := adapter.EndSignIn(ctx, start, answer); CloudErrorCode(err) != CloudCodeSignIn {
			t.Errorf("the return link %q: %v", answer, err)
		}
	}
	elsewhere := strings.NewReplacer("us-east-2", "eu-west-1").Replace(cloudAwsTestReturnLink(cloudAwsStackName(stackId), nil))
	if _, err := adapter.EndSignIn(ctx, start, elsewhere); CloudErrorCode(err) != CloudCodeSignIn {
		t.Errorf("a return link of another region: %v", err)
	}
	if _, err := adapter.EndSignIn(ctx, &CloudSignInStart{}, elsewhere); CloudErrorCode(err) != CloudCodeSignIn {
		t.Errorf("a sign-in no adapter began: %v", err)
	}

	// a sign-in for an existing stack opens its outputs page; a new stack's is create's link
	if _, err := adapter.BeginSignIn(ctx, &CloudSignInBeginArgs{Cloud: CloudAws, Region: "us-east-2"}); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("a sign-in for a new stack: %v", err)
	}
	if _, err := adapter.BeginSignIn(ctx, &CloudSignInBeginArgs{Cloud: CloudAws, StackId: stackId, Region: "us-east-2.example"}); CloudErrorCode(err) != CloudCodeNotOffered {
		t.Fatalf("a sign-in for a malformed region: %v", err)
	}
	outputs, err := adapter.BeginSignIn(ctx, &CloudSignInBeginArgs{Cloud: CloudAws, StackId: stackId, Region: "us-east-2"})
	if err != nil || outputs.Url != DefaultCloudAwsSettings().ConsoleUrl+"?region=us-east-2#/stacks/outputs?stackId=ur-"+stackId.String() {
		t.Fatalf("the outputs page: %+v, %v", outputs, err)
	}
}

// EC2's instance states as the wizard names them.
func TestCloudAwsVmStates(t *testing.T) {
	for state, want := range map[string]string{
		"pending": "starting", "running": "running", "stopping": "stopping", "shutting-down": "stopping", "stopped": "stopped",
		"terminated": "gone", "": "gone",
	} {
		if got := cloudAwsVmState(state); got != want {
			t.Errorf("%q: %q, want %q", state, got, want)
		}
	}
}

// The AWS wizard's requests follow no redirect, as http_redirect_test.go says of the others.
func TestCloudAwsWizardFollowsNoRedirect(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	aws, err := newCloudAwsTestAdapter(t, &now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if aws.client.CheckRedirect == nil || aws.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("the AWS wizard follows a redirect")
	}
}
