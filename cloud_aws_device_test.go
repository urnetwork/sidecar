//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// "Sign in here" on a further device of the member on AWS (DESIGN-COMPUTE.md §11.3; ENC-5, D-ENC-21): its own stack of one
// trust anchor, made by the person, and the removal of the first device that leaves it working.

package sidecar_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The settings of a device whose release publishes both templates.
func cloudAwsTestReleaseSettings(aws *sidecartest.FakeAws) func(settings *sidecar.CloudSettings) {
	return func(settings *sidecar.CloudSettings) {
		settings.Clouds[sidecar.CloudAws].EndpointUrls = aws.EndpointUrls()
		settings.Aws.TemplateUrl = cloudAwsTestTemplateUrl
		settings.Aws.DeviceTemplateUrl = cloudAwsTestDeviceTemplateUrl
	}
}

// The phone made the stack. The laptop holds no credential: "Sign in here" opens the device template's page for its own
// certificate, and once the person approves it the laptop reads the VM, by its own key, with nothing of the phone's or of
// the VM changed. Losing the credential, each device opens the outputs of the stack that made its own anchor. The
// phone's removal refuses the phone and leaves the laptop's access.
func TestCloudAwsFurtherDeviceSignsInByItsOwnStack(t *testing.T) {
	ctx := t.Context()
	member := sidecar.NewCloudAwsMemberWorldForTest(t)
	aws := sidecartest.NewFakeAws(member.Now, cloudAwsTestTemplateUrl)
	aws.SetDeviceTemplateUrl(cloudAwsTestDeviceTemplateUrl)
	phone := member.Device(t, false, aws.Transport(), cloudAwsTestReleaseSettings(aws))
	plan := sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "eu-west-1"}
	created, err := phone.Wizard.Create(ctx, &sidecar.CloudCreateParams{Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	stackId := created.Record.StackId
	phoneLink, err := aws.ApproveQuickCreate(created.SignIn.Url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Wizard.SignInEnd(ctx, created.SignIn.SignInId, phoneLink); err != nil {
		t.Fatal(err)
	}
	if err := aws.Boot(stackId, sidecar.NewId(), strings.Repeat("0123456789", 6)); err != nil {
		t.Fatal(err)
	}
	if pending, err := phone.Wizard.Create(ctx, &sidecar.CloudCreateParams{StackId: &stackId}); err != nil || pending.Pending != "admission" {
		t.Fatalf("the phone's create: %+v, %v", pending, err)
	}
	before := phone.Record(t, stackId)
	userData, _ := aws.UserData(stackId)
	anchors := aws.TrustAnchors(stackId)

	// the laptop has no credential of its own
	laptop := member.Device(t, true, aws.Transport(), cloudAwsTestReleaseSettings(aws))
	if _, err := laptop.Wizard.Status(ctx, stackId); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("the laptop's read before its sign-in: %v", err)
	}
	asked := len(aws.Calls())
	begin := func(device *sidecar.CloudAwsMemberDeviceForTest) *sidecar.CloudSignInStart {
		t.Helper()
		start, err := device.Wizard.SignInBegin(ctx, &sidecar.CloudSignInBeginArgs{StackId: stackId})
		if err != nil {
			t.Fatal(err)
		}
		return start
	}

	// the phone's own link does not sign the laptop in: its anchor trusts the phone's certificate
	if _, err := laptop.Wizard.SignInEnd(ctx, begin(laptop).SignInId, phoneLink); err == nil {
		t.Fatal("the phone's link signed the laptop in")
	}
	// nor does a link naming another profile of the account sign either device in, before AWS is asked
	profileArn := before.Resources.Names["profile"]
	otherProfile := strings.Replace(phoneLink, profileArn, profileArn[:strings.LastIndex(profileArn, "/")+1]+sidecar.NewId().String(), 1)
	if otherProfile == phoneLink {
		t.Fatal("the link names no profile of the record's")
	}
	for _, device := range []*sidecar.CloudAwsMemberDeviceForTest{laptop, phone} {
		start := begin(device)
		calls := len(aws.Calls())
		if _, err := device.Wizard.SignInEnd(ctx, start.SignInId, otherProfile); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn ||
			!strings.Contains(err.Error(), "another stack's profile") || len(aws.Calls()) != calls {
			t.Fatalf("a link of another profile: %v", err)
		}
	}

	start := begin(laptop)
	parsed, err := url.Parse(start.Url)
	if err != nil || parsed.Query().Get("region") != "eu-west-1" {
		t.Fatalf("the device link: %q, %v", start.Url, err)
	}
	identity, err := laptop.Keyring.Identity(stackId, laptop.SidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	_, query, _ := strings.Cut(parsed.EscapedFragment(), "?")
	values, err := url.ParseQuery(query)
	if err != nil || values.Get("templateURL") != cloudAwsTestDeviceTemplateUrl || values.Get("stackName") != "ur-"+stackId.String()+"-"+identity.CertificateSha256[:16] ||
		values.Get("param_Profile") != before.Resources.Names["profile"] || values.Get("param_Stack") != stackId.String() || len(values) != 5 {
		t.Fatalf("the device link's values: %q, %v", values, err)
	}
	returned, err := aws.ApproveQuickCreate(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.Wizard.SignInEnd(ctx, start.SignInId, returned); err != nil {
		t.Fatalf("the laptop's sign-in: %v", err)
	}
	if status, err := laptop.Wizard.Status(ctx, stackId); err != nil || status.Vm == nil || status.Vm.State != "running" {
		t.Fatalf("the laptop's read: %+v, %v", status, err)
	}
	after := laptop.Record(t, stackId)
	if len(before.Devices) != 1 || len(after.Devices) != 2 || after.Devices[0] != before.Devices[0] || after.Devices[1].SidecarId != laptop.SidecarId ||
		after.Devices[1].CertificateSha256 != identity.CertificateSha256 {
		t.Fatalf("the record's devices: %+v, then %+v", before.Devices, after.Devices)
	}
	if now, _ := aws.UserData(stackId); now != userData || len(anchors) != 1 || len(aws.TrustAnchors(stackId)) != 2 ||
		!slices.Contains(aws.TrustAnchors(stackId), anchors[0]) || len(cloudAwsTestVmActs(aws.Calls()[asked:])) != 0 {
		t.Fatal("the laptop's sign-in changed the VM or the phone's anchor")
	}

	// signing in again, each device opens the stack its own anchor stands in
	for _, device := range []*sidecar.CloudAwsMemberDeviceForTest{laptop, phone} {
		if err := device.Credentials.Delete(stackId); err != nil {
			t.Fatal(err)
		}
		again := begin(device)
		link, err := aws.OpenOutputs(again.Url)
		if err != nil {
			t.Fatalf("the outputs at %q: %v", again.Url, err)
		}
		if _, err := device.Wizard.SignInEnd(ctx, again.SignInId, link); err != nil {
			t.Fatalf("signing in again: %v", err)
		}
		if _, err := device.Wizard.Status(ctx, stackId); err != nil {
			t.Fatal(err)
		}
	}
	if record := laptop.Record(t, stackId); len(record.Devices) != 2 {
		t.Fatalf("signing in again kept %d devices", len(record.Devices))
	}

	// the phone is revoked, by the laptop: the phone's next session is refused, the laptop's stands
	phoneIdentity, err := phone.Keyring.Identity(stackId, phone.SidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := laptop.Adapter.RemoveIdentity(ctx, after.Resources, phoneIdentity.CertificateSha256); err != nil {
		t.Fatalf("the phone's removal: %v", err)
	}
	member.Advance(t, 16*time.Minute)
	if _, err := phone.Wizard.Status(ctx, stackId); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("the revoked phone's read: %v", err)
	}
	if status, err := laptop.Wizard.Status(ctx, stackId); err != nil || status.Vm.State != "running" {
		t.Fatalf("the laptop's read after the phone's removal: %+v, %v", status, err)
	}
}

// A release that publishes no device template refuses a further device, and the first device still signs in again.
func TestCloudAwsFurtherDeviceNeedsTheReleasesTemplate(t *testing.T) {
	ctx := t.Context()
	member := sidecar.NewCloudAwsMemberWorldForTest(t)
	aws := sidecartest.NewFakeAws(member.Now, cloudAwsTestTemplateUrl)
	without := func(settings *sidecar.CloudSettings) {
		cloudAwsTestReleaseSettings(aws)(settings)
		settings.Aws.DeviceTemplateUrl = sidecar.DefaultCloudAwsSettings().DeviceTemplateUrl
	}
	phone := member.Device(t, false, aws.Transport(), without)
	plan := sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "eu-west-1"}
	created, err := phone.Wizard.Create(ctx, &sidecar.CloudCreateParams{Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	link, err := aws.ApproveQuickCreate(created.SignIn.Url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Wizard.SignInEnd(ctx, created.SignIn.SignInId, link); err != nil {
		t.Fatal(err)
	}
	if err := aws.Boot(created.Record.StackId, sidecar.NewId(), strings.Repeat("0123456789", 6)); err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Wizard.Create(ctx, &sidecar.CloudCreateParams{StackId: &created.Record.StackId}); err != nil {
		t.Fatal(err)
	}
	args := &sidecar.CloudSignInBeginArgs{StackId: created.Record.StackId}
	if start, err := member.Device(t, true, aws.Transport(), without).Wizard.SignInBegin(ctx, args); sidecar.CloudErrorCode(err) != sidecar.CloudCodeNotOffered {
		t.Fatalf("a further device with no template: %+v, %v", start, err)
	}
	if _, err := phone.Wizard.SignInBegin(ctx, args); err != nil {
		t.Fatal(err)
	}
}

// The device template makes one trust anchor for the managed stack's tag and nothing else, so approving it can touch no
// VM, role or network; its parameters are the link's, and its output is the managed stack's Return to the app link.
func TestCloudAwsDeviceTemplateMakesOneTrustAnchor(t *testing.T) {
	template := struct {
		Transform  json.RawMessage
		Parameters map[string]map[string]any
		Resources  map[string]struct {
			Type       string
			Properties map[string]any
		}
		Outputs map[string]struct {
			Value map[string]string
		}
	}{}
	if err := json.Unmarshal(sidecar.CloudAwsDeviceTemplate(), &template); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for name := range template.Parameters {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, sidecar.CloudAwsDeviceLinkParametersForTest()) {
		t.Fatalf("the template's parameters: %q", names)
	}
	anchor, found := template.Resources["Anchor"]
	if len(template.Transform) != 0 || len(template.Resources) != 1 || !found || anchor.Type != "AWS::RolesAnywhere::TrustAnchor" {
		t.Fatalf("the template's resources: %+v", template.Resources)
	}
	tags, err := json.Marshal(anchor.Properties["Tags"])
	if err != nil || string(tags) != `[{"Key":"ur:stack","Value":{"Ref":"Stack"}}]` {
		t.Fatalf("the anchor's tags: %s, %v", tags, err)
	}
	output := template.Outputs["ReturnToApp"].Value["Fn::Sub"]
	if !strings.HasPrefix(output, sidecar.DefaultCloudAwsSettings().ReturnUrl+"#") || !strings.Contains(output, "&stack=ur-${Stack}&") ||
		!strings.HasSuffix(output, "&role=arn:aws:iam::${AWS::AccountId}:role/ur-${Stack}-devices") {
		t.Fatalf("the output: %q", output)
	}
}
