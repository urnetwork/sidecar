//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The AWS adapter's first path (STORAGE-814 T67; FS-143's AWS part; DESIGN-COMPUTE.md §11.7's steps 1 to 6 on AWS): a
// control session's cloud.create on a real Sidecar hosted by a daemon, over the AWS adapter and sidecartest's FakeAws,
// through the person's console and back to the VM's designation, then the kept credential's acts on the stack.

package sidecar_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The release's template urls the tests' settings and fake share; no real bucket.
const (
	cloudAwsTestTemplateUrl       = "https://templates.example/ur-cloud/v1/cloud_aws_stack.json"
	cloudAwsTestDeviceTemplateUrl = "https://templates.example/ur-cloud/v1/cloud_aws_device.json"
)

// The code an rpc error's text starts with, the CloudError's.
func cloudAwsTestCode(err error) string {
	if err == nil {
		return ""
	}
	_, message, _ := strings.Cut(err.Error(), ": ")
	code, _, _ := strings.Cut(message, ":")
	return code
}

// cloud.clouds offers AWS with its sign-in; cloud.create plans the stack, mints the invite and answers the quick-create
// link as a pending sign-in, holding the stack until the person returns; the person approves the stack in the fake
// console, whose Return to the app ends the sign-in with the device's first session; the next create finds the VM by
// its name and tag, reads its boot line through GetConsoleOutput and opens the admission card; once the network admits
// the VM, create designates it. Then the kept credential stops, resizes, starts and reads the VM. Every AWS call is
// signed and answered under the stack's own role, and no reply holds a session's key or token.
func TestCloudAwsDaemonCreateThroughTheConsole(t *testing.T) {
	var world *sidecar.CloudAwsDaemonWorldForTest
	aws := sidecartest.NewFakeAws(func() time.Time { return world.Now() }, cloudAwsTestTemplateUrl)
	world = sidecar.NewCloudAwsDaemonWorldForTest(t, aws.EndpointUrls(), aws.Transport(), cloudAwsTestTemplateUrl)

	offers := []*sidecar.CloudOffer{}
	if err := world.Call(t, sidecar.DaemonMethodCloudClouds, &sidecar.DaemonCloudStackParams{}, false, &offers); err != nil {
		t.Fatal(err)
	}
	if len(offers) != 1 || offers[0].Cloud != sidecar.CloudAws || !offers[0].SignIn ||
		!slices.Equal(offers[0].KindRegions[sidecar.CloudKindIndexer], []string{"us-east-2", "eu-west-1"}) {
		t.Fatalf("the offers: %+v", offers)
	}
	planArgs := sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-east-2"}
	plan := &sidecar.CloudPlan{}
	if err := world.Call(t, sidecar.DaemonMethodCloudPlan, &sidecar.DaemonCloudPlanParams{CloudPlanArgs: planArgs}, false, plan); err != nil {
		t.Fatal(err)
	}
	if plan.MachineType != "m6a.large" || plan.DataDiskGiB != 10 || plan.Price == nil || plan.Price.TableDate == "" {
		t.Fatalf("the plan: %+v", plan)
	}

	// create: the invite minted, the console's page held open as a sign-in
	created := &sidecar.CloudCreateResult{}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: planArgs}}, true, created); err != nil {
		t.Fatalf("cloud.create: %v", err)
	}
	record := created.Record
	if created.Pending != sidecar.CloudPendingSignIn || created.SignIn == nil || record == nil || record.Resources != nil ||
		record.Step != sidecar.CloudStepInvite || world.MintCount() != 1 {
		t.Fatalf("the first create: %+v, %+v", created, record)
	}
	link, err := url.Parse(created.SignIn.Url)
	console, _ := url.Parse(sidecar.DefaultCloudAwsSettings().ConsoleUrl)
	if err != nil || link.Host != console.Host || link.Query().Get("region") != "us-east-2" ||
		!strings.Contains(link.Fragment, "stackName=ur-"+record.StackId.String()) {
		t.Fatalf("the quick-create link: %q", created.SignIn.Url)
	}
	stackParams := &sidecar.DaemonCloudStackParams{StackId: record.StackId}
	resume := &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{StackId: &record.StackId}}
	// a create while the link is open mints nothing more and makes nothing
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, resume, true, nil); cloudAwsTestCode(err) != sidecar.CloudCodeSignIn || world.MintCount() != 1 {
		t.Fatalf("a create while the console is open: %v, %d minted", err, world.MintCount())
	}
	if calls := aws.Calls(); len(calls) != 0 {
		t.Fatalf("AWS was called before the person approved the stack: %+v", calls[0])
	}

	// the person approves the stack in their console and returns to the app
	returnLink, err := aws.ApproveQuickCreate(created.SignIn.Url)
	if err != nil {
		t.Fatal(err)
	}
	if userData, ok := aws.UserData(record.StackId); !ok || !strings.HasPrefix(userData, "ur-authkey-") {
		t.Fatal("the VM's user data is not the invite")
	}
	credential := &sidecar.CloudCredential{}
	end := &sidecar.DaemonCloudSignInEndParams{SignInId: created.SignIn.SignInId, Answer: returnLink}
	if err := world.Call(t, sidecar.DaemonMethodCloudSignInEnd, end, false, credential); err != nil {
		t.Fatalf("cloud.sign_in_end: %v", err)
	}
	if credential.Cloud != sidecar.CloudAws || credential.StackId != record.StackId || credential.Account != aws.Account() ||
		credential.Region != "us-east-2" || len(credential.Identifiers) != 3 {
		t.Fatalf("the kept credential: %+v", credential)
	}

	// the VM boots and writes its boot line; create finds it, reads the line and opens the admission card
	vmId, safety := world.Vm()
	if err := aws.Boot(record.StackId, vmId, safety); err != nil {
		t.Fatal(err)
	}
	pending := &sidecar.CloudCreateResult{}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, resume, true, pending); err != nil {
		t.Fatalf("the resumed create: %v", err)
	}
	if pending.Pending != "admission" || pending.Record.SidecarId == nil || *pending.Record.SidecarId != vmId ||
		pending.Record.Resources == nil || !strings.HasPrefix(pending.Record.Resources.Names["instance"], "i-") ||
		world.MintCount() != 1 {
		t.Fatalf("the resumed create: %+v", pending)
	}
	world.Admit()
	designated := &sidecar.CloudCreateResult{}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, resume, true, designated); err != nil {
		t.Fatalf("the create after admission: %v", err)
	}
	if designated.Pending != "" || designated.Record.Step != sidecar.CloudStepDesignate || world.PostedIndexerSets(t) != 1 {
		t.Fatalf("the designation: %+v", designated)
	}

	// the kept credential's acts on the stack
	status := &sidecar.CloudStackStatus{}
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil {
		t.Fatal(err)
	}
	if status.Vm == nil || status.Vm.State != "running" || status.Vm.MachineType != "m6a.large" || status.Vm.DataDiskGiB != 10 {
		t.Fatalf("the status: %+v", status.Vm)
	}
	resize := &sidecar.DaemonCloudResizeParams{StackId: record.StackId, Shape: "cpu-4", DataDiskGiB: 20}
	if err := world.Call(t, sidecar.DaemonMethodCloudResize, resize, true, nil); cloudAwsTestCode(err) != sidecar.CloudCodeConflict {
		t.Fatalf("a resize of a running VM: %v", err)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStop, stackParams, true, nil); err != nil {
		t.Fatal(err)
	}
	resized := &sidecar.CloudStackRecord{}
	if err := world.Call(t, sidecar.DaemonMethodCloudResize, resize, true, resized); err != nil {
		t.Fatalf("cloud.resize: %v", err)
	}
	if state, instanceType, sizeGiB, _ := aws.Vm(record.StackId); state != "stopped" || instanceType != "m6a.xlarge" || sizeGiB != 20 ||
		resized.MachineType != "m6a.xlarge" || resized.DataDiskGiB != 20 {
		t.Fatalf("the resized VM: %s %s %d, %+v", state, instanceType, sizeGiB, resized)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStart, stackParams, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil || status.Vm.State != "running" {
		t.Fatalf("the restarted VM: %+v, %v", status.Vm, err)
	}
	// the VM's sidecar is admitted, so its delete is refused before AWS is asked: its revocation comes first, and a
	// store holder this device cannot read fails closed too (the engine's rules)
	asked := len(aws.Calls())
	if err := world.Call(t, sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: record.StackId}, true, nil); err == nil ||
		len(aws.Calls()) != asked {
		t.Fatalf("a delete before the revocation: %v", err)
	}

	// every call was signed and answered under the stack's own role; the record and replies hold no session secret
	calls := aws.Calls()
	sessions := 0
	for _, call := range calls {
		if call.Refused != "" || call.StackId != record.StackId {
			t.Errorf("a call refused or of another stack: %+v", call)
		}
		if call.Action == "CreateSession" {
			sessions += 1
		}
	}
	if sessions != 1 || len(calls) < 12 {
		t.Fatalf("%d sessions over %d calls", sessions, len(calls))
	}
	encoded, err := json.Marshal([]any{status, designated, credential})
	if err != nil {
		t.Fatal(err)
	}
	issued := aws.IssuedSecrets()
	if len(issued) != 2*sessions || slices.Contains(issued, "") {
		t.Fatalf("%d sessions gave %d secrets", sessions, len(issued))
	}
	for _, secret := range append(issued, "ASIA", "ur-authkey-", "secretAccessKey", "sessionToken") {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("a reply holds %q", secret)
		}
	}

	// No VM read, borrowed key or account choice is needed to open this stack's own console.
	if err := world.ForgetCredential(record.StackId); err != nil {
		t.Fatal(err)
	}
	existing := &sidecar.DaemonCloudSignInBeginParams{CloudSignInBeginArgs: sidecar.CloudSignInBeginArgs{StackId: record.StackId}}
	for _, answer := range []string{strings.ReplaceAll(returnLink, credential.Account, "000000000001"), returnLink} {
		before := len(aws.Calls())
		opened := &sidecar.CloudSignInStart{}
		if err := world.Call(t, sidecar.DaemonMethodCloudSignInBegin, existing, false, opened); err != nil ||
			opened.Cloud != sidecar.CloudAws || len(aws.Calls()) != before {
			t.Fatalf("signing in here required VM access: %v", err)
		}
		outputs, err := url.Parse(opened.Url)
		if err != nil || outputs.Host != console.Host || outputs.Query().Get("region") != "us-east-2" ||
			!strings.Contains(outputs.Fragment, "stackId=ur-"+record.StackId.String()) {
			t.Fatal("the console did not open on the selected stack and region")
		}
		endHere := &sidecar.DaemonCloudSignInEndParams{SignInId: opened.SignInId, Answer: answer}
		kept := &sidecar.CloudCredential{}
		err = world.Call(t, sidecar.DaemonMethodCloudSignInEnd, endHere, false, kept)
		if answer != returnLink {
			if cloudAwsTestCode(err) != sidecar.CloudCodeOtherAccount || len(aws.Calls()) != before {
				t.Fatalf("another account: %v, %d calls to AWS", err, len(aws.Calls())-before)
			}
			continue
		}
		if err != nil || kept.Account != credential.Account || kept.StackId != record.StackId {
			t.Fatalf("the console return did not complete the sign-in: %v", err)
		}
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil || status.Vm.State != "running" {
		t.Fatalf("the new AWS credential did not read the VM: %v", err)
	}
}

// A device's keychain in memory.
type cloudAwsTestSecrets struct {
	values map[string][]byte
}

func (self *cloudAwsTestSecrets) Get(name string) ([]byte, error) {
	value, ok := self.values[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return slices.Clone(value), nil
}

func (self *cloudAwsTestSecrets) Put(name string, value []byte) error {
	self.values[name] = slices.Clone(value)
	return nil
}

func (self *cloudAwsTestSecrets) Delete(name string) error {
	delete(self.values, name)
	return nil
}

func (self *cloudAwsTestSecrets) List(prefix string) ([]string, error) {
	names := []string{}
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names, nil
}

// A clock a test moves.
type cloudAwsTestClock struct {
	now time.Time
}

func (self *cloudAwsTestClock) Now() time.Time {
	return self.now
}

// Moves the clock on by delay, as a wait would.
func (self *cloudAwsTestClock) Wait(ctx context.Context, delay time.Duration) error {
	self.now = self.now.Add(delay)
	return ctx.Err()
}

// One device's AWS adapter over its own keychain, against aws.
type cloudAwsTestDevice struct {
	sidecarId   sidecar.Id
	keyring     *sidecar.CloudKeyring
	credentials *sidecar.CloudCredentialStore
	adapter     sidecar.CloudAdapter
}

// A device whose adapter calls aws, on clock, with the role's conditions as attributeConditioned says.
func newCloudAwsTestDevice(t *testing.T, aws *sidecartest.FakeAws, clock *cloudAwsTestClock, attributeConditioned bool) *cloudAwsTestDevice {
	t.Helper()
	sidecar.StandInsOnlyForTest(t)
	secrets := &cloudAwsTestSecrets{values: map[string][]byte{}}
	settings := sidecar.DefaultCloudSettings()
	settings.Clouds[sidecar.CloudAws].EndpointUrls = aws.EndpointUrls()
	settings.Aws.TemplateUrl = cloudAwsTestTemplateUrl
	settings.Aws.AttributeConditioned = attributeConditioned
	settings.Aws.ErasePollInterval = time.Millisecond
	keyring, err := sidecar.NewCloudKeyring(&sidecar.CloudKeyringArgs{Secrets: secrets, Now: clock.Now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	credentials := sidecar.NewCloudCredentialStore(secrets)
	adapter, err := sidecar.NewCloudAwsAdapter(&sidecar.CloudAwsAdapterArgs{
		Keyring: keyring, Credentials: credentials, Client: &http.Client{Transport: aws.Transport()}, Now: clock.Now, Wait: clock.Wait, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &cloudAwsTestDevice{sidecarId: sidecar.NewId(), keyring: keyring, credentials: credentials, adapter: adapter}
}

// The device makes a stack through the console as the wizard would, keeps its credential, and finds the stack.
func (self *cloudAwsTestDevice) createStack(t *testing.T, aws *sidecartest.FakeAws, invite string) *sidecar.CloudStackResources {
	t.Helper()
	return self.createStackOf(t, aws, sidecar.CloudKindIndexer, invite, nil, nil)
}

// See createStack: a stack of kind, an enclave's with its bootstrap bundle and nonce.
func (self *cloudAwsTestDevice) createStackOf(t *testing.T, aws *sidecartest.FakeAws, kind string, invite string, bootstrap []byte, nonce []byte) *sidecar.CloudStackResources {
	t.Helper()
	ctx := t.Context()
	stackId := sidecar.NewId()
	identity, err := self.keyring.Identity(stackId, self.sidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := self.adapter.Plan(ctx, &sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: kind, Shape: "cpu-2", Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	creator := self.adapter.(sidecar.CloudConsoleCreator)
	start, err := creator.BeginConsoleCreate(ctx, &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: plan, Invite: invite, Identity: identity, Bootstrap: bootstrap, Nonce: nonce,
	})
	if err != nil {
		t.Fatal(err)
	}
	returnLink, err := aws.ApproveQuickCreate(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := creator.EndSignIn(ctx, start, returnLink)
	if err != nil {
		t.Fatal(err)
	}
	if err := self.credentials.Put(credential); err != nil {
		t.Fatal(err)
	}
	resources, err := self.adapter.FindStack(ctx, stackId)
	if err != nil || resources == nil {
		t.Fatalf("the stack is not found: %+v, %v", resources, err)
	}
	return resources
}

// A copy of resources with names changed.
func cloudAwsTestResources(resources *sidecar.CloudStackResources, names map[string]string) *sidecar.CloudStackResources {
	copied := *resources
	copied.Names = map[string]string{}
	for role, name := range resources.Names {
		copied.Names[role] = name
	}
	for role, name := range names {
		copied.Names[role] = name
	}
	return &copied
}

// FS-144's scope on AWS: the kept credential acts on its own stack's VM, disk and trust anchors alone. A session of one
// stack is refused another stack's VM and trust anchor; a second device's identity added to the stack signs in by
// its own key until it is removed; a role deleted in the console refuses at once, and a trust anchor deleted there
// refuses the next session; a resize under a role without AttributeConditioned is refused before AWS is asked; and the
// kept credential holds no key, secret or token, only the stack's identifiers.
func TestCloudAwsKeptCredentialScope(t *testing.T) {
	ctx := t.Context()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	first := device.createStack(t, aws, "ur-authkey-synthetic-first")
	second := device.createStack(t, aws, "ur-authkey-synthetic-second")

	// the first stack's session on the second stack's VM and trust anchor: refused by the role
	if err := device.adapter.Stop(ctx, cloudAwsTestResources(first, map[string]string{"instance": second.Names["instance"]})); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a stop of another stack's VM: %v", err)
	}
	if err := device.adapter.RemoveIdentity(ctx, cloudAwsTestResources(first, map[string]string{"trust_anchor": second.Names["trust_anchor"]}), strings.Repeat("0", 64)); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a read of another stack's trust anchor: %v", err)
	}
	if state, _, _, _ := aws.Vm(second.StackId); state != "running" {
		t.Fatalf("the other stack's VM is %s", state)
	}
	refused := 0
	for _, call := range aws.Calls() {
		if call.Refused != "" {
			refused += 1
			if call.StackId != first.StackId {
				t.Errorf("a refusal of another session: %+v", call)
			}
		}
	}
	if refused != 2 {
		t.Fatalf("%d calls refused", refused)
	}

	// a second device's identity on the first stack: its own trust anchor, its own key's session, then removed
	other := newCloudAwsTestDevice(t, aws, clock, true)
	otherIdentity, err := other.keyring.Identity(first.StackId, other.sidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.AddIdentity(ctx, first, otherIdentity); err != nil {
		t.Fatalf("adding the second device: %v", err)
	}
	otherAnchor := first.Names["trust_anchor/"+otherIdentity.CertificateSha256]
	if len(aws.TrustAnchors(first.StackId)) != 2 || otherAnchor == "" {
		t.Fatalf("the stack's anchors: %q", aws.TrustAnchors(first.StackId))
	}
	kept, err := device.credentials.Get(first.StackId)
	if err != nil {
		t.Fatal(err)
	}
	otherCredential := *kept
	otherCredential.Identifiers = map[string]string{"trust_anchor": otherAnchor, "profile": kept.Identifiers["profile"], "role": kept.Identifiers["role"]}
	if err := other.credentials.Put(&otherCredential); err != nil {
		t.Fatal(err)
	}
	if found, err := other.adapter.FindStack(ctx, first.StackId); err != nil || found == nil {
		t.Fatalf("the second device's session: %+v, %v", found, err)
	}
	// an identity of another stack's CA is refused before AWS is asked
	foreign, err := other.keyring.Identity(second.StackId, other.sidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.AddIdentity(ctx, first, foreign); sidecar.CloudErrorCode(err) != sidecar.CloudCodeInvalid {
		t.Fatalf("another stack's CA: %v", err)
	}
	if err := device.adapter.RemoveIdentity(ctx, first, otherIdentity.CertificateSha256); err != nil {
		t.Fatalf("removing the second device: %v", err)
	}
	clock.now = clock.now.Add(16 * time.Minute)
	if _, err := other.adapter.FindStack(ctx, first.StackId); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("the removed device's next session: %v", err)
	}
	if found, err := device.adapter.FindStack(ctx, first.StackId); err != nil || found == nil {
		t.Fatalf("the first device after the removal: %v", err)
	}

	// what the device keeps: the stack's identifiers, no key, secret or token
	encoded, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Account != aws.Account() || len(kept.Identifiers) != 3 || strings.Contains(string(encoded), "ASIA") ||
		strings.Contains(string(encoded), "BEGIN") {
		t.Fatalf("the kept credential: %s", encoded)
	}

	// a role without AttributeConditioned takes no resize, which is then a stack update in the console
	plain := newCloudAwsTestDevice(t, aws, clock, false)
	unconditioned := plain.createStack(t, aws, "ur-authkey-synthetic-plain")
	before := len(aws.Calls())
	if err := plain.adapter.Resize(ctx, unconditioned, "m6a.xlarge", 0); sidecar.CloudErrorCode(err) != sidecar.CloudCodeInvalid || len(aws.Calls()) != before {
		t.Fatalf("a resize under the unconditioned role: %v", err)
	}

	// removed in the console: the role at once, the trust anchor at the next session
	aws.DeleteRoleInConsole(second.StackId)
	if _, err := device.adapter.Status(ctx, second); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a deleted role: %v", err)
	}
	aws.DeleteTrustAnchorInConsole(unconditioned.StackId)
	if _, err := plain.adapter.Status(ctx, unconditioned); err != nil {
		t.Fatalf("a held session after its anchor's deletion: %v", err)
	}
	clock.now = clock.now.Add(16 * time.Minute)
	if _, err := plain.adapter.Status(ctx, unconditioned); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a deleted trust anchor: %v", err)
	}
}

// Delete on AWS: the VM terminated, its volume and every trust anchor of the stack deleted, this device's last, so its
// access ends with the stack; a stack this device keeps no credential for is found nowhere, and its acts are
// CLOUD_SIGN_IN.
func TestCloudAwsDeleteLeavesNoVmDiskOrAnchor(t *testing.T) {
	ctx := t.Context()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	resources := device.createStack(t, aws, "ur-authkey-synthetic-delete")
	if err := device.adapter.Delete(ctx, resources); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if state, _, _, _ := aws.Vm(resources.StackId); state != "terminated" || !aws.VolumeAndAnchorsGone(resources.StackId) {
		t.Fatalf("after delete the VM is %s, its disk or anchors stay", state)
	}
	if _, err := device.adapter.Status(ctx, resources); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a session after delete: %v", err)
	}

	unknown := sidecar.NewId()
	if found, err := device.adapter.FindStack(ctx, unknown); err != nil || found != nil {
		t.Fatalf("a stack with no credential: %+v, %v", found, err)
	}
	if err := device.adapter.Start(ctx, &sidecar.CloudStackResources{StackId: unknown, Cloud: sidecar.CloudAws, Names: map[string]string{"instance": "i-0123456789abcdef0"}}); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("an act with no credential: %v", err)
	}
	if _, err := device.adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: unknown}); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("the device made a stack itself: %v", err)
	}
}

// What AWS says of a stack's instance: the one with the stack's tag, else the one a record names, which then has no
// label and nothing to delete by. A device that didn't make the stack can't ask.
func TestCloudAwsStackFacts(t *testing.T) {
	ctx := t.Context()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	resources := device.createStack(t, aws, "ur-authkey-synthetic")
	madeAt := clock.now
	clock.now = clock.now.Add(time.Minute)
	teller := device.adapter.(sidecar.CloudFactsAdapter)
	facts, err := teller.StackFacts(ctx, resources.StackId, cloudAwsTestResources(resources, map[string]string{"instance": "i-0123456789abcdef0"}))
	if err != nil {
		t.Fatal(err)
	}
	if facts.Name != resources.Names["instance"] || facts.Account != resources.Account || facts.Region != "eu-west-1" || facts.Zone != "eu-west-1a" ||
		facts.Label != "ur:stack="+resources.StackId.String() || facts.CreatedMillis != madeAt.UnixMilli() || facts.State != "running" || facts.DataDiskGiB == 0 {
		t.Fatalf("%+v", facts)
	}
	aws.SetInstanceStackTag(resources.Names["instance"], "another")
	if facts, err = teller.StackFacts(ctx, resources.StackId, resources); err != nil || facts == nil || facts.Name != resources.Names["instance"] || facts.Label != "" {
		t.Fatalf("without the tag: %+v, %v", facts, err)
	}
	if facts, err = teller.StackFacts(ctx, resources.StackId, nil); err != nil || facts != nil {
		t.Fatalf("without the tag or a name: %+v, %v", facts, err)
	}
	other := newCloudAwsTestDevice(t, aws, clock, true)
	if _, err := other.adapter.(sidecar.CloudFactsAdapter).StackFacts(ctx, resources.StackId, resources); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("another device: %v", err)
	}
}

// An account AWS holds back stops the VM in AWS's words and refuses its start CLOUD_REFUSED, the device's access kept;
// a VM the person stopped gives no reason; a spent quota refuses the start naming AWS's code.
func TestCloudAwsAccountHoldAndQuota(t *testing.T) {
	ctx := t.Context()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	resources := device.createStack(t, aws, "ur-authkey-synthetic-held")
	status := func(what string, state string, reason string) {
		t.Helper()
		if read, err := device.adapter.Status(ctx, resources); err != nil || read.State != state || read.Reason != reason {
			t.Fatalf("%s: %+v, %v", what, read, err)
		}
	}

	aws.HoldAccount()
	status("a VM AWS stopped", "stopped", sidecartest.FakeAwsAccountStop)
	if err := device.adapter.Start(ctx, resources); sidecar.CloudErrorCode(err) != sidecar.CloudCodeRefused || !strings.Contains(err.Error(), "Blocked") {
		t.Fatalf("a start in a held account: %v", err)
	}
	aws.ReleaseAccount()
	if err := device.adapter.Start(ctx, resources); err != nil {
		t.Fatalf("a start once the account is released: %v", err)
	}
	status("the VM started again", "running", "")
	if err := device.adapter.Stop(ctx, resources); err != nil {
		t.Fatal(err)
	}
	status("a VM the person stopped", "stopped", "")
	aws.SetQuotaSpent(true)
	if err := device.adapter.Start(ctx, resources); sidecar.CloudErrorCode(err) != sidecar.CloudCodeRefused || !strings.Contains(err.Error(), "VcpuLimitExceeded") {
		t.Fatalf("a start past the quota: %v", err)
	}
}

// An enclave kind's stack boots with B and the nonce beside the invite, the three user data lines, each unpadded
// base64url (QD-1840); DeleteVm, what an enclave whose evidence was refused loses (D-ENC-19), terminates the VM alone,
// its data disk and this device's trust anchor kept, a second one too, and Delete then takes the rest.
func TestCloudAwsEnclaveUserDataAndVmDelete(t *testing.T) {
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	ctx := t.Context()
	invite := "ur-authkey-synthetic-enclave"
	bootstrap, nonce := []byte("a synthetic bootstrap B\xff"), []byte("a synthetic 32-byte nonce for it")
	for _, kind := range []string{sidecar.CloudKindAgentsEnclave, sidecar.CloudKindIndexerEnclave} {
		resources := device.createStackOf(t, aws, kind, invite, bootstrap, nonce)
		want := "ur-bootstrap=" + base64.RawURLEncoding.EncodeToString(bootstrap) + "\nur-nonce=" + base64.RawURLEncoding.EncodeToString(nonce) +
			"\nur-invite=" + invite + "\n"
		if userData, ok := aws.UserData(resources.StackId); !ok || userData != want {
			t.Fatalf("%s: the enclave's user data: %q, %v", kind, userData, ok)
		}
		var deleter sidecar.CloudVmDeleter = device.adapter.(sidecar.CloudVmDeleter)
		for range 2 {
			if err := deleter.DeleteVm(ctx, resources); err != nil {
				t.Fatal(err)
			}
			if state, _, diskGiB, ok := aws.Vm(resources.StackId); !ok || state != "terminated" || diskGiB == 0 {
				t.Fatalf("%s: after DeleteVm the VM is %q with a disk of %d GiB", kind, state, diskGiB)
			}
			if anchors := aws.TrustAnchors(resources.StackId); len(anchors) != 1 {
				t.Fatalf("%s: after DeleteVm the trust anchors: %q", kind, anchors)
			}
		}
		if status, err := device.adapter.Status(ctx, resources); err != nil || status.State != "gone" {
			t.Fatalf("%s: the status after DeleteVm: %+v, %v", kind, status, err)
		}
		if err := device.adapter.Delete(ctx, resources); err != nil {
			t.Fatal(err)
		}
		if !aws.VolumeAndAnchorsGone(resources.StackId) {
			t.Fatalf("%s: the deleted stack left its disk or a trust anchor", kind)
		}
	}
}
