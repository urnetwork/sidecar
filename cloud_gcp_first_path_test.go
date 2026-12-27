//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The GCP adapter's first path (STORAGE-814 T66; FS-143's GCP part; DESIGN-COMPUTE.md §11.7's steps on Google Cloud;
// QD-1857): a control session's sign-in, project listing and cloud.create on a real Sidecar hosted by a daemon, over
// the GCP adapter and sidecartest's FakeGcp, to the VM's admission card and its designation, then the kept credential's
// acts on the stack.

package sidecar_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Clock that reads another, set once the world it belongs to is made: the fake is made before the world, whose
// time it must share.
type testCloudGcpLateClock struct {
	clock sidecar.Clock
}

// The clock's time.
func (self *testCloudGcpLateClock) Now() time.Time {
	return self.clock.Now()
}

// The clock's After.
func (self *testCloudGcpLateClock) After(timeout time.Duration) <-chan time.Time {
	return self.clock.After(timeout)
}

// The clock's AfterFunc.
func (self *testCloudGcpLateClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	return self.clock.AfterFunc(timeout, function)
}

// The code an rpc error's text starts with, the CloudError's.
func testCloudGcpRpcCode(err error) string {
	if err == nil {
		return ""
	}
	_, message, _ := strings.Cut(err.Error(), ": ")
	code, _, _ := strings.Cut(message, ":")
	return code
}

// cloud.clouds offers Google Cloud with its sign-in; cloud.sign_in_begin answers Google's consent page, cloud.projects
// the project with its billing once the person consented, and cloud.sign_in_end keeps the picked project in the
// adapter's memory, no credential in the keychain yet (QD-1857). cloud.create plans the stack, mints the invite, makes
// the stack in that project, reads the VM's boot line from its serial console under the device's kept credential and
// opens the admission card; once the network admits the VM, create designates it. Then the kept credential stops,
// resizes, starts and reads the VM, and delete is refused before Google is asked while the VM's sidecar is admitted.
// No call after the setup carries the setup's token, and no reply holds a token or the invite.
//
// ur.io's page goes the same way with the adapters in another program (cloud_program.go): that program has the setup's
// token and ends the TLS, the page the key and the connections.
func TestCloudGcpDaemonCreateToAdmission(t *testing.T) {
	t.Log("app")
	testCloudGcpCreateToAdmission(t, false)
	t.Log("page")
	testCloudGcpCreateToAdmission(t, true)
}

func testCloudGcpCreateToAdmission(t *testing.T, page bool) {
	clock := &testCloudGcpLateClock{}
	fake := sidecartest.NewFakeGcp(&sidecartest.FakeGcpArgs{
		Project: testCloudGcpProject, ProjectNumber: testCloudGcpProjectNumber, OauthClientId: testCloudGcpClientId, Clock: clock,
		OauthBrowserClientId: testCloudGcpBrowserClientId, BrowserRedirectUri: sidecar.DefaultCloudSettings().BrowserReturnUrl,
	})
	gcp := sidecar.DefaultCloudGcpSettings()
	if page {
		gcp.OauthBrowserClientId = testCloudGcpBrowserClientId
	} else {
		gcp.OauthClientId = testCloudGcpClientId
	}
	gcp.OauthIssuer = sidecartest.FakeGcpOauthIssuer
	gcp.KindImages = map[string]string{sidecar.CloudKindIndexer: "projects/ur-images-test/global/images/family/ur-indexer"}
	gcp.OperationPollInterval = 0
	var world *sidecar.CloudGcpDaemonWorldForTest
	var programs *sidecar.CloudProgramForTest
	if page {
		world, programs = sidecar.NewCloudGcpPageWorldForTest(t, gcp, fake.EndpointUrls(), fake)
	} else {
		world = sidecar.NewCloudGcpDaemonWorldForTest(t, gcp, fake.EndpointUrls(), fake.Transport(), fake.MtlsTransport, testCloudGcpRedirectUri)
	}
	clock.clock = world.Clock()

	offers := []*sidecar.CloudOffer{}
	if err := world.Call(t, sidecar.DaemonMethodCloudClouds, &sidecar.DaemonCloudStackParams{}, false, &offers); err != nil {
		t.Fatal(err)
	}
	if len(offers) != 1 || offers[0].Cloud != sidecar.CloudGcp || !offers[0].SignIn ||
		!slices.Contains(offers[0].KindRegions[sidecar.CloudKindIndexer], testCloudGcpRegion) {
		t.Fatalf("the offers: %+v", offers)
	}
	planArgs := sidecar.CloudPlanArgs{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: testCloudGcpRegion}
	// with no sign-in, create mints its invite and stops before anything is made in the cloud
	refused := &sidecar.CloudCreateResult{}
	err := world.Call(t, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: planArgs}}, true, refused)
	if testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn || len(fake.Calls()) != 0 {
		t.Fatalf("a create with no sign-in: %v, %d calls", err, len(fake.Calls()))
	}

	// the sign-in: Google's consent page, the projects once the person consented, the project picked
	start := &sidecar.CloudSignInStart{}
	begin := &sidecar.DaemonCloudSignInBeginParams{CloudSignInBeginArgs: sidecar.CloudSignInBeginArgs{Cloud: sidecar.CloudGcp}}
	if err := world.Call(t, sidecar.DaemonMethodCloudSignInBegin, begin, false, start); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(start.Url, "https://accounts.gcp.example/o/oauth2/v2/auth?") || start.SignInId == (sidecar.Id{}) {
		t.Fatalf("the sign-in: %+v", start)
	}
	redirect, err := fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	projects := []*sidecar.CloudProject{}
	listing := &sidecar.DaemonCloudProjectsParams{SignInId: start.SignInId, RedirectUrl: redirect}
	if err := world.Call(t, sidecar.DaemonMethodCloudProjects, listing, false, &projects); err != nil {
		t.Fatalf("cloud.projects: %v", err)
	}
	if len(projects) != 1 || projects[0].Id != testCloudGcpProject || projects[0].BillingEnabled == nil || !*projects[0].BillingEnabled {
		t.Fatalf("the projects: %+v", projects)
	}
	credential := &sidecar.CloudCredential{}
	end := &sidecar.DaemonCloudSignInEndParams{SignInId: start.SignInId, Answer: `{"project":"` + testCloudGcpProject + `"}`}
	if err := world.Call(t, sidecar.DaemonMethodCloudSignInEnd, end, false, credential); err != nil {
		t.Fatalf("cloud.sign_in_end: %v", err)
	}
	if credential.Cloud != sidecar.CloudGcp || credential.StackId != (sidecar.Id{}) || credential.Account != testCloudGcpProject {
		t.Fatalf("the new stack's credential: %+v", credential)
	}
	setupCalls := len(fake.Calls())

	// create: the VM writes its boot line as it boots; create reads it and opens the admission card
	vmId, safety := world.Vm()
	fake.SetBootSerial("[    0.000000] Linux version\r\n" + fmt.Sprintf("ur-cloud-v1 boot sidecar_id=%x safety=%s\n", vmId[:], safety))
	pending := &sidecar.CloudCreateResult{}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: planArgs}}, true, pending); err != nil {
		t.Fatalf("cloud.create: %v", err)
	}
	record := pending.Record
	if pending.Pending != "admission" || record == nil || record.SidecarId == nil || *record.SidecarId != vmId ||
		record.Resources == nil || record.Resources.Account != testCloudGcpProject || record.MachineType != "n2d-standard-2" ||
		world.MintCount() != 2 {
		t.Fatalf("the create: %+v, %+v, %d minted", pending, record, world.MintCount())
	}
	if page {
		// the browser's history has the sign-in's token, so it is ended at Google once the stack is made
		testCloudGcpAwaitRevocations(t, fake, 1)
	} else if fake.Revocations() != 0 {
		t.Error("an app's sign-in was ended at Google")
	}
	instance := record.Resources.Names["instance"]
	if metadata := fake.InstanceMetadata(instance); len(metadata) != 1 || !strings.HasPrefix(metadata["ur-invite"], "ur-authkey-") {
		t.Fatalf("the VM's metadata holds more than its invite: %d items", len(metadata))
	}
	for _, call := range fake.Calls()[setupCalls:] {
		if call.Service == "compute" && call.Method == "GET" && strings.Contains(call.Path, "/serialPort") && call.Principal == "owner" {
			t.Errorf("the console was read with the setup's token: %+v", call)
		}
	}
	world.Admit()
	resume := &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{StackId: &record.StackId}}
	designated := &sidecar.CloudCreateResult{}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, resume, true, designated); err != nil {
		t.Fatalf("the create after admission: %v", err)
	}
	if designated.Pending != "" || designated.Record.Step != sidecar.CloudStepDesignate || world.PostedIndexerSets(t) != 1 {
		t.Fatalf("the designation: %+v", designated)
	}
	createdCalls := len(fake.Calls())

	// the kept credential's acts on the stack
	stackParams := &sidecar.DaemonCloudStackParams{StackId: record.StackId}
	status := &sidecar.CloudStackStatus{}
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil {
		t.Fatal(err)
	}
	if status.Vm == nil || status.Vm.State != "running" || status.Vm.MachineType != "n2d-standard-2" || status.Vm.DataDiskGiB != 10 {
		t.Fatalf("the status: %+v", status.Vm)
	}
	resize := &sidecar.DaemonCloudResizeParams{StackId: record.StackId, Shape: "cpu-4", DataDiskGiB: 20}
	if err := world.Call(t, sidecar.DaemonMethodCloudResize, resize, true, nil); testCloudGcpRpcCode(err) != sidecar.CloudCodeConflict {
		t.Fatalf("a resize of a running VM: %v", err)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStop, stackParams, true, nil); err != nil {
		t.Fatal(err)
	}
	resized := &sidecar.CloudStackRecord{}
	if err := world.Call(t, sidecar.DaemonMethodCloudResize, resize, true, resized); err != nil {
		t.Fatalf("cloud.resize: %v", err)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStart, stackParams, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil || status.Vm.State != "running" ||
		status.Vm.MachineType != "n2d-standard-4" || status.Vm.DataDiskGiB != 20 || resized.MachineType != "n2d-standard-4" {
		t.Fatalf("the resized VM: %+v, %+v, %v", status.Vm, resized, err)
	}
	// the VM's sidecar is admitted, so its delete is refused before Google is asked
	asked := len(fake.Calls())
	if err := world.Call(t, sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: record.StackId}, true, nil); err == nil ||
		len(fake.Calls()) != asked {
		t.Fatalf("a delete before the revocation: %v", err)
	}

	// after the setup, every call carried the kept credential's tokens; no reply holds a token or the invite
	for _, call := range fake.Calls()[createdCalls:] {
		if call.Principal == "owner" || call.Status != 200 && call.Status != 400 {
			t.Errorf("a call after create: %+v", call)
		}
	}
	encoded, err := json.Marshal([]any{offers, start, projects, credential, pending, designated, status, resized})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range fake.IssuedTokens() {
		if strings.Contains(string(encoded), token) {
			t.Error("a reply holds a token Google issued")
		}
	}
	if strings.Contains(string(encoded), "ur-authkey-") {
		t.Error("a reply holds the invite")
	}

	// Sign in again without a credential. No VM read occurs until the person returns from Google.
	if err := world.ForgetCredential(record.StackId); err != nil {
		t.Fatal(err)
	}
	signHere := func(project string) (*sidecar.CloudCredential, int, error) {
		t.Helper()
		existing := &sidecar.DaemonCloudSignInBeginParams{CloudSignInBeginArgs: sidecar.CloudSignInBeginArgs{StackId: record.StackId}}
		before := len(fake.Calls())
		opened := &sidecar.CloudSignInStart{}
		if err := world.Call(t, sidecar.DaemonMethodCloudSignInBegin, existing, false, opened); err != nil ||
			opened.Cloud != sidecar.CloudGcp || len(fake.Calls()) != before {
			t.Fatalf("signing in here required VM access: %v", err)
		}
		callback, err := fake.Approve(opened.Url)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := json.Marshal(map[string]string{"redirect_url": callback, "project": project})
		if err != nil {
			t.Fatal(err)
		}
		before = len(fake.Calls())
		endHere := &sidecar.DaemonCloudSignInEndParams{SignInId: opened.SignInId, Answer: string(answer)}
		kept := &sidecar.CloudCredential{}
		if err := world.Call(t, sidecar.DaemonMethodCloudSignInEnd, endHere, false, kept); err != nil {
			return nil, len(fake.Calls()) - before, err
		}
		return kept, len(fake.Calls()) - before, nil
	}
	if _, calls, err := signHere("another-project"); testCloudGcpRpcCode(err) != sidecar.CloudCodeOtherAccount || calls != 0 {
		t.Fatalf("another project reached Google: %d calls, %v", calls, err)
	}
	kept, _, err := signHere("")
	if err != nil || kept.Account != testCloudGcpProject || kept.StackId != record.StackId {
		t.Fatalf("the browser callback alone did not complete the sign-in: %v", err)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil || status.Vm.State != "running" {
		t.Fatalf("the new Google credential did not read the VM: %v", err)
	}
	if !page {
		// The VM is gone, as after a delete by the kept key alone, which asks for this sign-in to remove the rest. The device
		// that keeps a credential for the stack signs in for that; one that keeps none has no resource to sign in to.
		fake.DeleteInstance(status.Record.Resources.Names["instance"])
		if again, _, err := signHere(""); err != nil || !maps.Equal(again.Identifiers, kept.Identifiers) || again.StackId != record.StackId {
			t.Fatalf("the sign-in that finishes a delete: %+v, %v", again, err)
		}
		if err := world.ForgetCredential(record.StackId); err != nil {
			t.Fatal(err)
		}
		if _, _, err := signHere(""); testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn {
			t.Fatalf("a device with no credential signed in to a deleted VM: %v", err)
		}
		return
	}

	// nothing but the cloud's endpoints was reached, and nothing else is
	for _, address := range programs.Dialed() {
		if !strings.HasSuffix(address, ".gcp.example:443") {
			t.Errorf("the page connected to %s", address)
		}
	}
	for _, address := range []string{"ur.example:443", "compute.gcp.example:80", "compute.gcp.example.ur.example:443", "127.0.0.1:443", "compute.gcp.example"} {
		if programs.Reaches(t, address) {
			t.Errorf("the page connects to %s", address)
		}
	}
	if !programs.Reaches(t, "compute.gcp.example:443") {
		t.Error("the page doesn't connect to the cloud")
	}
	// a program that the browser ended starts again, and the kept credential goes on without a sign-in
	programs.End()
	if err := world.Call(t, sidecar.DaemonMethodCloudStatus, stackParams, false, status); err != nil || status.Vm.State != "running" || programs.StartCount() != 2 {
		t.Fatalf("the VM after the program's end: %v, %d starts", err, programs.StartCount())
	}
	// a sign-in's token goes with the Sidecar, not with its lapse
	opened := &sidecar.CloudSignInStart{}
	if err := world.Call(t, sidecar.DaemonMethodCloudSignInBegin, begin, false, opened); err != nil {
		t.Fatal(err)
	}
	callback, err := fake.Approve(opened.Url)
	if err != nil {
		t.Fatal(err)
	}
	answer := &sidecar.DaemonCloudSignInEndParams{SignInId: opened.SignInId, Answer: `{"project":"` + testCloudGcpProject + `","redirect_url":"` + callback + `"}`}
	if err := world.Call(t, sidecar.DaemonMethodCloudSignInEnd, answer, false, nil); err != nil {
		t.Fatal(err)
	}
	if hosts, setups, signIns := programs.Held(); hosts != 1 || setups != 1 || signIns != 0 {
		t.Fatalf("held after a sign-in: %d, %d, %d", hosts, setups, signIns)
	}
	programs.EndSidecar(world)
	deadline := time.After(sidecar.ScaledForTest(10 * time.Second))
	for hosts, _, _ := programs.Held(); hosts != 0; hosts, _, _ = programs.Held() {
		select {
		case <-deadline:
			t.Fatal("the program still has the Sidecar's sign-in")
		default:
			runtime.Gosched()
		}
	}
}

// A server whose record a removed device wrote, naming another project and VM: the person signs in with their own account
// and picks the project, and Google names the VM. This device's identity goes nowhere and nothing is kept in its keychain.
// Without sidecar's label the VM is shown and not deleted. With it the delete takes the stack away, and nothing else.
func TestCloudGcpServerOfARemovedDevice(t *testing.T) {
	clock := &testCloudGcpLateClock{}
	fake := sidecartest.NewFakeGcp(&sidecartest.FakeGcpArgs{
		Project: testCloudGcpProject, ProjectNumber: testCloudGcpProjectNumber, OauthClientId: testCloudGcpClientId, Clock: clock,
	})
	gcp := sidecar.DefaultCloudGcpSettings()
	gcp.OauthClientId = testCloudGcpClientId
	gcp.OauthIssuer = sidecartest.FakeGcpOauthIssuer
	gcp.KindImages = map[string]string{sidecar.CloudKindIndexer: "projects/ur-images-test/global/images/family/ur-indexer"}
	gcp.OperationPollInterval = 0
	world := sidecar.NewCloudGcpDaemonWorldForTest(t, gcp, fake.EndpointUrls(), fake.Transport(), fake.MtlsTransport, testCloudGcpRedirectUri)
	clock.clock = world.Clock()
	signIn := func(stackId sidecar.Id) {
		t.Helper()
		start := &sidecar.CloudSignInStart{}
		begin := &sidecar.DaemonCloudSignInBeginParams{CloudSignInBeginArgs: sidecar.CloudSignInBeginArgs{Cloud: sidecar.CloudGcp, StackId: stackId}}
		if err := world.Call(t, sidecar.DaemonMethodCloudSignInBegin, begin, false, start); err != nil {
			t.Fatal(err)
		}
		redirect, err := fake.Approve(start.Url)
		if err != nil {
			t.Fatal(err)
		}
		projects := []*sidecar.CloudProject{}
		if err := world.Call(t, sidecar.DaemonMethodCloudProjects, &sidecar.DaemonCloudProjectsParams{SignInId: start.SignInId, RedirectUrl: redirect}, false, &projects); err != nil || len(projects) != 1 {
			t.Fatalf("the projects: %+v, %v", projects, err)
		}
		end := &sidecar.DaemonCloudSignInEndParams{SignInId: start.SignInId, Answer: `{"project":"` + projects[0].Id + `"}`}
		if err := world.Call(t, sidecar.DaemonMethodCloudSignInEnd, end, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	signIn(sidecar.Id{})
	vmId, safety := world.Vm()
	fake.SetBootSerial(fmt.Sprintf("ur-cloud-v1 boot sidecar_id=%x safety=%s\n", vmId[:], safety))
	created := &sidecar.CloudCreateResult{}
	plan := sidecar.CloudPlanArgs{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: testCloudGcpRegion}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: plan}}, true, created); err != nil {
		t.Fatal(err)
	}
	stackId, instance, madeAt := created.Record.StackId, created.Record.Resources.Names["instance"], clock.Now()
	removed := world.RemoveRecordWriter(t, stackId, func(record *sidecar.CloudStackRecord) {
		record.Resources.Account, record.Resources.Names["instance"] = "a-thiefs-project", "someone-elses-vm"
	})
	before := fake.Resources()

	rows := []*sidecar.CloudStackStatus{}
	if err := world.Call(t, sidecar.DaemonMethodCloudStacks, &sidecar.DaemonCloudStackParams{}, false, &rows); err != nil || len(rows) != 1 ||
		rows[0].Code != sidecar.CloudCodeUnchecked || rows[0].Claim == nil || rows[0].Claim.SidecarId != removed || rows[0].Claim.ConsoleUrl != "" {
		t.Fatalf("%+v, %v", rows, err)
	}
	ask := &sidecar.DaemonCloudFactsParams{CloudFactsArgs: sidecar.CloudFactsArgs{StackId: stackId}}
	if err := world.Call(t, sidecar.DaemonMethodCloudFacts, ask, false, nil); testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("facts before the sign-in: %v", err)
	}
	signIn(stackId)
	facts := &sidecar.CloudStackFacts{}
	if err := world.Call(t, sidecar.DaemonMethodCloudFacts, ask, false, facts); err != nil {
		t.Fatal(err)
	}
	if facts.Name != instance || facts.Account != testCloudGcpProject || facts.Zone != testCloudGcpZone || !strings.HasPrefix(facts.Label, "ur-stack=") ||
		facts.CreatedMillis != madeAt.Truncate(time.Second).UnixMilli() || facts.State != "running" || facts.MachineType != "n2d-standard-2" {
		t.Fatalf("%+v", facts)
	}
	if after := fake.Resources(); !slices.Equal(before, after) {
		t.Fatalf("looking changed the cloud\nbefore %q\n after %q", before, after)
	}

	fake.SetInstanceLabels(instance, map[string]string{"ur-stack": "another"})
	unlabelled := &sidecar.CloudStackFacts{}
	if err := world.Call(t, sidecar.DaemonMethodCloudFacts, ask, false, unlabelled); err != nil || unlabelled.Name != instance || unlabelled.Label != "" {
		t.Fatalf("without the label: %+v, %v", unlabelled, err)
	}
	for _, sha256 := range []string{facts.Sha256, unlabelled.Sha256} {
		err := world.Call(t, sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId, FactsSha256: sha256}, true, nil)
		if code := testCloudGcpRpcCode(err); code != sidecar.CloudCodeFactsChanged && code != sidecar.CloudCodeNotLabelled {
			t.Fatalf("a delete without the label: %v", err)
		}
	}
	if after := fake.Resources(); !slices.Equal(before, after) {
		t.Fatalf("a refused delete took something: %q", after)
	}
	fake.SetInstanceLabels(instance, map[string]string{"ur-stack": strings.TrimPrefix(facts.Label, "ur-stack=")})
	if err := world.Call(t, sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId, FactsSha256: facts.Sha256}, true, nil); err != nil {
		t.Fatal(err)
	}
	if after := fake.Resources(); len(after) != 0 {
		t.Fatalf("left: %q", after)
	}
	if err := world.Call(t, sidecar.DaemonMethodCloudStacks, &sidecar.DaemonCloudStackParams{}, false, &rows); err != nil || len(rows) != 0 {
		t.Fatalf("%+v, %v", rows, err)
	}
}
