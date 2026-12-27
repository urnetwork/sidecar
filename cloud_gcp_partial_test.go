//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// What a create that stopped left in a Google Cloud project is found, finished and deleted in that project alone, also
// once the person signed in to another project for another stack. The engine's daemon runs the wizard over the GCP
// adapter, and two of sidecartest's FakeGcps are the two projects of one Google account.

package sidecar_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The account's second project.
const (
	testCloudGcpOtherProject       = "ur-other-project"
	testCloudGcpOtherProjectNumber = "210987654321"
)

// The two projects behind one set of Google's hosts: a call that names a project goes to it, and one that names none, a
// code's exchange, to the project whose consent page the person last approved.
type testCloudGcpProjects struct {
	world     *sidecar.CloudGcpDaemonWorldForTest
	first     *sidecartest.FakeGcp
	other     *sidecartest.FakeGcp
	stateLock sync.Mutex
	approved  *sidecartest.FakeGcp
}

// Sends the call to its project.
func (self *testCloudGcpProjects) RoundTrip(request *http.Request) (*http.Response, error) {
	path := request.URL.Path
	switch {
	case strings.Contains(path, testCloudGcpOtherProject) || strings.Contains(path, testCloudGcpOtherProjectNumber):
		return self.other.Transport().RoundTrip(request)
	case strings.Contains(path, testCloudGcpProject) || strings.Contains(path, testCloudGcpProjectNumber):
		return self.first.Transport().RoundTrip(request)
	}
	self.stateLock.Lock()
	approved := self.approved
	self.stateLock.Unlock()
	return approved.Transport().RoundTrip(request)
}

// The daemon's world over both projects.
func newTestCloudGcpProjects(t *testing.T) *testCloudGcpProjects {
	t.Helper()
	clock := &testCloudGcpLateClock{}
	project := func(id string, number string) *sidecartest.FakeGcp {
		return sidecartest.NewFakeGcp(&sidecartest.FakeGcpArgs{
			Project: id, ProjectNumber: number, OauthClientId: testCloudGcpClientId, Clock: clock,
		})
	}
	projects := &testCloudGcpProjects{
		first: project(testCloudGcpProject, testCloudGcpProjectNumber), other: project(testCloudGcpOtherProject, testCloudGcpOtherProjectNumber),
	}
	gcp := sidecar.DefaultCloudGcpSettings()
	gcp.OauthClientId = testCloudGcpClientId
	gcp.OauthIssuer = sidecartest.FakeGcpOauthIssuer
	gcp.KindImages = map[string]string{sidecar.CloudKindIndexer: "projects/ur-images-test/global/images/family/ur-indexer"}
	gcp.OperationPollInterval = 0
	projects.world = sidecar.NewCloudGcpDaemonWorldForTest(t, gcp, projects.first.EndpointUrls(), projects, projects.first.MtlsTransport, testCloudGcpRedirectUri)
	clock.clock = projects.world.Clock()
	return projects
}

// Signs in for stackId, the zero id for a new stack, answering project, "" as the app does for an existing stack, with
// the consent given in the project fake holds.
func (self *testCloudGcpProjects) signIn(t *testing.T, fake *sidecartest.FakeGcp, stackId sidecar.Id, project string) (*sidecar.CloudCredential, error) {
	t.Helper()
	begin := &sidecar.DaemonCloudSignInBeginParams{CloudSignInBeginArgs: sidecar.CloudSignInBeginArgs{StackId: stackId}}
	if stackId == (sidecar.Id{}) {
		begin.Cloud = sidecar.CloudGcp
	}
	start := &sidecar.CloudSignInStart{}
	if err := self.world.Call(t, sidecar.DaemonMethodCloudSignInBegin, begin, false, start); err != nil {
		return nil, err
	}
	redirect, err := fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	self.approved = fake
	self.stateLock.Unlock()
	answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": project})
	if err != nil {
		t.Fatal(err)
	}
	credential := &sidecar.CloudCredential{}
	end := &sidecar.DaemonCloudSignInEndParams{SignInId: start.SignInId, Answer: string(answer)}
	if err := self.world.Call(t, sidecar.DaemonMethodCloudSignInEnd, end, false, credential); err != nil {
		return nil, err
	}
	return credential, nil
}

// Runs params' create in the daemon to its stop, answering the stack's status then.
func (self *testCloudGcpProjects) create(t *testing.T, params sidecar.CloudCreateParams) *sidecar.CloudStackStatus {
	t.Helper()
	created := &sidecar.CloudCreateResult{}
	if err := self.world.Call(t, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: params}, true, created); err != nil {
		t.Fatalf("cloud.create: %v", err)
	}
	self.world.WaitCreates()
	status, err := self.status(t, created.Record.StackId)
	if err != nil || status.Running {
		t.Fatalf("the create's status: %+v, %v", status, err)
	}
	return status
}

// The stack's status.
func (self *testCloudGcpProjects) status(t *testing.T, stackId sidecar.Id) (*sidecar.CloudStackStatus, error) {
	t.Helper()
	status := &sidecar.CloudStackStatus{}
	err := self.world.Call(t, sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{StackId: stackId}, false, status)
	return status, err
}

// Deletes the stack as the person confirms it.
func (self *testCloudGcpProjects) delete(t *testing.T, stackId sidecar.Id) error {
	t.Helper()
	return self.world.Call(t, sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId}, true, nil)
}

// A plain indexer's create under an id of the app's.
func testCloudGcpNewStack() sidecar.CloudCreateParams {
	stackId := sidecar.NewId()
	return sidecar.CloudCreateParams{
		Plan:       sidecar.CloudPlanArgs{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: testCloudGcpRegion},
		NewStackId: &stackId,
	}
}

// Fails t unless the refusal is want, in no project's name, and the stack's record keeps the first project as its place.
func (self *testCloudGcpProjects) wantsFirst(t *testing.T, what string, stackId sidecar.Id, want string, code string, message string) {
	t.Helper()
	if code != want || strings.Contains(message, testCloudGcpProject) || strings.Contains(message, testCloudGcpOtherProject) {
		t.Fatalf("%s: %s, %q", what, code, message)
	}
	kept, err := self.status(t, stackId)
	if err != nil || kept.Record == nil || kept.Record.Resources != nil || kept.Record.Planned == nil || kept.Record.Planned.Account != testCloudGcpProject {
		t.Fatalf("%s: the record's place: %+v, %v", what, kept, err)
	}
}

// A create past the quota leaves a disk that bills in the first project. With the person signed in to another project
// for the next stack, neither the delete nor another try takes that project for the stack's: the record keeps the first
// as its place, and nothing is made in the other. The stack's own sign-in names no project and is bound to the
// first, and the delete then leaves nothing.
func TestCloudGcpPartialStackIsDeletedInItsOwnProject(t *testing.T) {
	projects := newTestCloudGcpProjects(t)
	if _, err := projects.signIn(t, projects.first, sidecar.Id{}, testCloudGcpProject); err != nil {
		t.Fatal(err)
	}
	projects.first.SetQuotaSpent(true)
	params := testCloudGcpNewStack()
	stackId := *params.NewStackId
	stopped := projects.create(t, params)
	if stopped.Code != sidecar.CloudCodeRefused || stopped.Record.Resources != nil || stopped.Record.Planned == nil ||
		stopped.Record.Planned.Account != testCloudGcpProject {
		t.Fatalf("the create past the quota: %s, %+v", stopped.Code, stopped.Record)
	}
	stack := sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone)
	left := projects.first.Resources()
	if !slices.Contains(left, "disk:"+stack.Disk) {
		t.Fatalf("after the refused create: %q", left)
	}

	if _, err := projects.signIn(t, projects.other, sidecar.Id{}, testCloudGcpOtherProject); err != nil {
		t.Fatal(err)
	}
	err := projects.delete(t, stackId)
	if err == nil {
		t.Fatal("the stack was deleted under another project's sign-in")
	}
	projects.wantsFirst(t, "the delete under another project's sign-in", stackId, sidecar.CloudCodeSignIn, testCloudGcpRpcCode(err), err.Error())
	if kept, err := projects.status(t, stackId); err != nil || kept.Record == nil || !slices.Equal(projects.first.Resources(), left) {
		t.Fatalf("after the refused delete: %+v, %v, %q", kept, err, projects.first.Resources())
	}
	projects.first.SetQuotaSpent(false)
	again := projects.create(t, sidecar.CloudCreateParams{StackId: &stackId})
	projects.wantsFirst(t, "another try under another project's sign-in", stackId, sidecar.CloudCodeOtherAccount, again.Code, again.Message)
	if made := projects.other.Resources(); len(made) != 0 {
		t.Fatalf("made in the other project: %q", made)
	}

	if _, err := projects.signIn(t, projects.other, stackId, testCloudGcpOtherProject); testCloudGcpRpcCode(err) != sidecar.CloudCodeOtherAccount {
		t.Fatalf("the stack's sign-in took another project: %v", err)
	}
	credential, err := projects.signIn(t, projects.first, stackId, "")
	if err != nil || credential.StackId != stackId || credential.Account != testCloudGcpProject {
		t.Fatalf("the stack's own sign-in: %+v, %v", credential, err)
	}
	if err := projects.delete(t, stackId); err != nil {
		t.Fatal(err)
	}
	if left := projects.first.Resources(); len(left) != 0 {
		t.Fatalf("left after the delete: %q", left)
	}
	if _, err := projects.status(t, stackId); testCloudGcpRpcCode(err) != sidecar.CloudCodeUnknownStack {
		t.Fatalf("the deleted stack's record: %v", err)
	}
}

// A create whose answer to the VM's insert was lost goes on under the stack's own sign-in, though the sign-in it began
// on was replaced meanwhile: the VM is found, given the roles it lacked and read under the kept credential, and the
// record names the project by the resources alone.
func TestCloudGcpStoppedCreateGoesOnInItsOwnProject(t *testing.T) {
	projects := newTestCloudGcpProjects(t)
	if _, err := projects.signIn(t, projects.first, sidecar.Id{}, testCloudGcpProject); err != nil {
		t.Fatal(err)
	}
	vmId, safety := projects.world.Vm()
	projects.first.SetBootSerial(fmt.Sprintf("ur-cloud-v1 boot sidecar_id=%x safety=%s\n", vmId[:], safety))
	projects.first.LoseAnswers(func(call sidecartest.FakeGcpCall) bool {
		return call.Method == http.MethodPost && strings.HasSuffix(call.Path, "/instances")
	})
	params := testCloudGcpNewStack()
	stackId := *params.NewStackId
	if stopped := projects.create(t, params); stopped.Code == "" || stopped.Record.Resources != nil || stopped.Record.Planned == nil ||
		stopped.Record.Planned.Account != testCloudGcpProject {
		t.Fatalf("the create whose answer was lost: %s, %+v", stopped.Code, stopped.Record)
	}
	projects.first.LoseAnswers(nil)
	if _, err := projects.signIn(t, projects.other, sidecar.Id{}, testCloudGcpOtherProject); err != nil {
		t.Fatal(err)
	}
	if _, err := projects.signIn(t, projects.first, stackId, ""); err != nil {
		t.Fatalf("the stack's own sign-in: %v", err)
	}
	finished := projects.create(t, sidecar.CloudCreateParams{StackId: &stackId})
	if finished.Pending != "admission" || finished.Record.Planned != nil || finished.Record.Resources == nil ||
		finished.Record.Resources.Account != testCloudGcpProject || len(projects.other.Resources()) != 0 {
		t.Fatalf("the create gone on with: %s %s, %+v", finished.Code, finished.Message, finished.Record)
	}
}
