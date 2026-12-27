//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What own cloud offers is what this build can make (CloudWizard.canMake): the page's list and every create follow the
// one rule, a refused create begins nothing, and what an earlier one left can still be deleted.

package sidecar

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The daemon's world over the adapters of both clouds as ur's daemon has them, in a build whose release names what
// release sets.
func newTestCloudBuildWorld(t *testing.T, release func(settings *CloudSettings)) *testCloudDaemonWorld {
	t.Helper()
	return newTestCloudDaemonWorldWith(t, func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter {
		settings := DefaultCloudSettings()
		settings.Gcp.OauthClientId, settings.Gcp.KindImages, settings.Aws.TemplateUrl = "", map[string]string{}, ""
		release(settings)
		aws, err := NewCloudAwsAdapter(&CloudAwsAdapterArgs{Keyring: keyring, Credentials: credentials, Client: &http.Client{Transport: testCloudNoTransport{t: t}}, Now: now, Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		gcp, err := NewCloudGcpAdapter(&CloudGcpAdapterArgs{
			Keyring: keyring, Credentials: credentials, SidecarId: func() (Id, error) { return world.selfId, nil },
			HttpClient: &http.Client{Transport: testCloudNoTransport{t: t}}, Settings: settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]CloudAdapter{CloudAws: aws, CloudGcp: gcp}
	})
}

// A transport that nothing may reach.
type testCloudNoTransport struct {
	t *testing.T
}

// Fails the test.
func (self testCloudNoTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.t.Errorf("a cloud was asked: %s", request.URL.Host)
	return nil, http.ErrServerClosed
}

// Each cloud and kind is in cloud.clouds exactly where cloud.plan and cloud.create aren't refused CLOUD_NOT_RELEASED, for
// builds that name nothing, one part or all of it. A refused create writes no record, mints no invite, asks for no
// approval and asks no cloud anything.
func TestCloudsAreWhatThisBuildCanMake(t *testing.T) {
	images := map[string]string{
		CloudKindIndexer:        "projects/synthetic/global/images/family/ur-indexer",
		CloudKindIndexerEnclave: "projects/synthetic/global/images/family/ur-enclave",
		CloudKindAgentsEnclave:  "projects/synthetic/global/images/family/ur-enclave",
	}
	const client, template = "synthetic.apps.example", "https://templates.example/ur-cloud/v1/cloud_aws_stack.json"
	regions := map[string]string{CloudGcp: "us-central1", CloudAws: "us-east-2"}
	for _, test := range []struct {
		name    string
		release func(settings *CloudSettings)
		offered []string
	}{
		{name: "no release names anything", release: func(settings *CloudSettings) {}, offered: nil},
		{name: "a client alone", release: func(settings *CloudSettings) { settings.Gcp.OauthClientId = client }, offered: nil},
		{name: "images alone", release: func(settings *CloudSettings) { settings.Gcp.KindImages = images }, offered: nil},
		{name: "a template with no https", release: func(settings *CloudSettings) { settings.Aws.TemplateUrl = "http://templates.example/t.json" }, offered: nil},
		// no enclave: nothing here judges its evidence against the release's image
		{name: "everything a release names", release: func(settings *CloudSettings) {
			settings.Gcp.OauthClientId, settings.Gcp.KindImages, settings.Aws.TemplateUrl = client, images, template
		}, offered: []string{CloudAws + " " + CloudKindIndexer, CloudGcp + " " + CloudKindIndexer}},
	} {
		world := newTestCloudBuildWorld(t, test.release)
		clouds := []*CloudOffer{}
		if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudClouds, &DaemonCloudStackParams{}, false, &clouds); rpcErr != nil {
			t.Fatalf("%s: %+v", test.name, rpcErr)
		}
		offered := map[string]bool{}
		for _, cloud := range clouds {
			if len(cloud.Kinds) == 0 || len(cloud.KindRegions) != len(cloud.Kinds) {
				t.Errorf("%s: %s is listed with the kinds %v and regions %v", test.name, cloud.Cloud, cloud.Kinds, cloud.KindRegions)
			}
			for _, kind := range cloud.Kinds {
				offered[cloud.Cloud+" "+kind] = true
			}
		}
		if len(offered) != len(test.offered) {
			t.Errorf("%s: offered %v, want %v", test.name, offered, test.offered)
		}
		for _, name := range test.offered {
			if !offered[name] {
				t.Errorf("%s: %s is not offered", test.name, name)
			}
		}
		for cloud, region := range regions {
			for kind := range images {
				if offered[cloud+" "+kind] {
					continue
				}
				ask := CloudPlanArgs{Cloud: cloud, Kind: kind, Shape: "cpu-2", Region: region}
				for method, params := range map[string]any{
					DaemonMethodCloudPlan:   &DaemonCloudPlanParams{CloudPlanArgs: ask},
					DaemonMethodCloudCreate: &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{Plan: ask}},
				} {
					rpcErr := world.call(t, DaemonModeControl, method, params, method == DaemonMethodCloudCreate, nil)
					if rpcErr == nil || !strings.HasPrefix(rpcErr.Message, CloudCodeNotReleased+":") {
						t.Errorf("%s: %s of %s in %s: %+v", test.name, method, kind, cloud, rpcErr)
					}
				}
			}
		}
		stacks, err := world.wizard.Stacks(t.Context())
		if err != nil || len(stacks) != 0 || world.minter.count() != 0 {
			t.Errorf("%s: the refused creates left %d records and %d invites: %v", test.name, len(stacks), world.minter.count(), err)
		}
		if items, err := world.sidecar.PendingApprovals(); err != nil || len(items) != 0 {
			t.Errorf("%s: %d approvals are open: %v", test.name, len(items), err)
		}
	}
}

// A computer that an earlier build's refused create at AWS left in the list, which every app could begin there: another
// try is refused before anything more is begun, and deleting it takes its record away without asking the cloud. Google
// was never offered without a sign-in client, so no build left one there.
func TestCloudUnfinishedStackOfAnEarlierBuildIsDeletable(t *testing.T) {
	world := newTestCloudBuildWorld(t, func(settings *CloudSettings) {})
	stackId := NewId()
	read, err := world.wizard.args.Stacks.Read(t.Context(), stackId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.wizard.args.Stacks.Write(t.Context(), read, &CloudStackRecord{
		Version: cloudStackVersion, StackId: stackId, Cloud: CloudAws, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-east-2",
		MachineType: "m6a.large", DataDiskGiB: 10, Services: []string{"search"}, Step: CloudStepInvite, InviteCount: 1,
		CreatorSidecarId: world.selfId, Devices: []CloudStackDevice{},
	}); err != nil {
		t.Fatal(err)
	}
	again := &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &stackId}}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, again, true, nil); rpcErr == nil || !strings.HasPrefix(rpcErr.Message, CloudCodeNotReleased+":") {
		t.Errorf("another try: %+v", rpcErr)
	}
	if world.minter.count() != 0 {
		t.Error("another try minted an invite")
	}
	if stacks, err := world.wizard.Stacks(t.Context()); err != nil || len(stacks) != 1 {
		t.Fatalf("%d records before the delete: %v", len(stacks), err)
	}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodCloudDelete, &DaemonCloudDeleteParams{StackId: stackId}, true, nil); rpcErr != nil {
		t.Errorf("the delete: %+v", rpcErr)
	}
	if stacks, err := world.wizard.Stacks(t.Context()); err != nil || len(stacks) != 0 {
		t.Errorf("%d records after the delete: %v", len(stacks), err)
	}
}

// An enclave is offered and made only where its evidence is judged against the release's signed image and the current
// policy pins that image in that cloud: each part missing alone refuses before anything is begun.
func TestCloudEnclaveNeedsTheReleaseCheckAndAPin(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	wizard, args := world.currentWizard(), world.provider.args
	policy, released := args.Policy, args.ReleaseMissing
	enclaves := func() bool {
		for _, cloud := range wizard.Clouds() {
			for _, kind := range cloud.Kinds {
				if cloudEnclaveKind(kind) {
					return true
				}
			}
		}
		return false
	}
	if !enclaves() {
		t.Fatal("a build with the check and a pin offers no enclave")
	}
	for name, take := range map[string]func(){
		"no check":              func() { args.ReleaseMissing = nil },
		"a check without files": func() { args.ReleaseMissing = func(cloud string) string { return "no signed release" } },
		"no policy":             func() { args.Policy = func() (*ComputePolicy, error) { return nil, ErrCloudEnclaveEvidence } },
	} {
		take()
		if enclaves() {
			t.Errorf("%s: an enclave is offered", name)
		}
		if _, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams); CloudErrorCode(err) != CloudCodeNotReleased {
			t.Errorf("%s: the create: %v", name, err)
		}
		args.Policy, args.ReleaseMissing = policy, released
	}
	// a policy that ended is no lack of this version's: the refusal is the evidence's and says so
	args.Policy = func() (*ComputePolicy, error) {
		return nil, fmt.Errorf("%w: version 3 expired", ErrComputePolicyNotCurrent)
	}
	if enclaves() {
		t.Error("an enclave is offered under a policy that ended")
	}
	if _, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams); CloudErrorCode(err) != CloudCodeEvidence || !strings.Contains(err.Error(), "no current policy") {
		t.Errorf("a create under a policy that ended: %v", err)
	}
	args.Policy = policy
	if world.adapter.count("create") != 0 || world.minter.count() != 0 {
		t.Fatal("a refused create made something")
	}
}

// The source holds the two together: nothing says that an enclave's evidence is judged against the release
// (CloudEnclaveProviderArgs.ReleaseMissing) while no code calls the check that does it.
func TestCloudEnclavesOpenOnlyWithTheCheckInUse(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	opens, checks := []string{}, []string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if text := string(data); !strings.Contains(text, "ReleaseMissing") && !strings.Contains(text, "VerifyCloudEnclaveEvidence") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, data, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.KeyValueExpr:
				if key, ok := node.Key.(*ast.Ident); ok && key.Name == "ReleaseMissing" {
					opens = append(opens, name)
				}
			case *ast.AssignStmt:
				for _, left := range node.Lhs {
					if field, ok := left.(*ast.SelectorExpr); ok && field.Sel.Name == "ReleaseMissing" {
						opens = append(opens, name)
					}
				}
			case *ast.CallExpr:
				if called, ok := node.Fun.(*ast.Ident); ok && called.Name == "VerifyCloudEnclaveEvidence" {
					checks = append(checks, name)
				}
			}
			return true
		})
	}
	if len(opens) != 0 && len(checks) == 0 {
		t.Fatalf("%v say that an enclave's evidence is judged against the release, and nothing calls VerifyCloudEnclaveEvidence", opens)
	}
}
