//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The stack's IAM against FakeGcp (STORAGE-814 T66; DESIGN-COMPUTE.md §11.3's kept credential and its scope; FS-144):
// what the kept credential may do and everything it may not, and the providers role's condition and its fallback
// (vendor detail 4).

package sidecar_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestCloudGcpKeptCredentialScope(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	// the roles hold §11.3's permissions and setMetadata (QD-1542), nothing else
	instanceRole := world.fake.RolePermissions("projects/" + testCloudGcpProject + "/roles/" + world.stack.InstanceRole)
	if !slices.Equal(instanceRole, []string{
		"compute.instances.get", "compute.instances.start", "compute.instances.stop", "compute.instances.setMachineType",
		"compute.instances.delete", "compute.instances.getSerialPortOutput", "compute.instances.setMetadata",
		"compute.disks.get", "compute.disks.resize", "compute.disks.delete",
	}) {
		t.Errorf("instance role %q", instanceRole)
	}
	if got := world.fake.RolePermissions("projects/" + testCloudGcpProject + "/roles/" + world.stack.ProjectRole); !slices.Equal(got,
		[]string{"compute.zoneOperations.get"}) {
		t.Errorf("project role %q", got)
	}
	kept := world.kept(t)
	ctx := t.Context()
	// what it may do
	if _, _, _, err := kept.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if err := kept.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	other := newTestCloudGcpDevice(t, world.stackId, sidecar.NewId(), world.clock.Now())
	if err := kept.AddProvider(ctx, other.caDer, other.sha256); err != nil {
		t.Fatal(err)
	}
	if err := kept.RemoveProvider(ctx, other.sha256); err != nil {
		t.Fatal(err)
	}
	// what it may not: make anything, list, reach another stack's VM or pool, or touch the network and the IAM
	compute := "/compute/v1/projects/" + testCloudGcpProject
	pool := "/v1/projects/" + testCloudGcpProject + "/locations/global/workloadIdentityPools"
	refused := []struct {
		method  string
		service string
		path    string
		body    any
	}{
		{method: http.MethodPost, service: "compute", path: compute + "/zones/" + testCloudGcpZone + "/instances",
			body: map[string]any{"name": "ur-another"}},
		{method: http.MethodPost, service: "compute", path: compute + "/global/firewalls",
			body: map[string]any{"name": "ur-open"}},
		{method: http.MethodGet, service: "compute", path: compute + "/aggregated/instances"},
		{method: http.MethodGet, service: "compute", path: compute + "/zones/" + testCloudGcpZone + "/instances/ur-another"},
		{method: http.MethodDelete, service: "compute", path: compute + "/global/networks/" + world.stack.Network},
		{method: http.MethodPost, service: "compute", path: compute + "/zones/" + testCloudGcpZone + "/instances/" +
			world.stack.Instance + "/setIamPolicy", body: map[string]any{"policy": map[string]any{"bindings": []any{}}}},
		{method: http.MethodPost, service: "iam", path: "/v1/projects/" + testCloudGcpProject + "/serviceAccounts",
			body: map[string]any{"accountId": "ur-another-account"}},
		{method: http.MethodPost, service: "iam", path: pool + "?workloadIdentityPoolId=ur-another",
			body: map[string]any{}},
		{method: http.MethodPost, service: "iam", path: pool + "/ur-another/providers?workloadIdentityPoolProviderId=ur-x",
			body: map[string]any{}},
		{method: http.MethodPost, service: "cloudresourcemanager", path: "/v3/projects/" + testCloudGcpProject + ":getIamPolicy",
			body: map[string]any{}},
	}
	for _, call := range refused {
		err := kept.Call(ctx, call.method, call.service, call.path, call.body)
		if sidecar.CloudGcpErrorForTest(err) != "access_removed" {
			t.Errorf("%s %s: %v", call.method, call.path, err)
		}
	}
	// a refusal drops the cached token but leaves the credential working
	if err := kept.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := kept.ReplaceInvite(ctx, "ur-authkey-test-again#bundle"); err != nil {
		t.Fatal(err)
	}
	if _, err := kept.ReadSerial(ctx, 1024); err != nil {
		t.Fatal(err)
	}
	// every kept call went out as the stack's account, or as the device over mTLS to the STS
	for _, call := range world.fake.Calls() {
		if call.Principal == "owner" || call.Principal == "none" || call.Principal == "unknown" {
			continue
		}
		if call.Principal != "service_account:"+world.stack.ServiceAccountEmail() && call.Principal != "mtls" &&
			call.Principal != "federated:"+world.stack.Pool {
			t.Errorf("call %+v", call)
		}
	}
}

func TestCloudGcpProviderRoleFallback(t *testing.T) {
	// conditioned: the providers role holds on the stack's pool alone
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	providerRole := "projects/" + testCloudGcpProject + "/roles/" + world.stack.ProviderRole
	condition := ""
	for _, binding := range world.fake.ProjectPolicy() {
		if binding.Role == providerRole {
			condition = binding.Condition
		}
	}
	if want := `resource.name.startsWith("` + world.stack.PoolResourceForTest() + `/")`; condition != want {
		t.Errorf("condition %q, want %q", condition, want)
	}
	// where IAM refuses the condition, create fails: the setting decides, never a silent widening
	world = newTestCloudGcpWorld(t)
	world.fake.SetProviderConditions(false)
	err := world.gcp.CreateStack(t.Context(), world.fake.OwnerToken(), world.createArgs("indexer", "n2d-standard-2"),
		world.device.caDer, world.device.sha256)
	if sidecar.CloudGcpErrorForTest(err) != "refused" {
		t.Fatalf("a refused condition: %v", err)
	}
	// the fallback, unconditioned: every provider in the project, which the wizard says
	world.settings.ProviderRoleConditioned = false
	world.create(t, "indexer", "n2d-standard-2")
	providerRole = "projects/" + testCloudGcpProject + "/roles/" + world.stack.ProviderRole
	found := false
	for _, binding := range world.fake.ProjectPolicy() {
		if binding.Role == providerRole {
			found = true
			if binding.Condition != "" {
				t.Errorf("fallback condition %q", binding.Condition)
			}
		}
	}
	if !found {
		t.Fatal("no providers binding")
	}
	// the kept credential then reaches another pool's providers too, which is what the fallback costs
	kept := world.kept(t)
	other := newTestCloudGcpDevice(t, world.stackId, sidecar.NewId(), world.clock.Now())
	if err := kept.AddProvider(t.Context(), other.caDer, other.sha256); err != nil {
		t.Fatal(err)
	}
}

func TestCloudGcpProjectPolicyKeepsOtherBindings(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	world.create(t, "indexer", "n2d-standard-2")
	// a second stack in the same project keeps the first's bindings
	first := world.stack
	world.stackId = sidecar.NewId()
	world.stack = sidecar.NewCloudGcpStackForTest(world.stackId, testCloudGcpProject, "", testCloudGcpRegion, testCloudGcpZone)
	world.device = newTestCloudGcpDevice(t, world.stackId, sidecar.NewId(), world.clock.Now())
	world.create(t, "indexer", "n2d-standard-2")
	roles := []string{}
	for _, binding := range world.fake.ProjectPolicy() {
		roles = append(roles, binding.Role)
	}
	for _, stack := range []*sidecar.CloudGcpStackForTest{first, world.stack} {
		for _, role := range []string{stack.ProjectRole, stack.ProviderRole} {
			if !slices.Contains(roles, "projects/"+testCloudGcpProject+"/roles/"+role) {
				t.Errorf("lost %s", role)
			}
		}
	}
	if len(roles) != 4 || strings.Contains(strings.Join(roles, ","), "owner") {
		t.Errorf("roles %q", roles)
	}
}
