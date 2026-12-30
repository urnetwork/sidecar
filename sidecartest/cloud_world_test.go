//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud world's first path (STORAGE-814 T74; FS-143's engine route on T2): a confirmed control session on the
// device's ur daemon plans a stack, creates it to the person's admission card, and after their approval to the VM's
// designation in the network's log; then status, stop, resize and start, each through the kept credential.

package sidecartest

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A plan for the world's tests on cloud: the plain indexer, its least shape.
func cloudWorldTestPlan(cloud string) sidecar.CloudPlanArgs {
	region := "us-central1"
	if cloud == sidecar.CloudAws {
		region = "us-east-2"
	}
	return sidecar.CloudPlanArgs{Cloud: cloud, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: region}
}

// The first path (the file's comment), on each cloud: the plan names the price and makes nothing; create makes one VM
// and disk under the person's account, labelled with the stack, and stops at the admission card; the person's approval
// lands, and create again designates the VM, which the log then holds as a network indexer; status reads it running,
// and stop, resize and start act on it. Every call the cloud took carried the stack's own kept credential.
func TestCloudWorldDaemonCreateToDesignation(t *testing.T) {
	net := NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := NewCloudWorld(t, net, nil)
	t.Cleanup(world.Close)
	for _, cloud := range world.Clouds() {
		fake := world.Cloud(cloud)
		plan := &sidecar.CloudPlan{}
		if err := world.Call(sidecar.DaemonMethodCloudPlan, &sidecar.DaemonCloudPlanParams{CloudPlanArgs: cloudWorldTestPlan(cloud)}, plan); err != nil {
			t.Fatalf("%s's cloud.plan: %v", cloud, err)
		}
		if plan.Price == nil || plan.Price.VmNanoUsdPerHour <= 0 || plan.MachineType == "" {
			t.Fatalf("%s's plan names no price: %+v", cloud, plan)
		}
		if made := fake.Stacks(); len(made) != 0 {
			t.Fatalf("%s's plan made %d stacks", cloud, len(made))
		}

		if err := world.SignIn(cloud, sidecar.Id{}); err != nil {
			t.Fatal(err)
		}
		created := &sidecar.CloudCreateResult{}
		if err := world.Call(sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: cloudWorldTestPlan(cloud)}}, created); err != nil {
			t.Fatalf("%s's cloud.create: %v", cloud, err)
		}
		record := created.Record
		if created.Running || created.Pending != "admission" || record == nil || record.SidecarId == nil || record.ApprovalId == nil || record.InviteCount != 1 {
			t.Fatalf("%s's first create: %+v %+v", cloud, created, record)
		}
		vm := world.Vm(record.StackId)
		if vm == nil || vm.Sidecar().Identity().SidecarId != *record.SidecarId {
			t.Fatalf("%s's record names another sidecar than its VM's", cloud)
		}
		stacks := fake.Stacks()
		if len(stacks) != 1 || stacks[0].Resources.StackId != record.StackId || stacks[0].Resources.Account != world.Settings().Accounts[cloud] ||
			stacks[0].Resources.Names["instance"] != "ur-"+record.StackId.String() {
			t.Fatalf("%s holds %d stacks: %+v", cloud, len(stacks), stacks)
		}
		if world.Admitted(*record.SidecarId) {
			t.Fatalf("%s's VM was admitted before the person approved it", cloud)
		}

		if err := world.Approve(*record.SidecarId); err != nil {
			t.Fatalf("%s's approval: %v", cloud, err)
		}
		if !world.Admitted(*record.SidecarId) {
			t.Fatalf("%s's VM is not admitted after the person's approval", cloud)
		}
		resumed := &sidecar.CloudCreateResult{}
		if err := world.Call(sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{StackId: &record.StackId}}, resumed); err != nil {
			t.Fatalf("%s's resumed cloud.create: %v", cloud, err)
		}
		// This confirmed create supplied no new stack id. Its resume on the same daemon waits for the result
		// (QD-1858), with the original invite and VM.
		if resumed.Running || resumed.Pending != "" || resumed.Record == nil || resumed.Record.Step != sidecar.CloudStepDesignate ||
			resumed.Record.StackId != record.StackId || resumed.Record.SidecarId == nil ||
			*resumed.Record.SidecarId != *record.SidecarId || resumed.Record.InviteCount != record.InviteCount {
			t.Fatalf("%s's resumed create: %+v %+v", cloud, resumed, resumed.Record)
		}
		world.Settle()
		if !slices.ContainsFunc(world.Admission().State().Indexers(), func(indexer sidecar.ConfigIndexer) bool {
			return indexer.SidecarId == *record.SidecarId && indexer.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK
		}) {
			t.Fatalf("the log holds no network designation of %s's VM", cloud)
		}

		stack := &sidecar.DaemonCloudStackParams{StackId: record.StackId}
		status := &sidecar.CloudStackStatus{}
		if err := world.Call(sidecar.DaemonMethodCloudStatus, stack, status); err != nil || status.Vm == nil || status.Vm.State != FakeCloudRunning {
			t.Fatalf("%s's cloud.status: %+v, %v", cloud, status, err)
		}
		if err := world.Call(sidecar.DaemonMethodCloudStop, stack, nil); err != nil {
			t.Fatalf("%s's cloud.stop: %v", cloud, err)
		}
		if err := world.Call(sidecar.DaemonMethodCloudResize, &sidecar.DaemonCloudResizeParams{StackId: record.StackId, Shape: "cpu-4", DataDiskGiB: 20}, nil); err != nil {
			t.Fatalf("%s's cloud.resize: %v", cloud, err)
		}
		if err := world.Call(sidecar.DaemonMethodCloudStart, stack, nil); err != nil {
			t.Fatalf("%s's cloud.start: %v", cloud, err)
		}
		if stacks := fake.Stacks(); len(stacks) != 1 || stacks[0].State != FakeCloudRunning || stacks[0].DataDiskGiB != 20 {
			t.Fatalf("%s after the acts: %+v", cloud, stacks[0])
		}
	}

	// every call a cloud took carried the kept credential bound to the stack it named
	bound := map[sidecar.Id][]string{}
	for _, binding := range world.Bindings() {
		bound[binding.StackId] = append(bound[binding.StackId], binding.CredentialSha256)
	}
	for _, cloud := range world.Clouds() {
		for _, call := range world.Cloud(cloud).Calls() {
			if call.Op == "plan" || call.Refused != "" {
				continue
			}
			if !slices.Contains(bound[call.StackId], call.CredentialSha256) {
				t.Errorf("%s took %s on %s under a credential bound to no such stack", cloud, call.Op, call.StackId)
			}
		}
	}
}

// FS-143 and FS-144 can kill an attempt without a standalone wizard sharing the daemon's progress. Only a
// daemon restart should replace the device's wizard.
func TestCloudWorldDaemonWizardLifetime(t *testing.T) {
	net := NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := NewCloudWorld(t, net, nil)
	t.Cleanup(world.Close)
	daemon, err := world.daemonWizard()
	if err != nil {
		t.Fatal(err)
	}
	first, err := world.Wizard()
	if err != nil {
		t.Fatal(err)
	}
	second, err := world.Wizard()
	if err != nil {
		t.Fatal(err)
	}
	if first == daemon || second == daemon || first == second {
		t.Fatal("a standalone attempt reused a wizard")
	}
	if same, err := world.daemonWizard(); err != nil || same != daemon {
		t.Fatalf("the daemon lost its wizard between calls: %v", err)
	}
	world.DropWizard()
	next, err := world.daemonWizard()
	if err != nil || next == nil || next == daemon {
		t.Fatalf("the restarted daemon needs a fresh wizard: %v", err)
	}

	// what a test gives the daemon's wizard, the one that stands has and each restarted one too
	prepared := []*sidecar.CloudWizard{}
	if err := world.ChangeEachWizard(func(wizard *sidecar.CloudWizard) error {
		prepared = append(prepared, wizard)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	world.DropWizard()
	last, err := world.daemonWizard()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prepared, []*sidecar.CloudWizard{next, last}) {
		t.Fatalf("%d wizards were prepared, want the standing one and the restarted one", len(prepared))
	}
}

// On a tier that runs admin commands (T3's, here a stand-in), the world's invite is minted by the product's own minter
// as the owner's admin command on POST /network/auth-keys (QD-1539), once for the create, and the VM enrolls with it;
// on T2 the Net's NewAuthKey stands in, as TestCloudWorldDaemonCreateToDesignation runs it.
func TestCloudWorldMintsTheInviteAsTheTiersAdminCommand(t *testing.T) {
	net := newTestAdminTierNet(t)
	world := NewCloudWorld(t, net, nil)
	t.Cleanup(world.Close)
	if err := world.SignIn(sidecar.CloudGcp, sidecar.Id{}); err != nil {
		t.Fatal(err)
	}
	created := &sidecar.CloudCreateResult{}
	if err := world.Call(sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{Plan: cloudWorldTestPlan(sidecar.CloudGcp)}}, created); err != nil {
		t.Fatalf("cloud.create: %v", err)
	}
	record := created.Record
	if created.Pending != "admission" || record == nil || record.SidecarId == nil || record.InviteCount != 1 {
		t.Fatalf("the create: %+v %+v", created, record)
	}
	vm := world.Vm(record.StackId)
	if vm == nil || vm.Sidecar().Identity().SidecarId != *record.SidecarId {
		t.Fatal("the record names another sidecar than its VM's")
	}
	tier, err := net.sidecarTier()
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	for _, event := range tier.(*testAdminSidecarTier).Events() {
		if event == "run POST /network/auth-keys" {
			runs += 1
		}
	}
	if runs != 1 {
		t.Errorf("the tier ran %d invite mints for one create", runs)
	}
	if invites := world.Invites(); len(invites) != 1 || invites[0].ExpiresAt.Sub(invites[0].IssuedAt) != world.CloudSettings().InviteLifetime {
		t.Errorf("the world kept the invites %+v", invites)
	}
}
