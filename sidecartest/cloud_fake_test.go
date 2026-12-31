//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The cloud fake's IAM (§22.4, STORAGE-814 T65): a credential acts on its grant's stacks alone, a revoked grant and a
// missing credential are refused, and every call, answered or refused, is kept with its credential's account and
// digest, never the credential itself.

package sidecartest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Secrets in memory for the device's kept credentials.
type fakeCloudTestSecrets struct {
	values map[string][]byte
}

func (self *fakeCloudTestSecrets) Get(name string) ([]byte, error) {
	value, ok := self.values[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return slices.Clone(value), nil
}

func (self *fakeCloudTestSecrets) Put(name string, value []byte) error {
	self.values[name] = slices.Clone(value)
	return nil
}

func (self *fakeCloudTestSecrets) Delete(name string) error {
	delete(self.values, name)
	return nil
}

func (self *fakeCloudTestSecrets) List(prefix string) ([]string, error) {
	names := []string{}
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names, nil
}

// The code a refusal carries.
func fakeCloudCode(err error) string {
	cloudErr := &sidecar.CloudError{}
	if errors.As(err, &cloudErr) {
		return cloudErr.Code
	}
	return ""
}

// A credential granted one stack makes and runs that stack and no other; a credential of another account, one for a
// stack outside its grant, a missing one and a revoked grant are refused; the calls keep each credential's account and
// digest and no identifier.
func TestFakeCloudGrantRefusesOutsideScope(t *testing.T) {
	ctx := context.Background()
	net := NewNet(ctx, nil)
	defer net.Close()
	cloud := net.AddCloud(sidecar.CloudGcp)
	credentials := sidecar.NewCloudCredentialStore(&fakeCloudTestSecrets{values: map[string][]byte{}})
	adapter := cloud.Adapter(credentials)
	granted, outside, foreign := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	cloud.Grant(&FakeCloudGrant{Account: "synthetic-project-a", StackIds: []sidecar.Id{granted}})
	const identifier = "synthetic-workload-pool-identifier"
	for _, credential := range []*sidecar.CloudCredential{
		{Cloud: sidecar.CloudGcp, StackId: granted, Account: "synthetic-project-a", Identifiers: map[string]string{"pool": identifier}},
		{Cloud: sidecar.CloudGcp, StackId: outside, Account: "synthetic-project-a", Identifiers: map[string]string{"pool": identifier}},
		{Cloud: sidecar.CloudGcp, StackId: foreign, Account: "synthetic-project-b", Identifiers: map[string]string{"pool": identifier}},
	} {
		if err := credentials.Put(credential); err != nil {
			t.Fatal(err)
		}
	}
	plan := &sidecar.CloudPlan{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-central1", MachineType: "fake-cpu-2", DataDiskGiB: 10}
	resources, err := adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: granted, Plan: plan, Invite: "synthetic invite"})
	if err != nil || resources.Account != "synthetic-project-a" {
		t.Fatalf("the granted create: %+v, %v", resources, err)
	}
	if err := adapter.Stop(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if err := adapter.Resize(ctx, resources, "fake-cpu-4", 5); fakeCloudCode(err) != sidecar.CloudCodeInvalid {
		t.Fatalf("a shrinking disk: %v", err)
	}
	if err := adapter.Resize(ctx, resources, "fake-cpu-4", 20); err != nil {
		t.Fatal(err)
	}
	if err := cloud.Boot(granted, sidecar.NewId(), strings.Repeat("7", 60)); err != nil {
		t.Fatal(err)
	}
	console, err := adapter.ReadConsole(ctx, resources, 1<<20)
	if err != nil || !strings.Contains(string(console), "ur-cloud-v1 boot sidecar_id=") {
		t.Fatalf("the console: %q, %v", console, err)
	}
	if _, err := adapter.ReadConsole(ctx, resources, 4); err != nil {
		t.Fatal(err)
	}

	// another stack of the same account, another account, no credential at all
	for _, c := range []struct {
		stackId sidecar.Id
		code    string
	}{
		{stackId: outside, code: sidecar.CloudCodeAccessRemoved},
		{stackId: foreign, code: sidecar.CloudCodeAccessRemoved},
		{stackId: sidecar.NewId(), code: sidecar.CloudCodeSignIn},
	} {
		if _, err := adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: c.stackId, Plan: plan, Invite: "synthetic invite"}); fakeCloudCode(err) != c.code {
			t.Errorf("create outside the grant: %v", err)
		}
		if _, err := adapter.FindStack(ctx, c.stackId); fakeCloudCode(err) != c.code {
			t.Errorf("find outside the grant: %v", err)
		}
		// a stack's resources under a credential granted another stack
		if err := adapter.Delete(ctx, &sidecar.CloudStackResources{StackId: c.stackId, Cloud: sidecar.CloudGcp}); fakeCloudCode(err) != c.code {
			t.Errorf("delete outside the grant: %v", err)
		}
	}

	// the owner takes the device's access away
	cloud.Revoke("synthetic-project-a")
	if _, err := adapter.Status(ctx, resources); fakeCloudCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a revoked grant: %v", err)
	}
	cloud.Grant(&FakeCloudGrant{Account: "synthetic-project-a", StackIds: []sidecar.Id{granted}})
	if err := adapter.Delete(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if found, err := adapter.FindStack(ctx, granted); err != nil || found != nil {
		t.Fatalf("a deleted stack: %+v, %v", found, err)
	}

	calls := cloud.Calls()
	refused, answered := 0, 0
	for _, call := range calls {
		if call.Refused != "" {
			refused += 1
		} else {
			answered += 1
		}
		if call.CredentialPresent && (call.Account == "" || len(call.CredentialSha256) != 64) {
			t.Errorf("a call without its credential's account: %+v", call)
		}
		if strings.Contains(call.Account+call.CredentialSha256, identifier) {
			t.Error("a call keeps a credential's identifier")
		}
	}
	if refused != 10 || answered < 8 {
		t.Fatalf("%d refused, %d answered of %d", refused, answered, len(calls))
	}
}

// An enclave kind's VM keeps B and the nonce in its metadata beside the invite, and its console takes the evidence lines
// the test writes. Its VM alone is deleted (D-ENC-19): its console and metadata go, it reports gone, and every call on
// the VM is refused, while the stack, its data disk, stands and Delete still removes it. The disk its create made goes
// alone only after the VM and by its own id, and another history (SetNextDisk) keeps it.
func TestFakeCloudDeletesAnEnclavesVmAlone(t *testing.T) {
	ctx := context.Background()
	net := NewNet(ctx, nil)
	defer net.Close()
	cloud := net.AddCloud(sidecar.CloudGcp)
	credentials := sidecar.NewCloudCredentialStore(&fakeCloudTestSecrets{values: map[string][]byte{}})
	adapter := cloud.Adapter(credentials)
	stackId := sidecar.NewId()
	cloud.Grant(&FakeCloudGrant{Account: "synthetic-project-a", StackIds: []sidecar.Id{stackId}})
	if err := credentials.Put(&sidecar.CloudCredential{Cloud: sidecar.CloudGcp, StackId: stackId, Account: "synthetic-project-a"}); err != nil {
		t.Fatal(err)
	}
	plan := &sidecar.CloudPlan{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexerEnclave, Shape: "cpu-2", Region: "us-central1", MachineType: "fake-cpu-2", DataDiskGiB: 10}
	bootstrap, nonce := []byte("synthetic B"), make([]byte, 32)
	resources, err := adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: stackId, Plan: plan, Invite: "synthetic invite", Bootstrap: bootstrap, Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	if held, heldNonce, ok := cloud.EnclaveMetadata(stackId); !ok || string(held) != "synthetic B" || len(heldNonce) != 32 {
		t.Fatalf("the metadata: %q, %d bytes, %t", held, len(heldNonce), ok)
	}
	if err := cloud.AppendConsole(stackId, []byte("ur-cloud-v1 evidence 1/1 AAAA\n")); err != nil {
		t.Fatal(err)
	}
	if console, err := adapter.ReadConsole(ctx, resources, 1<<20); err != nil || !strings.Contains(string(console), "evidence 1/1") {
		t.Fatalf("the console: %q, %v", console, err)
	}

	deleter, ok := adapter.(sidecar.CloudVmDeleter)
	if !ok {
		t.Fatal("the fake deletes no VM alone")
	}
	disks, ok := adapter.(sidecar.CloudMadeDiskDeleter)
	if !ok {
		t.Fatal("the fake deletes no disk alone")
	}
	madeId := resources.Names[sidecar.CloudNameMadeDisk]
	if found, err := adapter.FindStack(ctx, stackId); madeId == "" || err != nil || found.Names[sidecar.CloudNameMadeDisk] != "" {
		t.Fatalf("the made disk %q, and the stack found: %+v, %v", madeId, found, err)
	}
	made, err := disks.DataDisk(ctx, resources)
	if err != nil || made == nil || made.Id != madeId || !made.IsLabelled || !made.IsMadeEmpty || !made.IsOnVm || made.IsOnOther || made.WasDetached || made.AttachedAt.IsZero() {
		t.Fatalf("the disk as made: %+v, %v", made, err)
	}
	if err := disks.DeleteDataDisk(ctx, resources, madeId); fakeCloudCode(err) != sidecar.CloudCodeConflict {
		t.Fatalf("the delete of a disk in use: %v", err)
	}
	for range 2 {
		if err := deleter.DeleteVm(ctx, resources); err != nil {
			t.Fatal(err)
		}
	}
	if disk, err := disks.DataDisk(ctx, resources); err != nil || disk == nil || disk.IsOnVm || !disk.WasDetached || !disk.AttachedAt.Equal(made.AttachedAt) {
		t.Fatalf("the disk without its VM: %+v, %v", disk, err)
	}
	if err := disks.DeleteDataDisk(ctx, resources, "another"); fakeCloudCode(err) != sidecar.CloudCodeConflict {
		t.Fatalf("the delete by another id: %v", err)
	}
	if err := disks.DeleteDataDisk(ctx, resources, madeId); err != nil {
		t.Fatal(err)
	}
	if disk, err := disks.DataDisk(ctx, resources); err != nil || disk != nil {
		t.Fatalf("a deleted disk: %+v, %v", disk, err)
	}
	if !cloud.VmDeleted(stackId) {
		t.Fatal("the VM stands")
	}
	if _, _, ok := cloud.EnclaveMetadata(stackId); ok {
		t.Fatal("a deleted VM's metadata is read")
	}
	if _, err := adapter.ReadConsole(ctx, resources, 1<<20); fakeCloudCode(err) != sidecar.CloudCodeUnknownStack {
		t.Fatalf("a deleted VM's console: %v", err)
	}
	if err := adapter.Start(ctx, resources); fakeCloudCode(err) != sidecar.CloudCodeUnknownStack {
		t.Fatalf("a deleted VM's start: %v", err)
	}
	if status, err := adapter.Status(ctx, resources); err != nil || status.State != FakeCloudGone {
		t.Fatalf("a deleted VM's status: %+v, %v", status, err)
	}
	if found, err := adapter.FindStack(ctx, stackId); err != nil || found == nil {
		t.Fatalf("the stack and its disk: %+v, %v", found, err)
	}
	if err := adapter.Delete(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if found, err := adapter.FindStack(ctx, stackId); err != nil || found != nil || cloud.VmDeleted(stackId) {
		t.Fatalf("a deleted stack: %+v, %v", found, err)
	}
}

// Google Cloud's stack takes a second VM beside its first under the person's sign-in alone. The one data disk is on one
// of the two at a time: its move stops the VM that had it and spends the sign-in. Each act names its VM, a deleted VM's
// name serves again, and AWS's adapter moves none.
func TestFakeCloudMovesAStackToASecondVm(t *testing.T) {
	ctx := context.Background()
	net := NewNet(ctx, nil)
	defer net.Close()
	credentials := sidecar.NewCloudCredentialStore(&fakeCloudTestSecrets{values: map[string][]byte{}})
	if _, ok := net.AddCloud(sidecar.CloudAws).Adapter(credentials).(sidecar.CloudVmMover); ok {
		t.Fatal("AWS's fake moves an enclave")
	}
	cloud := net.AddCloud(sidecar.CloudGcp)
	mover, ok := cloud.Adapter(credentials).(interface {
		sidecar.CloudAdapter
		sidecar.CloudVmMover
		sidecar.CloudVmDeleter
	})
	if !ok {
		t.Fatal("Google Cloud's fake moves no enclave")
	}
	stackId := sidecar.NewId()
	cloud.Grant(&FakeCloudGrant{Account: "synthetic-project-a", StackIds: []sidecar.Id{stackId}})
	if err := credentials.Put(&sidecar.CloudCredential{Cloud: sidecar.CloudGcp, StackId: stackId, Account: "synthetic-project-a"}); err != nil {
		t.Fatal(err)
	}
	plan := &sidecar.CloudPlan{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindAgentsEnclave, Shape: "cpu-4", Region: "us-central1", MachineType: "fake-cpu-4", DataDiskGiB: 10}
	first, err := mover.CreateStack(ctx, &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: plan, Invite: "first invite", Bootstrap: []byte("first B"), Nonce: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	next, err := mover.NextVm(first, 2)
	if err != nil || next.Names["instance"] != first.Names["instance"]+"-2" || next.Names["disk"] != first.Names["disk"] {
		t.Fatalf("the next VM %+v, %v", next, err)
	}
	args := &sidecar.CloudNextVmArgs{
		Next: next, Kind: plan.Kind, MachineType: plan.MachineType,
		Boot: &sidecar.CloudVmBoot{Bootstrap: []byte("second B"), Nonce: make([]byte, 32), Invite: "second invite"},
	}
	stands := func(want ...FakeStackVm) {
		t.Helper()
		vms := []FakeStackVm{}
		for _, vm := range cloud.Stacks()[0].Vms {
			vms = append(vms, *vm)
		}
		if !slices.Equal(vms, want) {
			t.Fatalf("the cloud runs %+v, not %+v", vms, want)
		}
	}
	firstName, nextName := first.Names["instance"], next.Names["instance"]
	alone := FakeStackVm{Name: firstName, State: FakeCloudRunning, HasDisk: true}

	if err := mover.MoveReady(first); fakeCloudCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("ready with no sign-in: %v", err)
	}
	if err := mover.MakeNextVm(ctx, args); fakeCloudCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("a VM made with no sign-in: %v", err)
	}
	stands(alone)

	cloud.SignInFor(stackId)
	// made twice, once deleted in between: one VM each time, under the same name
	for round := range 2 {
		for range 2 {
			if err := errors.Join(mover.MoveReady(first), mover.MakeNextVm(ctx, args)); err != nil {
				t.Fatal(err)
			}
		}
		stands(alone, FakeStackVm{Name: nextName, State: FakeCloudRunning})
		if round == 0 {
			if err := mover.DeleteVm(ctx, next); err != nil {
				t.Fatal(err)
			}
			stands(alone)
		}
	}
	if held, _, ok := cloud.EnclaveMetadata(stackId); !ok || string(held) != "second B" || cloud.NewestVm(stackId) != nextName || cloud.DiskVm(stackId) != firstName {
		t.Fatalf("the VM to boot holds %q, %t, and %s has the disk", held, ok, cloud.DiskVm(stackId))
	}

	for range 2 {
		if err := mover.MoveDataDisk(ctx, first, next); err != nil {
			t.Fatal(err)
		}
	}
	stands(FakeStackVm{Name: firstName, State: FakeCloudStopped}, FakeStackVm{Name: nextName, State: FakeCloudRunning, HasDisk: true})
	if err := mover.MoveDataDisk(ctx, next, first); fakeCloudCode(err) != sidecar.CloudCodeSignIn {
		t.Fatalf("a second move under the same sign-in: %v", err)
	}
	if err := mover.DeleteVm(ctx, first); err != nil {
		t.Fatal(err)
	}
	stands(FakeStackVm{Name: nextName, State: FakeCloudRunning, HasDisk: true})
	if status, err := mover.Status(ctx, first); err != nil || status.State != FakeCloudGone {
		t.Fatalf("the first VM: %+v, %v", status, err)
	}
	if found, err := mover.FindStack(ctx, stackId); err != nil || found == nil || found.Names["instance"] != nextName {
		t.Fatalf("the stack: %+v, %v", found, err)
	}
	if err := mover.Delete(ctx, next); err != nil {
		t.Fatal(err)
	}
	stands()
}
