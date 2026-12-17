//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-144 at T2 (§18, §2; owner decision 817; STORAGE-814 T74; D-TEST-21): the kept credential, on the cloud world
// (sidecartest/cloud_world.go) and against FakeCloud's IAM, FI-35 checked after every step (fi35_world.go):
//
//	grant     the credential the person's sign-in left on the device starts, stops, resizes and reads the status of
//	          the VM the wizard made, from the device's daemon, reads its serial console, and adds and removes a
//	          device identity in the stack's trusted list
//	refused   the cloud refuses the same credential, CLOUD_ACCESS_REMOVED, on a VM the person made by hand in the same
//	          project, on one in another project, and creating a stack outside its grant, each the twin of a call the
//	          grant step answered; nothing it refused took effect
//	shared    cloud.share is refused CLOUD_NOT_SHARED: each device that manages the stack signs in itself (QD-1670)
//	console   the person removes the device's access in the cloud's console: the device's next call is refused
//	          CLOUD_ACCESS_REMOVED, which the daemon's answer names for the app to offer a sign-in, and after the
//	          person signs in again the call is answered
//	keychain  the kept credential is in the device's keychain, in no stack record the member's vault would hold, and
//	          FI-35's end check finds it in no VM's startup metadata and nowhere in CC1 to CC5
//
// What T2 leaves out here: the revocation clause, a revoked device's identity leaving the stack's trusted list in the
// same act, since no host installs the cloud revocation's effects yet (identity_revoke_cloud.go's
// SidecarCloudRevokeEffects; cloud-share-revoke landed the engine half alone); the IAM's refusals of another provider,
// trust anchor or role, and of any other IAM, firewall or security-group change, and §11.3's named fallbacks, which
// FakeCloud does not model (the AWS adapter's own tests hold them against FakeAws's IAM, cloud_fake_aws_iam.go); the
// sign-in exchanges themselves, the GCP adapter's (T66) and AWS's quick-create link (T67); and the apps' screens.
//
// T3 (STORAGE-814 T75, QD-1880) runs this builder in server's sidecart3 (TestFs144OnT3), the device and the VM Sidecars
// of the Net's sidecar tier on server's api and exchange. FI-35's end scan there reads what the Net captured, not
// server's own stores, which a T3 row's Net does not capture.

package fault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs144 = Register("FS-144", "", []Tier{TierT2, TierT3}, Fs144KeptCredential)

// The code a cloud refusal carries.
func fsCloudCode(err error) string {
	return sidecar.CloudErrorCode(err)
}

// The stack's resources as the device's record holds them.
func fsCloudResources(world *fsCloudWorld, name string) (*sidecar.CloudStackResources, error) {
	stackId, err := world.stack(name)
	if err != nil {
		return nil, err
	}
	record := world.world.Stacks().Record(stackId)
	if record == nil || record.Resources == nil {
		return nil, fmt.Errorf("%s has no resources", name)
	}
	return record.Resources, nil
}

// See the file header.
func Fs144KeptCredential(net *Net) *Schedule {
	world := newFsCloudWorld()
	cloud := sidecar.CloudGcp
	steps := []*Step{
		fsCloudSetup(world, func() error {
			return world.world.SignIn(cloud, sidecar.Id{})
		}),
		fsCloudCreateTo(world, cloud, "k", "admission"),
		fsCloudApprove(world, "k"),
		fsCloudCreateTo(world, cloud, "k", ""),
		// grant: what the kept credential may do
		fsCloudDo("device", world, func(ctx context.Context) error {
			stackId, err := world.stack("k")
			if err != nil {
				return err
			}
			stack := &sidecar.DaemonCloudStackParams{StackId: stackId}
			for _, act := range []struct {
				method string
				params any
			}{
				{method: sidecar.DaemonMethodCloudStatus, params: stack},
				{method: sidecar.DaemonMethodCloudStop, params: stack},
				{method: sidecar.DaemonMethodCloudResize, params: &sidecar.DaemonCloudResizeParams{StackId: stackId, Shape: "cpu-4", DataDiskGiB: 20}},
				{method: sidecar.DaemonMethodCloudStart, params: stack},
			} {
				if err := world.world.Call(act.method, act.params, nil); err != nil {
					return fmt.Errorf("%s: %w", act.method, err)
				}
			}
			resources, err := fsCloudResources(world, "k")
			if err != nil {
				return err
			}
			adapter := world.world.Adapter(cloud)
			console, err := adapter.ReadConsole(ctx, resources, sidecar.DefaultCloudSettings().ConsoleReadMaxByteCount)
			if err != nil || !bytes.Contains(console, []byte("ur-cloud-v1 boot")) {
				return fmt.Errorf("the console: %v", err)
			}
			identity := &sidecar.CloudDeviceIdentity{SidecarId: sidecar.NewId(), CertificateSha256: strings.Repeat("ab", 32)}
			if err := adapter.AddIdentity(ctx, resources, identity); err != nil {
				return fmt.Errorf("adding an identity: %w", err)
			}
			if err := adapter.RemoveIdentity(ctx, resources, identity.CertificateSha256); err != nil {
				return fmt.Errorf("removing an identity: %w", err)
			}
			return nil
		}),
		// refused: the same credential outside its grant
		fsCloudDo("device", world, func(ctx context.Context) error {
			keptId, err := world.stack("k")
			if err != nil {
				return err
			}
			account := world.world.Settings().Accounts[cloud]
			byHand, err := world.world.ConsoleCreate(ctx, cloud, account)
			if err != nil {
				return fmt.Errorf("the person's console: %w", err)
			}
			elsewhere, err := world.world.ConsoleCreate(ctx, cloud, "synthetic-project-other")
			if err != nil {
				return fmt.Errorf("the person's other project: %w", err)
			}
			adapter := world.world.Adapter(cloud)
			fake := world.world.Cloud(cloud)
			for _, target := range []struct {
				name    string
				stackId sidecar.Id
				account string
			}{
				{name: "a VM made by hand in the same project", stackId: byHand, account: account},
				{name: "a VM in another project", stackId: elsewhere, account: account},
				{name: "a VM in another project, as that project's", stackId: elsewhere, account: "synthetic-project-other"},
			} {
				remove, err := world.world.PresentCredential(keptId, target.stackId, target.account)
				if err != nil {
					return err
				}
				resources := &sidecar.CloudStackResources{StackId: target.stackId, Cloud: cloud, Account: target.account}
				if _, err := adapter.Status(ctx, resources); fsCloudCode(err) != sidecar.CloudCodeAccessRemoved {
					remove()
					return fmt.Errorf("the status of %s: %v", target.name, err)
				}
				if err := adapter.Stop(ctx, resources); fsCloudCode(err) != sidecar.CloudCodeAccessRemoved {
					remove()
					return fmt.Errorf("stopping %s: %v", target.name, err)
				}
				if err := adapter.Delete(ctx, resources); fsCloudCode(err) != sidecar.CloudCodeAccessRemoved {
					remove()
					return fmt.Errorf("deleting %s: %v", target.name, err)
				}
				remove()
			}
			// creating a stack outside its grant
			fresh := sidecar.NewId()
			remove, err := world.world.PresentCredential(keptId, fresh, account)
			if err != nil {
				return err
			}
			defer remove()
			plan := &sidecar.CloudPlan{Cloud: cloud, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-central1", MachineType: "fake-cpu-2", DataDiskGiB: 10}
			if _, err := adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: fresh, Plan: plan}); fsCloudCode(err) != sidecar.CloudCodeAccessRemoved {
				return fmt.Errorf("a create outside the grant: %v", err)
			}
			// nothing it refused took effect
			for _, stack := range fake.Stacks() {
				switch stack.Resources.StackId {
				case fresh:
					return errors.New("a refused create made a stack")
				case byHand, elsewhere:
					if stack.State != sidecartest.FakeCloudRunning {
						return fmt.Errorf("a refused call moved the person's own VM to %s", stack.State)
					}
				}
			}
			return nil
		}),
		// shared: no credential goes to another device
		fsCloudDo("device", world, func(ctx context.Context) error {
			stackId, err := world.stack("k")
			if err != nil {
				return err
			}
			err = world.world.Call(sidecar.DaemonMethodCloudShare, &sidecar.DaemonCloudStackParams{StackId: stackId}, nil)
			if err == nil || !strings.Contains(err.Error(), sidecar.CloudCodeNotShared) {
				return fmt.Errorf("cloud.share: %v", err)
			}
			return nil
		}),
		// console: the person removes the device's access, then signs in again
		fsCloudDo("person", world, func(ctx context.Context) error {
			stackId, err := world.stack("k")
			if err != nil {
				return err
			}
			world.world.RevokeInConsole(cloud)
			stack := &sidecar.DaemonCloudStackParams{StackId: stackId}
			err = world.world.Call(sidecar.DaemonMethodCloudStatus, stack, nil)
			if err == nil || !strings.Contains(err.Error(), sidecar.CloudCodeAccessRemoved) {
				return fmt.Errorf("a call after the console's removal: %v", err)
			}
			if err := world.world.SignIn(cloud, stackId); err != nil {
				return err
			}
			status := &sidecar.CloudStackStatus{}
			if err := world.world.Call(sidecar.DaemonMethodCloudStatus, stack, status); err != nil || status.Vm == nil || status.Vm.State != sidecartest.FakeCloudRunning {
				return fmt.Errorf("a call after signing in again: %+v, %v", status, err)
			}
			return nil
		}),
		// keychain: the credential is the device's keychain's alone
		fsCloudDo("person", world, func(ctx context.Context) error {
			stackId, err := world.stack("k")
			if err != nil {
				return err
			}
			kept, err := world.world.Credentials().Get(stackId)
			if err != nil || kept == nil || len(kept.Identifiers) == 0 {
				return fmt.Errorf("the device's keychain keeps no credential for k: %v", err)
			}
			for _, record := range world.world.Stacks().Written() {
				encoded, err := json.Marshal(record)
				if err != nil {
					return err
				}
				for _, secret := range world.world.CredentialSecrets() {
					if bytes.Contains(encoded, secret) {
						return fmt.Errorf("stack %s's record holds a credential identifier", record.StackId)
					}
				}
			}
			return nil
		}),
	}
	return fsCloudSchedule("FS-144", world, steps...)
}
