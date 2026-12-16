//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FI-35's binding over the cloud world (fi35_world.go) fails each clause it holds: each test breaks one on a world
// whose wizard made a stack the binding passes, and expects FI-35's failure naming it.

package fault

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A schedule that signs in and creates stack k on GCP to its admission card, then runs breaks, checked by FI-35 alone.
func fi35WorldSchedule(world *fsCloudWorld, breaks ...*Step) *Schedule {
	steps := []*Step{
		fsCloudSetup(world, func() error {
			return world.world.SignIn(sidecar.CloudGcp, sidecar.Id{})
		}),
		fsCloudCreateTo(world, sidecar.CloudGcp, "k", "admission"),
	}
	closeWorld := &Step{Actor: "setup", Action: func(ctx context.Context, net *Net) error {
		world.world.Close()
		return nil
	}}
	return &Schedule{Id: "fi35-world", Steps: append(append(steps, breaks...), closeWorld), Check: []Invariant{FI(35)}, Tiers: []Tier{TierT2, TierT3}}
}

// Runs schedule and expects FI-35 to fail with want.
func fi35WorldFails(t *testing.T, schedule *Schedule, want string) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	result := Run(t.Context(), schedule, net)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "FI-35") || !strings.Contains(result.Err.Error(), want) {
		t.Fatalf("want FI-35's %q: %v", want, result.Err)
	}
}

// The world the breaks run on passes.
func TestFi35WorldPassesTheWizardsStack(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	if result := Run(t.Context(), fi35WorldSchedule(newFsCloudWorld()), net); result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// A call the cloud answered under a credential no sign-in bound to its stack.
func TestFi35WorldRefusesACallOutsideTheKeptGrant(t *testing.T) {
	world := newFsCloudWorld()
	fi35WorldFails(t, fi35WorldSchedule(world, fsCloudDo("device", world, func(ctx context.Context) error {
		keptId, err := world.stack("k")
		if err != nil {
			return err
		}
		account := world.world.Settings().Accounts[sidecar.CloudGcp]
		byHand, err := world.world.ConsoleCreate(ctx, sidecar.CloudGcp, account)
		if err != nil {
			return err
		}
		if _, err := world.world.PresentCredential(keptId, byHand, account); err != nil {
			return err
		}
		// an IAM that grants the account the person's own VM too
		world.world.Cloud(sidecar.CloudGcp).Grant(&sidecartest.FakeCloudGrant{Account: account, StackIds: []sidecar.Id{keptId, byHand}})
		_, err = world.world.Adapter(sidecar.CloudGcp).Status(ctx, &sidecar.CloudStackResources{StackId: byHand, Cloud: sidecar.CloudGcp, Account: account})
		return err
	})), "under a credential not bound to it")
}

// A stack the device made under a credential no sign-in of the person's bound.
func TestFi35WorldRefusesAStackNoSignInBound(t *testing.T) {
	world := newFsCloudWorld()
	fi35WorldFails(t, fi35WorldSchedule(world, fsCloudDo("device", world, func(ctx context.Context) error {
		account := world.world.Settings().Accounts[sidecar.CloudGcp]
		stackId := sidecar.NewId()
		if err := world.world.Credentials().Put(&sidecar.CloudCredential{Cloud: sidecar.CloudGcp, StackId: stackId, Account: account}); err != nil {
			return err
		}
		world.world.SetAutoBoot(false)
		world.world.Cloud(sidecar.CloudGcp).Grant(&sidecartest.FakeCloudGrant{Account: account, StackIds: []sidecar.Id{stackId}})
		plan := &sidecar.CloudPlan{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-central1", MachineType: "fake-cpu-2", DataDiskGiB: 10}
		_, err := world.world.Adapter(sidecar.CloudGcp).CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: stackId, Plan: plan})
		return err
	})), "which no sign-in of the person's bound a credential to")
}

// A credential identifier in a VM's startup metadata, found at the end.
func TestFi35WorldRefusesACredentialInStartupMetadata(t *testing.T) {
	world := newFsCloudWorld()
	fi35WorldFails(t, fi35WorldSchedule(world, fsCloudDo("device", world, func(ctx context.Context) error {
		resources, err := fsCloudResources(world, "k")
		if err != nil {
			return err
		}
		secrets := world.world.CredentialSecrets()
		return world.world.Adapter(sidecar.CloudGcp).ReplaceInvite(ctx, resources, "ur-authkey-x-y#"+string(secrets[0]))
	})), "a cloud credential is in a VM's startup metadata")
}

// A credential identifier in a log line the Net captured (CC4), found by §22.7's scan at the end.
func TestFi35WorldRefusesACredentialInACapture(t *testing.T) {
	world := newFsCloudWorld()
	fi35WorldFails(t, fi35WorldSchedule(world, &Step{Actor: "device", Action: func(ctx context.Context, net *Net) error {
		secrets := world.world.CredentialSecrets()
		net.Capture().Add(sidecartest.PrivacyClassLog, "a careless log line", append([]byte("kept credential: "), secrets[1]...))
		return nil
	}}), "§22.7's scan found a cloud credential in CC4/log")
}

// A schedule naming FI(35) with no cloud world fails at its end.
func TestFi35WorldFailsClosedWithNoWorld(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	result := Run(t.Context(), &Schedule{Id: "fi35-no-world", Steps: []*Step{{Actor: "a", Action: func(context.Context, *Net) error {
		return nil
	}}}, Check: []Invariant{FI(35)}}, net)
	if result.Err == nil || !strings.Contains(result.Err.Error(), "no cloud world") {
		t.Fatalf("FI-35 with no world: %v", result.Err)
	}
}
