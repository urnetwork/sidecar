//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A Google Cloud making that was cut off after any of its acts (cloud_cut_off_test.go has the wizard's part): what it had
// made goes by name alone, on the device that began it and on any other that signs in to the stack's own project.

package sidecar_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Signs in on this device to look at and delete the stack that planned names, picking project, "" for none.
func (self *testCloudGcpAdapterDevice) signInPlanned(t *testing.T, planned *sidecar.CloudStackResources, project string) (*sidecar.CloudCredential, error) {
	t.Helper()
	start, err := self.adapter.BeginSignIn(t.Context(), &sidecar.CloudSignInBeginArgs{Cloud: sidecar.CloudGcp, StackId: planned.StackId})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.HoldCloudPlannedSignInForTest(start, planned, self.world.clock.Now().Add(10*time.Minute))
	redirect, err := self.world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": project})
	if err != nil {
		t.Fatal(err)
	}
	return self.adapter.EndSignIn(t.Context(), start, string(answer))
}

// Cut off after every count of changes a whole create needs, in a project where nothing was turned on before: the delete
// leaves nothing of it in the project, whether the setup that began it still lives or another device signs in for it.
func TestCloudGcpDeletesWhatACutOffMakingLeft(t *testing.T) {
	cuts := 0
	for changes := 0; ; changes += 1 {
		if 100 < changes {
			t.Fatal("no create is whole after 100 changes")
		}
		isWhole := false
		for _, elsewhere := range []bool{false, true} {
			world := newTestCloudGcpWorld(t)
			world.fake.NeedServices()
			device := world.adapterDevice(t, nil)
			device.signIn(t, sidecar.Id{})
			stackId := sidecar.NewId()
			args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
				Identity: device.identity(t, stackId)}
			calls := len(world.fake.Calls())
			planned, err := device.adapter.PlanStack(t.Context(), args)
			if err != nil || planned.Account != testCloudGcpProject || planned.Region != testCloudGcpRegion || len(world.fake.Calls()) != calls {
				t.Fatalf("the plan: %+v, %v", planned, err)
			}
			args.Planned = planned
			world.fake.CutOffAfter(changes)
			if _, err := device.adapter.CreateStack(t.Context(), args); err == nil {
				isWhole = true
				break
			}
			// while the project takes nothing, the delete fails, and what stands stays findable
			world.fake.CutOffAfter(0)
			if err := device.adapter.Delete(t.Context(), planned); err == nil {
				t.Fatalf("after %d changes: a delete that reached nothing went through", changes)
			}
			world.fake.CutOffAfter(-1)
			if elsewhere {
				device = world.adapterDevice(t, nil)
				if err := device.adapter.Delete(t.Context(), planned); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
					t.Fatalf("after %d changes: another device deleted with no sign-in: %v", changes, err)
				}
				if credential, err := device.signInPlanned(t, planned, ""); err != nil || credential.StackId != stackId || len(credential.Identifiers) != 0 {
					t.Fatalf("after %d changes: another device's sign-in: %+v, %v", changes, credential, err)
				}
			}
			if err := device.adapter.Delete(t.Context(), planned); err != nil {
				t.Fatalf("after %d changes, elsewhere %t: %v", changes, elsewhere, err)
			}
			if left := world.fake.Resources(); len(left) != 0 {
				t.Fatalf("after %d changes, elsewhere %t: left %q", changes, elsewhere, left)
			}
			if kept, err := device.credentials.Get(stackId); err != nil || kept != nil {
				t.Fatalf("after %d changes: a credential is kept: %+v, %v", changes, kept, err)
			}
		}
		if isWhole {
			break
		}
		cuts += 1
	}
	if cuts < 8 {
		t.Fatalf("a create was cut off at %d places only", cuts)
	}
}

// A sign-in to another project than the stack's, or by a Google account that can't reach it, says so: it isn't looked for
// where it isn't, nothing is asked of either project but the number of the stack's own, and nothing is kept.
func TestCloudGcpCutOffMakingIsLookedForInItsOwnProjectOnly(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	device.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
		Identity: device.identity(t, stackId)}
	planned, err := device.adapter.PlanStack(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	args.Planned = planned
	world.fake.CutOffAfter(6)
	if _, err := device.adapter.CreateStack(t.Context(), args); err == nil {
		t.Fatal("the making wasn't cut off")
	}
	world.fake.CutOffAfter(-1)
	left := world.fake.Resources()
	if len(left) == 0 {
		t.Fatal("the making left nothing to find")
	}

	other := world.adapterDevice(t, nil)
	_, err = other.signInPlanned(t, planned, "another-project")
	testCloudGcpRefusedWith(t, "another project picked", err, sidecar.CloudCodeOtherAccount)
	// the same stack as it would be there: names of its own, by the project
	unreached := *planned
	unreached.Account, unreached.Names = "another-project", map[string]string{}
	for role, name := range planned.Names {
		unreached.Names[role] = strings.ReplaceAll(name, testCloudGcpProject, "another-project")
	}
	mixed := *planned
	mixed.Account = "another-project"
	_, err = other.signInPlanned(t, &unreached, "")
	testCloudGcpRefusedWith(t, "an account that reaches no such project", err, sidecar.CloudCodeOtherAccount)
	testCloudGcpRefusedWith(t, "a delete after both", other.adapter.Delete(t.Context(), planned), sidecar.CloudCodeSignIn)

	// the device that began it holds a sign-in to its own project, and the record names another
	args.Planned = &unreached
	calls := len(world.fake.Calls())
	_, err = device.adapter.CreateStack(t.Context(), args)
	testCloudGcpRefusedWith(t, "a create in another project", err, sidecar.CloudCodeOtherAccount)
	if strings.Contains(err.Error(), "another-project") || strings.Contains(err.Error(), testCloudGcpProject) {
		t.Fatalf("the refusal names a project: %v", err)
	}
	testCloudGcpRefusedWith(t, "a delete in another project", device.adapter.Delete(t.Context(), &unreached), sidecar.CloudCodeSignIn)
	// a record whose names are of two projects is nobody's
	args.Planned = &mixed
	_, err = device.adapter.CreateStack(t.Context(), args)
	testCloudGcpRefusedWith(t, "a create under names of two projects", err, sidecar.CloudCodeInvalid)
	testCloudGcpRefusedWith(t, "a delete under names of two projects", device.adapter.Delete(t.Context(), &mixed), sidecar.CloudCodeInvalid)
	if len(world.fake.Calls()) != calls || !slices.Equal(world.fake.Resources(), left) {
		t.Fatalf("%d calls more, resources %q, before %q", len(world.fake.Calls())-calls, world.fake.Resources(), left)
	}
}

// A VM made just before the cut is taken up on the next run: its access is completed, and this device's credential kept.
func TestCloudGcpFinishesAVmWhoseMakingWasCutOff(t *testing.T) {
	for changes := 1; changes < 100; changes += 1 {
		world := newTestCloudGcpWorld(t)
		device := world.adapterDevice(t, nil)
		device.signIn(t, sidecar.Id{})
		stackId := sidecar.NewId()
		args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite,
			Identity: device.identity(t, stackId)}
		world.fake.CutOffAfter(changes)
		if _, err := device.adapter.CreateStack(t.Context(), args); err == nil {
			t.Fatal("no cut between the VM and the end of the making")
		}
		world.fake.CutOffAfter(-1)
		if !slices.ContainsFunc(world.fake.Resources(), func(resource string) bool { return strings.HasPrefix(resource, "instance:") }) {
			continue
		}
		found, err := device.adapter.FindStack(t.Context(), stackId)
		if err != nil || found == nil {
			t.Fatalf("after %d changes: %+v, %v", changes, found, err)
		}
		if status, err := device.adapter.Status(t.Context(), found); err != nil || status.State != "running" {
			t.Fatalf("after %d changes, under the kept credential: %+v, %v", changes, status, err)
		}
		if err := device.adapter.Stop(t.Context(), found); err != nil {
			t.Fatalf("after %d changes: %v", changes, err)
		}
		return
	}
	t.Fatal("no making came to its VM")
}
