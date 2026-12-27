//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The deletion of everything that an AWS stack made, against the stand-in that answers as AWS's documents say
// (sidecartest/cloud_fake_aws_erase.go).

package sidecar_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

type cloudAwsEraseWorld struct {
	clock  *cloudAwsTestClock
	aws    *sidecartest.FakeAws
	device *cloudAwsTestDevice
	eraser sidecar.CloudStackEraser
	stack  *sidecar.CloudStackResources
}

func newCloudAwsEraseWorld(t *testing.T) *cloudAwsEraseWorld {
	t.Helper()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	stack := device.createStack(t, aws, "ur-authkey-synthetic-erase")
	return &cloudAwsEraseWorld{clock: clock, aws: aws, device: device, eraser: device.adapter.(sidecar.CloudStackEraser), stack: stack}
}

// Instance, disk, address, network, group, launch template, profile, trust anchors, stack and role: nothing is left, also
// where AWS takes its time and refuses a part once.
func TestCloudAwsEraseLeavesNothing(t *testing.T) {
	for name, change := range map[string]func(world *cloudAwsEraseWorld){
		"at once":          func(world *cloudAwsEraseWorld) {},
		"slowly":           func(world *cloudAwsEraseWorld) { world.aws.SlowDeletes(3) },
		"a network in use": func(world *cloudAwsEraseWorld) { world.aws.FailStackPart("Network", 2) },
		"a gone machine refused": func(world *cloudAwsEraseWorld) {
			world.aws.FailStackPart("Vm", 9)
			world.aws.FailStackPart("DataAttachment", 9)
		},
		"deleted twice by halves": func(world *cloudAwsEraseWorld) { _ = world.eraser.ErasePaid(t.Context(), world.stack) },
	} {
		world := newCloudAwsEraseWorld(t)
		change(world)
		if err := world.eraser.ErasePaid(t.Context(), world.stack); err != nil {
			t.Fatalf("%s: what costs money: %v", name, err)
		}
		if standing := world.aws.Standing(world.stack.StackId); slices.Contains(standing, "Data") || slices.ContainsFunc(standing, func(id string) bool { return strings.HasPrefix(id, "i-") }) {
			t.Fatalf("%s: still billed: %v", name, standing)
		}
		left, err := world.eraser.EraseRest(t.Context(), world.stack, nil)
		if standing := world.aws.Standing(world.stack.StackId); err != nil || len(left) != 0 || len(standing) != 0 {
			t.Errorf("%s: %v, told %+v, standing %v", name, err, left, standing)
		}
	}
}

// AWS may not let the role delete itself once its policy is gone. Then an empty role is left, and it is told with its
// page. A part that AWS never deletes is told by its kind and id, and the next run goes on.
func TestCloudAwsEraseTellsWhatIsLeft(t *testing.T) {
	world := newCloudAwsEraseWorld(t)
	world.aws.RefuseRoleDelete()
	if err := world.eraser.ErasePaid(t.Context(), world.stack); err != nil {
		t.Fatal(err)
	}
	left, err := world.eraser.EraseRest(t.Context(), world.stack, nil)
	if standing := world.aws.Standing(world.stack.StackId); err != nil || !slices.Equal(standing, []string{"Role"}) {
		t.Fatalf("with the role refused: %v, standing %v", err, standing)
	}
	if len(left) != 1 || left[0].Kind != sidecar.CloudPartAccess || left[0].State != sidecar.CloudPartThere || left[0].Costs || !strings.HasSuffix(left[0].Url, left[0].Name) {
		t.Fatalf("told: %+v", left)
	}

	world = newCloudAwsEraseWorld(t)
	world.aws.FailStackPart("Subnet", 3)
	if err := world.eraser.ErasePaid(t.Context(), world.stack); err != nil {
		t.Fatal(err)
	}
	if _, err := world.eraser.EraseRest(t.Context(), world.stack, nil); sidecar.CloudErrorCode(err) != sidecar.CloudCodeLeft || !strings.Contains(err.Error(), "EC2::Subnet subnet-1") {
		t.Fatalf("a subnet that stays: %v", err)
	}
	// the stack took this device's way in along, so nobody here can look: that is said, and nothing of it costs money
	left, err = world.eraser.EraseRest(t.Context(), world.stack, nil)
	if err != nil || len(left) != 2 || slices.ContainsFunc(left, func(part sidecar.CloudStackPart) bool { return part.Costs || part.State != sidecar.CloudPartMaybe }) {
		t.Fatalf("a second run: %v, told %+v", err, left)
	}
}

// What the person made themselves isn't deleted, not even where it carries the stack's tag.
func TestCloudAwsEraseSparesThePersonsCopy(t *testing.T) {
	world := newCloudAwsEraseWorld(t)
	copied := world.aws.CopyVolumeInConsole(world.stack.StackId)
	if err := world.device.adapter.Delete(t.Context(), world.stack); err != nil {
		t.Fatal(err)
	}
	if standing := world.aws.Standing(world.stack.StackId); !slices.Equal(standing, []string{copied}) {
		t.Fatalf("standing: %v", standing)
	}
}

// Without a session nothing is called deleted: a person who deleted the stack in the console, whose data disk AWS keeps,
// must hear that this device can't look.
func TestCloudAwsErasePaidNeedsALook(t *testing.T) {
	world := newCloudAwsEraseWorld(t)
	world.aws.DeleteStackInConsole(world.stack.StackId)
	world.clock.now = world.clock.now.Add(16 * time.Minute)
	if err := world.eraser.ErasePaid(t.Context(), world.stack); sidecar.CloudErrorCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("with no way in: %v", err)
	}
	if standing := world.aws.Standing(world.stack.StackId); !slices.Contains(standing, "Data") {
		t.Fatalf("the stand-in lost the disk that AWS keeps: %v", standing)
	}
}
