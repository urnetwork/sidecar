//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// An AWS making of which this device never heard the end: the person made the stack in their console, or didn't. Only a
// device that AWS answers can tell, and only what it says takes the stack away.

package sidecar_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestCloudAwsDeletesAPlannedStackOnlyAfterALook(t *testing.T) {
	ctx := t.Context()
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	stackId := sidecar.NewId()
	identity, err := device.keyring.Identity(stackId, device.sidecarId, true)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := device.adapter.Plan(ctx, &sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	args := &sidecar.CloudCreateArgs{StackId: stackId, Plan: plan, Invite: "ur-authkey-synthetic-cut-off", Identity: identity}
	planned, err := device.adapter.PlanStack(ctx, args)
	if err != nil || planned.Cloud != sidecar.CloudAws || planned.Region != "eu-west-1" || planned.Account != "" || planned.Names["stack"] != "ur-"+stackId.String() {
		t.Fatalf("the plan: %+v, %v", planned, err)
	}
	creator := device.adapter.(sidecar.CloudConsoleCreator)
	start, err := creator.BeginConsoleCreate(ctx, args)
	if err != nil {
		t.Fatal(err)
	}

	// the link is with the person: nothing tells whether they used it, not even once it lapsed
	calls := len(aws.Calls())
	for _, wait := range []time.Duration{0, sidecar.DefaultCloudSettings().SignInLifetime} {
		clock.now = clock.now.Add(wait)
		if err := device.adapter.Delete(ctx, planned); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
			t.Fatalf("%s after the link: a delete with no answer from AWS: %v", wait, err)
		}
	}
	if len(aws.Calls()) != calls {
		t.Fatalf("%d calls with no session", len(aws.Calls())-calls)
	}

	// they did, and this device comes to hear of it: the delete finds what the plan couldn't name
	returnLink, err := aws.ApproveQuickCreate(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := creator.EndSignIn(ctx, start, returnLink)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.credentials.Put(credential); err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.Delete(ctx, planned); err != nil {
		t.Fatal(err)
	}
	if state, _, _, _ := aws.Vm(stackId); state != "terminated" || !aws.VolumeAndAnchorsGone(stackId) {
		t.Fatalf("the VM is %s, or its disk or anchors stay", state)
	}
}
