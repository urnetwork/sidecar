//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A lapsed invite on AWS (DESIGN-COMPUTE.md §11.7; FS-143, ENC-5): the device stops the VM, writes the new invite in its
// user data and starts it, under the stack's own role alone.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The actions of calls that change a VM, in order.
func cloudAwsTestVmActs(calls []*sidecartest.FakeAwsCall) []string {
	acts := []string{}
	for _, call := range calls {
		switch call.Action {
		case "StopInstances", "ModifyInstanceAttribute", "StartInstances", "TerminateInstances":
			acts = append(acts, call.Action)
		}
	}
	return acts
}

// The image is slow to boot and its first invite lapses: cloud.create mints one more, stops the VM, waits until EC2 says
// stopped, writes the invite over the user data and starts the VM, which enrolls with it. The person is asked for
// nothing, no stack is made or updated, and no reply names an invite.
func TestCloudAwsLapsedInviteIsReplacedWhileStopped(t *testing.T) {
	var world *sidecar.CloudAwsDaemonWorldForTest
	aws := sidecartest.NewFakeAws(func() time.Time { return world.Now() }, cloudAwsTestTemplateUrl)
	world = sidecar.NewCloudAwsDaemonWorldForTest(t, aws.EndpointUrls(), aws.Transport(), cloudAwsTestTemplateUrl)
	aws.SetStopReads(2)
	params := sidecar.CloudCreateParams{Plan: sidecar.CloudPlanArgs{Cloud: sidecar.CloudAws, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-east-2"}}
	created := &sidecar.CloudCreateResult{}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, &sidecar.DaemonCloudCreateParams{CloudCreateParams: params}, true, created); err != nil {
		t.Fatal(err)
	}
	returnLink, err := aws.ApproveQuickCreate(created.SignIn.Url)
	if err != nil {
		t.Fatal(err)
	}
	stackId := created.Record.StackId
	lapsed, _ := aws.UserData(stackId)
	end := &sidecar.DaemonCloudSignInEndParams{SignInId: created.SignIn.SignInId, Answer: returnLink}
	if err := world.Call(t, sidecar.DaemonMethodCloudSignInEnd, end, false, nil); err != nil {
		t.Fatal(err)
	}
	// the image boots with whatever invite it is given, and only an unlapsed one enrolls it
	vmId, safety := world.Vm()
	aws.OnVmStart(func(userData string) []byte {
		if userData == lapsed || !strings.HasPrefix(userData, "ur-authkey-") {
			return nil
		}
		return fmt.Appendf(nil, "ur-cloud-v1 boot sidecar_id=%x safety=%s\n", vmId[:], safety)
	})

	world.Advance(16 * time.Minute)
	resumed := &sidecar.CloudCreateResult{}
	resume := &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{StackId: &stackId}}
	if err := world.Call(t, sidecar.DaemonMethodCloudCreate, resume, true, resumed); err != nil {
		t.Fatalf("the create after the lapse: %v", err)
	}
	if resumed.Pending != "admission" || resumed.Record.SidecarId == nil || *resumed.Record.SidecarId != vmId || world.MintCount() != 2 {
		t.Fatalf("the VM did not enroll with the new invite: %+v, %d minted", resumed, world.MintCount())
	}
	if acts := cloudAwsTestVmActs(aws.Calls()); !slices.Equal(acts, []string{"StopInstances", "ModifyInstanceAttribute", "StartInstances"}) {
		t.Fatalf("the acts on the VM: %q", acts)
	}
	for _, call := range aws.Calls() {
		if call.Refused != "" || call.StackId != stackId {
			t.Errorf("a call refused or of another stack: %+v", call)
		}
	}
	if state, _, _, _ := aws.Vm(stackId); state != "running" {
		t.Fatalf("the VM is %s", state)
	}
	if encoded, err := json.Marshal(resumed); err != nil || strings.Contains(string(encoded), "ur-authkey-") {
		t.Fatalf("the reply names an invite: %v", err)
	}
}

// An enclave's B and nonce stay what its evidence is checked against: the replacement changes the invite's line alone. A
// write cut off while the VM stops is finished by the next one; a VM that does not stop keeps its user data; an invite
// of more than one line, and a role without the statement, are refused before AWS is asked.
func TestCloudAwsReplaceInviteChangesTheInviteAlone(t *testing.T) {
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	replacer := device.adapter.(sidecar.CloudInviteReplacer)
	bootstrap, nonce := []byte("a synthetic bootstrap B\xff"), []byte("a synthetic 32-byte nonce for it")
	resources := device.createStackOf(t, aws, sidecar.CloudKindAgentsEnclave, "ur-authkey-synthetic-lapsed", bootstrap, nonce)
	want := func(invite string) string {
		return "ur-bootstrap=" + base64.RawURLEncoding.EncodeToString(bootstrap) + "\nur-nonce=" + base64.RawURLEncoding.EncodeToString(nonce) +
			"\nur-invite=" + invite + "\n"
	}

	before := len(aws.Calls())
	if err := replacer.ReplaceInvite(t.Context(), resources, "ur-authkey-one\nur-bootstrap=another"); sidecar.CloudErrorCode(err) != sidecar.CloudCodeInvalid || len(aws.Calls()) != before {
		t.Fatalf("an invite of two lines: %v", err)
	}

	// EC2 never says stopped within the wait
	aws.SetStopReads(1024 * 1024)
	if err := replacer.ReplaceInvite(t.Context(), resources, "ur-authkey-synthetic-second"); sidecar.CloudErrorCode(err) != sidecar.CloudCodeConflict {
		t.Fatalf("a VM that does not stop: %v", err)
	}
	if userData, _ := aws.UserData(resources.StackId); userData != want("ur-authkey-synthetic-lapsed") {
		t.Fatalf("the user data of a VM that did not stop: %q", userData)
	}
	// the app closes while the VM stops
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := replacer.ReplaceInvite(ctx, resources, "ur-authkey-synthetic-second"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled replacement: %v", err)
	}

	other := newCloudAwsTestDevice(t, aws, clock, true)
	aws.SetStopReads(3)
	fresh := other.createStackOf(t, aws, sidecar.CloudKindIndexerEnclave, "ur-authkey-synthetic-lapsed", bootstrap, nonce)
	if err := other.adapter.(sidecar.CloudInviteReplacer).ReplaceInvite(t.Context(), fresh, "ur-authkey-synthetic-second"); err != nil {
		t.Fatal(err)
	}
	if userData, _ := aws.UserData(fresh.StackId); userData != want("ur-authkey-synthetic-second") {
		t.Fatalf("the user data after the replacement: %q", userData)
	}
	if state, _, _, _ := aws.Vm(fresh.StackId); state != "running" {
		t.Fatalf("the VM after the replacement is %s", state)
	}

	plain := newCloudAwsTestDevice(t, aws, clock, false)
	unconditioned := plain.createStack(t, aws, "ur-authkey-synthetic-plain")
	before = len(aws.Calls())
	if err := plain.adapter.(sidecar.CloudInviteReplacer).ReplaceInvite(t.Context(), unconditioned, "ur-authkey-synthetic-second"); sidecar.CloudErrorCode(err) != sidecar.CloudCodeEnroll || len(aws.Calls()) != before {
		t.Fatalf("a replacement under the unconditioned role: %v", err)
	}
}

// A restarted enclave's VM stops, takes the next incarnation's B, nonce and invite together, and starts; a VM that is no
// enclave's, or boot values with one missing, change nothing (DESIGN-COMPUTE.md §11.7's fresh boot; ENC-6).
func TestCloudAwsRestartGivesTheVmItsNextBootValues(t *testing.T) {
	clock := &cloudAwsTestClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	aws := sidecartest.NewFakeAws(clock.Now, cloudAwsTestTemplateUrl)
	aws.SetStopReads(2)
	device := newCloudAwsTestDevice(t, aws, clock, true)
	restarter := device.adapter.(sidecar.CloudVmRestarter)
	resources := device.createStackOf(t, aws, sidecar.CloudKindAgentsEnclave, "ur-authkey-synthetic-first", []byte("the first B"), bytes.Repeat([]byte{0x5a}, 32))
	boot := &sidecar.CloudVmBoot{Bootstrap: []byte("the second B\xff"), Nonce: bytes.Repeat([]byte{0xa5}, 32), Invite: "ur-authkey-synthetic-second"}
	before := len(aws.Calls())
	if err := restarter.RestartVm(t.Context(), resources, boot); err != nil {
		t.Fatal(err)
	}
	want := "ur-bootstrap=" + base64.RawURLEncoding.EncodeToString(boot.Bootstrap) + "\nur-nonce=" + base64.RawURLEncoding.EncodeToString(boot.Nonce) +
		"\nur-invite=" + boot.Invite + "\n"
	if userData, _ := aws.UserData(resources.StackId); userData != want {
		t.Fatalf("the user data after the restart: %q", userData)
	}
	if acts := cloudAwsTestVmActs(aws.Calls()[before:]); !slices.Equal(acts, []string{"StopInstances", "ModifyInstanceAttribute", "StartInstances"}) {
		t.Fatalf("the acts on the VM: %q", acts)
	}
	if state, _, _, _ := aws.Vm(resources.StackId); state != "running" {
		t.Fatalf("the VM after the restart is %s", state)
	}

	before = len(aws.Calls())
	if err := restarter.RestartVm(t.Context(), resources, &sidecar.CloudVmBoot{Bootstrap: boot.Bootstrap, Invite: boot.Invite}); sidecar.CloudErrorCode(err) != sidecar.CloudCodeInvalid || len(aws.Calls()) != before {
		t.Fatalf("a restart with no nonce: %v", err)
	}
	plain := newCloudAwsTestDevice(t, aws, clock, true)
	indexer := plain.createStack(t, aws, "ur-authkey-synthetic-plain")
	if err := plain.adapter.(sidecar.CloudVmRestarter).RestartVm(t.Context(), indexer, boot); sidecar.CloudErrorCode(err) != sidecar.CloudCodeInvalid {
		t.Fatalf("a plain indexer took an enclave's boot values: %v", err)
	}
	if userData, _ := aws.UserData(indexer.StackId); userData != "ur-authkey-synthetic-plain" {
		t.Fatalf("the plain indexer's user data: %q", userData)
	}
}
