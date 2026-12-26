//go:build !ios_extension && !sidecar_http && !sidecar_page

// The end of a page's Google sign-in against FakeGcp, where one revocation ends every token of the account: it comes as
// soon as nothing needs the token, and never while a setup beside it still runs.

package sidecar_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func testCloudGcpAwaitRevocations(t *testing.T, fake *sidecartest.FakeGcp, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecar.ScaledForTest(10*time.Second))
	defer cancel()
	if err := fake.AwaitRevocations(ctx, count); err != nil {
		t.Fatal(err)
	}
}

// A page's device in a new world, signed in for a new stack.
func newTestCloudGcpPageDevice(t *testing.T) *testCloudGcpAdapterDevice {
	t.Helper()
	device := newTestCloudGcpWorld(t).adapterDeviceOf(t, nil, true)
	device.signIn(t, sidecar.Id{})
	return device
}

// Fails t unless Google ended the sign-ins' tokens count times, and the adapter holds none for a new stack any more.
func (self *testCloudGcpAdapterDevice) ended(t *testing.T, count int) {
	t.Helper()
	testCloudGcpAwaitRevocations(t, self.world.fake, count)
	_, err := self.adapter.FindStack(t.Context(), sidecar.NewId())
	testCloudGcpRefusedWith(t, "a look after the end", err, sidecar.CloudCodeSignIn)
}

func TestCloudGcpPageTokenEndsWithTheSetup(t *testing.T) {
	idle := sidecar.DefaultCloudGcpSettings().OauthBrowserTokenIdle
	list := func(t *testing.T, device *testCloudGcpAdapterDevice) *sidecar.CloudSignInStart {
		t.Helper()
		start := device.beginSignIn(t, sidecar.Id{})
		redirect, err := device.world.fake.Approve(start.Url)
		if err != nil {
			t.Fatal(err)
		}
		if projects, err := device.adapter.SignInProjects(t.Context(), start, redirect); err != nil || len(projects) != 1 {
			t.Fatalf("%d projects, %v", len(projects), err)
		}
		return start
	}
	for name, end := range map[string]func(t *testing.T, device *testCloudGcpAdapterDevice){
		"the stack is made": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.signIn(t, sidecar.Id{})
			stackId := sidecar.NewId()
			resources, err := device.adapter.CreateStack(t.Context(), &sidecar.CloudCreateArgs{
				StackId: stackId, Plan: device.plan(t, sidecar.CloudKindIndexer, "cpu-2"), Invite: testCloudGcpInvite, Identity: device.identity(t, stackId),
			})
			if err != nil {
				t.Fatal(err)
			}
			testCloudGcpAwaitRevocations(t, device.world.fake, 1)
			// this device's own credential isn't the sign-in's
			if status, err := device.adapter.Status(t.Context(), resources); err != nil || status.State != "running" {
				t.Fatalf("the VM after the sign-in's end: %+v, %v", status, err)
			}
		},
		"the setup is left": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.signIn(t, sidecar.Id{})
			device.adapter.LeaveSetup(sidecar.NewId())
		},
		"nothing is done with it": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.signIn(t, sidecar.Id{})
			device.world.clock.Advance(idle - time.Second)
			if device.world.fake.Revocations() != 0 {
				t.Fatal("it ended before its time")
			}
			device.world.clock.Advance(time.Second)
		},
		"no project is picked": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			device.adapter.LeaveSignIn(list(t, device))
		},
		"the picker lapses": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			list(t, device)
			device.world.clock.Advance(sidecar.DefaultOauthSettings().FlowLifetime)
		},
		"the sign-in's end is refused": func(t *testing.T, device *testCloudGcpAdapterDevice) {
			answer, err := json.Marshal(map[string]string{"project": "no-such-project"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := device.adapter.EndSignIn(t.Context(), list(t, device), string(answer)); err == nil {
				t.Fatal("a project that the account doesn't reach was taken")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			device := newTestCloudGcpWorld(t).adapterDeviceOf(t, nil, true)
			end(t, device)
			device.ended(t, 1)
		})
	}
}

// Google ends all of an account's tokens with the one, so a setup beside it is let finish first.
func TestCloudGcpPageTokenWaitsForTheSetupBesideIt(t *testing.T) {
	device := newTestCloudGcpPageDevice(t)
	fake := device.world.fake
	stackId, resources := device.createStack(t)
	// createStack signed in once more: the first sign-in's token waited for the second one's, whose making went through
	testCloudGcpAwaitRevocations(t, fake, 1)

	device.signIn(t, sidecar.Id{})
	other := device.beginSignIn(t, stackId)
	redirect, err := fake.Approve(other.Url)
	if err != nil {
		t.Fatal(err)
	}
	device.adapter.LeaveSetup(sidecar.Id{})
	answer, err := json.Marshal(map[string]string{"redirect_url": redirect, "project": testCloudGcpProject})
	if err != nil {
		t.Fatal(err)
	}
	// its token came from Google before the left one's end
	if _, err := device.adapter.EndSignIn(t.Context(), other, string(answer)); err != nil {
		t.Fatal(err)
	}
	if fake.Revocations() != 1 {
		t.Fatal("a token was ended beside a setup that still runs")
	}
	if err := device.adapter.Delete(t.Context(), resources); err != nil {
		t.Fatalf("the delete with the sign-in that stayed: %v", err)
	}
	device.ended(t, 2)
}

// An app's token was in no address, so its end in memory is enough, and the person's consent stays.
func TestCloudGcpAppTokenIsNotEndedAtGoogle(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	device.createStack(t)
	device.signIn(t, sidecar.Id{})
	device.adapter.LeaveSetup(sidecar.Id{})
	world.clock.Advance(sidecar.DefaultCloudGcpSettings().OauthBrowserTokenIdle)
	if _, err := device.adapter.FindStack(t.Context(), sidecar.NewId()); err != nil {
		t.Fatalf("an app's sign-in ended early: %v", err)
	}
	for _, call := range world.fake.Calls() {
		if call.Path == "/revoke" {
			t.Fatal("an app's sign-in was ended at Google")
		}
	}
}

// The key by which the page of the way back finds the sign-in that waits is the one that the clouds' answers carry.
func TestCloudSignInReturnKey(t *testing.T) {
	device := newTestCloudGcpWorld(t).adapterDeviceOf(t, nil, true)
	start := device.beginSignIn(t, sidecar.Id{})
	start.Cloud = sidecar.CloudGcp
	redirect, err := device.world.fake.Approve(start.Url)
	if err != nil {
		t.Fatal(err)
	}
	_, fragment, _ := strings.Cut(redirect, "#")
	values, err := url.ParseQuery(fragment)
	if err != nil || values.Get("state") == "" || start.ReturnKey() != values.Get("state") {
		t.Fatalf("google's way back: %q for %v, %v", start.ReturnKey(), values["state"], err)
	}
	stackId := sidecar.NewId()
	console := &sidecar.CloudSignInStart{Cloud: sidecar.CloudAws, Url: "https://console.example/"}
	if console.ReturnKey() != "" {
		t.Fatal("a sign-in for no stack has a key")
	}
	sidecar.HoldCloudSignInForTest(console, stackId, time.Now())
	if console.ReturnKey() != "ur-"+stackId.String() {
		t.Fatalf("AWS's way back: %q", console.ReturnKey())
	}
}
