//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// E sees and changes R's forwarding, whose sources are R's: what a code confirmed on E stands at R, and R's refusals reach
// E as its own errors. Nothing of it asks R's gate.
func TestMailRemoteAppsForwarding(t *testing.T) {
	ctx := t.Context()
	pair, receiver := newMailRemoteAppsTestPair(t, true)
	device := pair.paired.client
	created, err := device.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://shop.test"})
	if err != nil {
		t.Fatal(err)
	}
	actions := len(receiver.gate.actions)
	status, err := device.ForwardStatus(ctx)
	if err != nil || status.Address != "" || status.Code != nil ||
		!slices.ContainsFunc(status.Sources, func(source *MailForwardSource) bool { return source.Label == created.Label && !source.On }) {
		t.Fatalf("R's forwarding is %+v: %v", status, err)
	}
	if err := device.ChangeForward(ctx, []string{created.Label}, nil); !errors.Is(err, ErrMailForwardNone) {
		t.Fatalf("a change of nothing: %v", err)
	}
	confirm := &mailForwardAct{Kind: mailForwardActConfirm, Address: testMailForwardAddress, Burners: []string{created.Label}}
	for want, act := range map[error]*mailForwardAct{
		ErrMailForwardAddressRefused: {Kind: mailForwardActConfirm, Address: created.Address, Burners: []string{created.Label}},
		ErrMailForwardBurnerRefused:  {Kind: mailForwardActConfirm, Address: testMailForwardAddress, Burners: []string{"zebra-0001"}},
	} {
		if err := device.actForward(ctx, act); !errors.Is(err, want) {
			t.Errorf("%+v: %v", act, err)
		}
	}
	if err := device.actForward(ctx, confirm); err != nil {
		t.Fatal(err)
	}
	if forward, err := receiver.client.Forward(ctx); err != nil || forward.GetAddress() != testMailForwardAddress || !slices.Equal(forward.GetBurners(), []string{created.Label}) {
		t.Fatalf("R holds %+v: %v", forward, err)
	}
	if status, err := device.ForwardStatus(ctx); err != nil || status.Address != testMailForwardAddress {
		t.Fatalf("E sees %+v: %v", status, err)
	}
	if err := device.EndForward(ctx); err != nil {
		t.Fatal(err)
	}
	if forward, err := receiver.client.Forward(ctx); err != nil || forward != nil {
		t.Fatalf("ended, R holds %+v: %v", forward, err)
	}
	if len(receiver.gate.actions) != actions {
		t.Error("R's gate was asked")
	}
}

// A device that is not one of the owner's consented ones neither sees nor changes where their mail goes.
func TestMailRemoteForwardingIsTheOwnersDevices(t *testing.T) {
	pair, receiver := newMailRemoteAppsTestPair(t, false)
	device := pair.paired.client
	if status, err := device.ForwardStatus(t.Context()); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("it sees %+v: %v", status, err)
	}
	if err := device.EndForward(t.Context()); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Errorf("it ends it: %v", err)
	}
	if forward, err := receiver.client.Forward(t.Context()); err != nil || forward != nil {
		t.Errorf("R holds %+v: %v", forward, err)
	}
}
