//go:build !sidecar_http && !ios_extension && !js

// AN-9 preview admission and disclosure against an in-memory mailbox and the real ACL engine.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Binds an in-memory client. Opening the EvsClient is unnecessary for a preview.
func testMailBookPasswordClient(t *testing.T, fixture *aclTestFixture, device Id, engineDevice Id, clock Clock) (*MailClient, *MailBinding) {
	t.Helper()
	engine := NewAclEngine(engineDevice, nil, nil, nil)
	if err := engine.Install(fixture.state(t), nil); err != nil {
		t.Fatal(err)
	}
	client, err := NewMailClient(&MailClientArgs{
		NetworkId: NewId(), SidecarId: device, Store: newTestMemoryStore(), Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	binding := &MailBinding{Engine: engine, Evs: &EvsClient{}}
	client.Bind(binding)
	return client, binding
}

// Attach the current component identity and verified policy without a running network.
func testMailBookPasswordHost(client *MailClient, binding *MailBinding) *SidecarConfigFollower {
	client.sidecar = &Sidecar{identity: &SidecarIdentity{
		NetworkId: client.networkId, SidecarId: client.sidecarId, ClientId: NewId(), Generation: 1,
	}}
	follower := &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: binding.Engine}
	client.sidecar.configFollower.Store(follower)
	return follower
}

// Exercise the actual draw and the policy error without reading any vault entry.
func TestMailBookPasswordForConsentedOwner(t *testing.T) {
	fixture := newAclTestFixture()
	member, device := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	fixture.repo(protocol.RepoKind_REPO_KIND_MAILBOX, member)
	client, binding := testMailBookPasswordClient(t, fixture, device, device, nil)
	testMailBookPasswordHost(client, binding)
	password, err := client.GenerateBookPassword(t.Context(), 20, []string{"digits"})
	if err != nil || len(password) != 20 {
		t.Fatal("consented owner did not receive the requested preview")
	}
	if password, err := client.GenerateBookPassword(t.Context(), 3, []string{"digits"}); !errors.Is(err, ErrMailClientInvalid) || password != "" {
		t.Fatal("invalid policy did not give a password-free refusal")
	}
	if client.repos != nil || len(client.vaults) != 0 {
		t.Fatal("preview opened mail storage")
	}
}

// No draw begins for an unconsented or expired device, a stale client, or another member's mailbox.
func TestMailBookPasswordRefusesBeforeDraw(t *testing.T) {
	for _, test := range []struct {
		name string
		want error
	}{
		{name: "unconsented", want: ErrMailVaultNotConsented},
		{name: "expired", want: ErrMailVaultNotConsented},
		{name: "missing mailbox", want: ErrMailNoMailbox},
		{name: "other mailbox", want: ErrMailNoMailbox},
		{name: "wrong engine", want: ErrMailUnbound},
		{name: "wrong network", want: ErrMailUnbound},
		{name: "no standing", want: ErrMailUnbound},
		{name: "closed", want: ErrMailUnbound},
		{name: "canceled", want: context.Canceled},
	} {
		password, err := testMailBookPasswordBeforeDraw(t, test.name)
		if password != "" || !errors.Is(err, test.want) {
			t.Errorf("%s: expected a password-free %v refusal, got error %v", test.name, test.want, err)
		}
	}
}

// Sets up the named case of TestMailBookPasswordRefusesBeforeDraw and asks for a preview whose draw must not run.
func testMailBookPasswordBeforeDraw(t *testing.T, name string) (string, error) {
	fixture := newAclTestFixture()
	member, device := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	clock := newTestConfigClock()
	if name == "unconsented" {
		device = fixture.device(member)
	}
	if name == "expired" {
		fixture.admission(device).Row.NotAfter = clock.Now().UnixMilli()
	}
	owner, engineDevice := member, device
	if name == "other mailbox" {
		owner = fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	}
	if name == "wrong engine" {
		engineDevice = NewId()
	}
	if name != "missing mailbox" {
		fixture.repo(protocol.RepoKind_REPO_KIND_MAILBOX, owner)
	}
	client, binding := testMailBookPasswordClient(t, fixture, device, engineDevice, clock)
	if name == "wrong network" {
		testMailBookPasswordHost(client, binding)
		client.sidecar.identity.NetworkId = NewId()
	}
	if name == "no standing" {
		testMailBookPasswordHost(client, binding).state.Set(SidecarConfigFollowerRefused)
	}
	if name == "closed" {
		client.Close()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if name == "canceled" {
		cancel()
	}
	return client.withBookPasswordOwner(ctx, func() (string, error) {
		t.Fatalf("%s: unexpected draw", name)
		return "", nil
	})
}

// A successful draw cannot cross a change in ownership, generation, admission time or caller lifetime.
func TestMailBookPasswordWithholdsStaleDraw(t *testing.T) {
	for _, test := range []struct {
		name string
		want error
	}{
		{name: "rebind same engine", want: ErrMailUnbound},
		{name: "replace state same pin", want: ErrMailUnbound},
		{name: "withdraw follower", want: ErrMailUnbound},
		{name: "replace follower", want: ErrMailUnbound},
		{name: "new generation", want: ErrMailUnbound},
		{name: "close", want: ErrMailUnbound},
		{name: "expire", want: ErrMailVaultNotConsented},
		{name: "cancel", want: context.Canceled},
	} {
		drawn, password, err := testMailBookPasswordStaleDraw(t, test.name)
		if !drawn || password != "" || !errors.Is(err, test.want) {
			t.Errorf("%s: expected a withheld draw with %v, got error %v", test.name, test.want, err)
		}
	}
}

// Sets up the named case of TestMailBookPasswordWithholdsStaleDraw, whose change lands during the draw.
func testMailBookPasswordStaleDraw(t *testing.T, name string) (bool, string, error) {
	clock := newTestConfigClock()
	fixture := newAclTestFixture()
	member, device := fixture.memberWithDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	fixture.admission(device).Row.NotAfter = clock.Now().Add(time.Second).UnixMilli()
	fixture.repo(protocol.RepoKind_REPO_KIND_MAILBOX, member)
	client, binding := testMailBookPasswordClient(t, fixture, device, device, clock)
	follower := testMailBookPasswordHost(client, binding)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	drawn := false
	password, err := client.withBookPasswordOwner(ctx, func() (string, error) {
		drawn = true
		switch name {
		case "rebind same engine":
			client.Bind(binding)
		case "replace state same pin":
			if err := binding.Engine.Install(fixture.state(t), nil); err != nil {
				t.Fatal(err)
			}
		case "withdraw follower":
			follower.state.Set(SidecarConfigFollowerRefused)
		case "replace follower":
			client.sidecar.configFollower.Store(&SidecarConfigFollower{
				state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: binding.Engine,
			})
		case "new generation":
			client.sidecar.identity.Generation += 1
		case "close":
			client.Close()
		case "expire":
			clock.Advance(time.Second)
		case "cancel":
			cancel()
		}
		return "synthetic preview", nil
	})
	return drawn, password, err
}
