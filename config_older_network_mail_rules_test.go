//go:build !sidecar_http && !js

// Mail's default rules on a network an earlier release made (acl_mail_rules.go; config_older_network_test.go's
// recording): its log goes on under this build, with every rule as it was and mail's off, until an Owner turns them on.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The rules and requests of client's state at api's tip, which it stands at with no stop, on features.
func (self *testWriterWorld) standingAcl(client *sidecar.ConfigClient, features sidecar.AuthFeature) *protocol.AclRows {
	self.t.Helper()
	state := self.caughtUp(client)
	if fork := client.Fork(); fork != nil || state.AuthFeatures() != features {
		self.t.Fatalf("at %d on %s: %v", state.Pin().GetVersion(), state.AuthFeatures(), fork)
	}
	rows := &protocol.AclRows{}
	if err := proto.Unmarshal(state.Rows().GetAcl(), rows); err != nil {
		self.t.Fatal(err)
	}
	return rows
}

// Whether before's rules and requests stand in after unchanged, and how many after has beside them.
func testOlderNetworkRulesKept(before *protocol.AclRows, after *protocol.AclRows) (bool, int, int) {
	kept := !slices.ContainsFunc(before.GetRules(), func(rule *protocol.AclRule) bool {
		return !slices.ContainsFunc(after.GetRules(), func(other *protocol.AclRule) bool { return proto.Equal(rule, other) })
	}) && !slices.ContainsFunc(before.GetRequests(), func(rule *protocol.AclRequestRule) bool {
		return !slices.ContainsFunc(after.GetRequests(), func(other *protocol.AclRequestRule) bool { return proto.Equal(rule, other) })
	})
	return kept, len(after.GetRules()) - len(before.GetRules()), len(after.GetRequests()) - len(before.GetRequests())
}

func TestConfigOlderNetworkGoesOnAndItsOwnerTurnsMailRulesOn(t *testing.T) {
	world, recorded := newTestOlderNetwork(t)
	services, older := sidecar.AuthFeaturesImplemented(), sidecar.AuthFeature(recorded.AuthFeatures)
	if older == 0 || older&sidecar.AuthFeatureMailRules != 0 {
		t.Fatalf("the recorded network is on %s", older)
	}
	tip := func() uint64 {
		t.Helper()
		pin, err := world.api.Tip(world.ctx, world.networkId)
		if err != nil {
			t.Fatal(err)
		}
		return pin.GetVersion()
	}

	// a device of the older release, which reads on beside the updated ones. It is there first, and has read the log before
	// anything else runs: what a release implements is the build's own, which a log takes as it is made
	var upgradeLock sync.Mutex
	upgrades, alarms := []sidecar.SidecarEvent{}, 0
	olderLog := recorded.keptLog(t)
	var behind *sidecar.ConfigClient
	sidecar.WithoutAuthFeatureForTest(sidecar.AuthFeatureMailRules, func() {
		behind = world.storedClient(olderLog, func(event sidecar.SidecarEvent) {
			upgradeLock.Lock()
			defer upgradeLock.Unlock()
			switch event.Kind {
			case sidecar.SidecarEventUpgradeRequired:
				upgrades = append(upgrades, event)
			case sidecar.SidecarEventHeadAlarm:
				alarms += 1
			}
		})
		if pin := behind.Pin(); pin.GetVersion() != recorded.Version {
			t.Logf("a device starts at %d of its kept log, not %d, and reads the rest from api", pin.GetVersion(), recorded.Version)
		}
		world.caughtUp(behind)
	})
	t.Cleanup(behind.Close)

	// the Owner's device after its update, on the log it kept, and a device that reads the log from its start
	updated := world.storedClient(recorded.keptLog(t), nil)
	t.Cleanup(updated.Close)
	readers := map[string]*sidecar.ConfigClient{"the updated device": updated, "a new device": world.client(), "a device not updated": behind}
	first := &protocol.AclRows{}
	if err := proto.Unmarshal(recorded.AclRows, first); err != nil {
		t.Fatal(err)
	}
	for name, client := range readers {
		if rows := world.standingAcl(client, older); !proto.Equal(rows, first) {
			t.Fatalf("%s reads other rows than the release that wrote them", name)
		}
	}
	if slices.ContainsFunc(first.GetRules(), func(rule *protocol.AclRule) bool {
		return slices.ContainsFunc(rule.GetTargets(), func(target *protocol.AclTarget) bool { return target.GetMailSend() })
	}) {
		t.Fatal("the recorded network already has a rule for mail")
	}

	// the log goes on: a statement, then the updated device's base over it, which every one of them reads
	if _, err := world.admitMember("a later member"); err != nil {
		t.Fatal(err)
	}
	writerClock := sidecartest.NewFakeClock(world.clock.Now())
	writer := world.writer(world.owner, updated, nil, 0, writerClock)
	world.caughtUp(updated)
	if _, err := writer.PublishBase(world.ctx, true); err != nil {
		t.Fatal(err)
	}
	for name, client := range readers {
		if kept, rules, requests := testOlderNetworkRulesKept(first, world.standingAcl(client, older)); !kept || rules != 0 || requests != 0 {
			t.Fatalf("%s: the updated device's base keeps the rules %t, and adds %d and %d requests", name, kept, rules, requests)
		}
	}

	// a Member can't turn them on: their device says who can, and a changed app's head reaches no reader
	member := testOlderNetworkMember()
	memberClient := world.client()
	world.caughtUp(memberClient)
	memberWriter := world.writer(member, memberClient, nil, 0, writerClock)
	before := tip()
	required := &sidecar.AuthFeatureRequiredError{}
	if err := sidecar.TurnOnAuthFeatureForTest(world.ctx, memberWriter, sidecar.AuthFeatureMailRules, services); !errors.Is(err, sidecar.ErrServiceSettingsSigner) ||
		!errors.As(err, &required) || !slices.Equal(required.AdminMemberIds, []sidecar.Id{world.owner.memberId}) {
		t.Fatalf("a Member's device: %v", err)
	}
	if err := sidecar.FileAuthFeatureForTest(world.ctx, memberWriter, sidecar.AuthFeatureMailRules); err == nil || tip() != before {
		t.Fatalf("a Member's head at %d: %v", tip(), err)
	}
	// nor the Owner while the services lack it: the network would stop at them
	if err := sidecar.TurnOnAuthFeatureForTest(world.ctx, writer, sidecar.AuthFeatureMailRules, older); !errors.Is(err, sidecar.ErrAuthFeatureServicesLack) || tip() != before {
		t.Fatalf("the Owner's device at services that lack it: %v", err)
	}

	// the Owner turns them on, once: one base, every rule from before, and mail's beside them
	if err := sidecar.TurnOnAuthFeatureForTest(world.ctx, writer, sidecar.AuthFeatureMailRules, services); err != nil {
		t.Fatal(err)
	}
	turnedOn := tip()
	if turnedOn != before+1 {
		t.Fatalf("turning them on took the log from %d to %d", before, turnedOn)
	}
	delete(readers, "a device not updated")
	readers["the Member's device"] = memberClient
	for name, client := range readers {
		if kept, rules, requests := testOlderNetworkRulesKept(first, world.standingAcl(client, older|sidecar.AuthFeatureMailRules)); !kept || rules != 2 || requests != 1 {
			t.Fatalf("%s: on, the rules from before stand %t, beside %d and %d requests", name, kept, rules, requests)
		}
	}
	if err := sidecar.TurnOnAuthFeatureForTest(world.ctx, writer, sidecar.AuthFeatureMailRules, services); err != nil || tip() != turnedOn {
		t.Fatalf("a second press, at %d: %v", tip(), err)
	}

	// the device that was not updated holds there and asks for the update, with no alarm, and goes on after it
	ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if _, err := behind.WaitFor(ctx, turnedOn); !errors.Is(err, sidecar.ErrConfigUpgradeRequired) || errors.Is(err, sidecar.ErrConfigFork) {
		t.Fatalf("a device not updated: %v", err)
	}
	upgradeLock.Lock()
	if len(upgrades) != 1 || upgrades[0].AuthFeatures != sidecar.AuthFeatureMailRules || alarms != 0 {
		t.Errorf("a device not updated raised %+v and %d alarms", upgrades, alarms)
	}
	upgradeLock.Unlock()
	heldAt := behind.Pin()
	behind.Close()
	if heldAt.GetVersion() != before || bytes.Equal(heldAt.GetChain(), recorded.Chain) {
		t.Errorf("a device not updated held at %d, not %d", heldAt.GetVersion(), before)
	}
	afterUpdate := world.storedClient(olderLog, nil)
	t.Cleanup(afterUpdate.Close)
	if _, err := world.admitMember("one more"); err != nil {
		t.Fatal(err)
	}
	world.standingAcl(afterUpdate, older|sidecar.AuthFeatureMailRules)

	// a public name that stays until it's ended comes to it in the same way: one base, and one request beside the others
	world.caughtUp(updated)
	before = tip()
	if err := sidecar.TurnOnAuthFeatureForTest(world.ctx, memberWriter, sidecar.AuthFeaturePublishUntilEnded, services); !errors.Is(err, sidecar.ErrServiceSettingsSigner) || tip() != before {
		t.Fatalf("a Member's device: %v", err)
	}
	if err := sidecar.TurnOnAuthFeatureForTest(world.ctx, writer, sidecar.AuthFeaturePublishUntilEnded, services); err != nil || tip() != before+1 {
		t.Fatalf("at %d of %d: %v", tip(), before+1, err)
	}
	readers["the device that updated later"] = afterUpdate
	for name, client := range readers {
		rows := world.standingAcl(client, older|sidecar.AuthFeatureMailRules|sidecar.AuthFeaturePublishUntilEnded)
		if kept, rules, requests := testOlderNetworkRulesKept(first, rows); !kept || rules != 2 || requests != 2 {
			t.Fatalf("%s: the rules from before stand %t, beside %d and %d requests", name, kept, rules, requests)
		}
	}
}
