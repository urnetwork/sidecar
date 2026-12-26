//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// A browser asks the person for their key before it saves the tls block, and the network goes on meanwhile: what is saved
// is what they confirmed. Where the head moved and the document, or the record, and whom its names stand for are as they
// were, it is saved on the head as it is then; where a name of the same document stands for somebody else, nothing is.

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The save of testTlsSaveEdit as this device plans it at each call.
func (self *testAclSaveWorld) planTlsSave() (*sidecar.ConfigWriter, *sidecar.TlsBlockSavePlan, *sidecar.ConfigHeadTip, error) {
	state := self.caughtUp(self.client)
	head, version, chain, err := self.heads.For(self.owner.sidecarId, self.owner.key).CurrentConfigHead(self.ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	plan, err := sidecar.PlanTlsBlockSave(self.ctx, &sidecar.TlsBlockSaveInput{Head: head, State: state, Edit: testTlsSaveEdit, Now: self.clock.Now()})
	return self.ownerWriter, plan, &sidecar.ConfigHeadTip{Head: head, Version: version, Chain: chain, SupportsExactHead: true}, err
}

// Saves source, whose addresses are members'.
func (self *testAclSaveWorld) saveNamed(source string, members sidecartest.AclSaveMembers) {
	self.t.Helper()
	head, _ := self.head()
	plan, err := sidecar.PlanAclSave(self.ctx, &sidecar.AclSaveInput{
		Policy: []byte(source), Head: head, State: self.caughtUp(self.client), Resolver: members, Now: self.clock.Now(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := sidecar.AclSave(self.ctx, self.ownerWriter, plan); err != nil {
		self.t.Fatal(err)
	}
}

// Another record of the network's is saved, and nothing of its access policy.
func (self *testAclSaveWorld) moveHead() {
	self.t.Helper()
	record := self.statement(self.owner, bridge.SignedType_SIGNED_VERSIONING_RULES, sidecar.ConfigPlatformVersioningRules())
	if _, err := self.ownerWriter.SaveHead(self.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadVersioningRulesPath, record)
	}); err != nil {
		self.t.Fatal(err)
	}
}

func TestTlsBlockSaveAskedWhileTheHeadMoves(t *testing.T) {
	for _, source := range []string{testAclSavePolicyB, ""} {
		world := newTestAclSaveWorld(t)
		path := sidecar.ConfigHeadTlsPath
		if source != "" {
			world.saveNamed(source, nil)
			path = sidecar.ConfigHeadPolicyPath
		}
		_, version := world.head()
		moved := version
		pin, asked, err := sidecar.TlsBlockSaveAskedForTest(t, world.planTlsSave, func() {
			world.moveHead()
			_, moved = world.head()
		})
		if err != nil || pin == nil || moved <= version || !slices.Equal(asked, []sidecar.HarnessSave{sidecar.HarnessSaveAccessRules}) {
			t.Fatalf("%s: %v, %v, asked for %v, the head from %d to %d", path, pin, err, asked, version, moved)
		}
		saved, savedVersion := world.head()
		if savedVersion <= moved || !saved.HasFile(sidecar.ConfigHeadVersioningRulesPath) {
			t.Errorf("%s: saved at %d over %d, without what was saved meanwhile", path, savedVersion, moved)
		}
		want, err := testTlsSaveEdit([]byte(source))
		if err != nil {
			t.Fatal(err)
		}
		if source != "" && !bytes.Equal(saved.File(path), want) {
			t.Errorf("%s: saved as\n%s", path, saved.File(path))
		}
		if rules := testTlsSaveReaderRules(t, saved, world.caughtUp(world.client)); !slices.Equal(rules.Routes, testTlsSaveRoutes) {
			t.Errorf("%s: the readers' rules: %+v", path, rules)
		}
	}
}

func TestTlsBlockSaveAskedWhileANameComesToStandForAnother(t *testing.T) {
	world := newTestAclSaveWorld(t)
	for _, label := range []string{"dana", "ben"} {
		if _, err := world.admitMember(label); err != nil {
			t.Fatal(err)
		}
	}
	const named = `{
  "grants": [ { "src": ["user:dana@acme.example"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
}`
	world.saveNamed(named, sidecartest.AclSaveMembers{"dana@acme.example": testWriterId("dana")})
	before, _ := world.head()
	pin, asked, err := sidecar.TlsBlockSaveAskedForTest(t, world.planTlsSave, func() {
		// another admin drops the name and saves the same text again, by when the address is somebody else's
		world.saveNamed(testAclSavePolicyB, nil)
		world.saveNamed(named, sidecartest.AclSaveMembers{"dana@acme.example": testWriterId("ben")})
	})
	if pin != nil || !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) || len(asked) != 1 {
		t.Fatalf("%v, %v, asked for %v", pin, err, asked)
	}
	after, _ := world.head()
	if !bytes.Equal(after.File(sidecar.ConfigHeadPolicyPath), []byte(named)) || !bytes.Equal(before.File(sidecar.ConfigHeadPolicyPath), []byte(named)) {
		t.Errorf("the policy is now\n%s", after.File(sidecar.ConfigHeadPolicyPath))
	}
	if bytes.Equal(after.File(sidecar.ConfigHeadResolvePath), before.File(sidecar.ConfigHeadResolvePath)) {
		t.Error("the name stands for the same person still, so nothing was tried")
	}
}
