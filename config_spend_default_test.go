package sidecar

// An approval in the log at a reader with §16.6's spend check and at one without it: the default carries it, and a
// reader that can't judge a spend holds no verdict that would make the next honest base look forged.

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network where M's laptop spent an approval that M's phone gave, on the default settings, and its position.
func newTestSpentGrantNet(t *testing.T) (*testSpendNet, uint64) {
	t.Helper()
	net := newTestSpendNet(t)
	ruleId := testConfigId("spent grant rule").Bytes()
	net.withDialRule(ruleId, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
	decision := net.deviceDecision(net.phone, grant, testConfigId("spent grant approval"), net.member, net.laptop.sidecarId)
	verdict := net.mustPost(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, decision))
	return net, verdict.Pin.GetVersion()
}

// The next base's entry, which leaves the approval at the tip unfolded and names its verdict.
func (self *testSpendNet) baseOverGrant() []byte {
	self.t.Helper()
	folded := self.statesAt[self.n-1]
	return self.makeBase(self.owner, folded.Rows(), self.n-1, folded.Base().GetConfigVersion()+1, folded.threshold)
}

// Whether M's laptop reaches M's phone at log's tip.
func (self *testSpendNet) reaches(log *ConfigLog) bool {
	self.t.Helper()
	acl, err := log.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	return acl.Reach(AclSidecarSubject(self.laptop.sidecarId), AclSidecarSubject(self.phone.sidecarId), time.UnixMilli(self.timeMs)).Allowed
}

// The network's entries through n at a log of settings, and the error of the last.
func (self *testSpendNet) replay(settings *ConfigLogSettings, n uint64) (*ConfigLog, error) {
	self.t.Helper()
	log, err := NewConfigLog(settings, self.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entryBytes := range self.entries[:n] {
		if _, err := log.Apply(entryBytes, self.source); err != nil {
			return log, err
		}
	}
	return log, nil
}

func TestEveryLogStartsWithTheSpendCheck(t *testing.T) {
	if _, ok := DefaultConfigLogSettings().AclSpendCheck.(*SpendCheck); !ok {
		t.Fatal("the default installs no spend check")
	}
	if _, ok := DefaultConfigSequencerSettings().Verifier.AclSpendCheck.(*SpendCheck); !ok {
		t.Fatal("a sequencer's default installs no spend check")
	}
	net, grantAt := newTestSpentGrantNet(t)
	log, err := net.replay(testConfigLogSettings(), grantAt)
	if err != nil {
		t.Fatal(err)
	}
	if kept := log.keptEntry(grantAt); !kept.verdictHeld || !kept.verdict.Accepted() {
		t.Fatalf("the approval at the default: %+v", kept.verdict)
	}
}

func TestAReaderWithoutTheSpendCheckTakesTheNextBasesWord(t *testing.T) {
	net, grantAt := newTestSpentGrantNet(t)
	baseAt := net.push(net.baseOverGrant()).Pin.GetVersion()
	settings := testConfigLogSettings()
	settings.AclSpendCheck = nil
	log, err := net.replay(settings, grantAt)
	if err != nil {
		t.Fatal(err)
	}
	kept := log.keptEntry(grantAt)
	if kept.verdictHeld || !errors.Is(kept.verdict.Refusal, ErrAclSpendCheckUnbuilt) {
		t.Fatalf("a reader that can't judge a spend holds a verdict: %+v", kept)
	}
	if net.reaches(log) {
		t.Fatal("the grant reaches before anybody this reader can check said so")
	}

	log, err = net.replay(settings, baseAt)
	if err != nil {
		t.Fatalf("an honest base after an approval was refused: %v", err)
	}
	if kept := log.keptEntry(grantAt); !kept.verdictHeld || !kept.verdict.Accepted() || kept.verdict.SignedType != bridge.SignedType_SIGNED_GRANT_ACTIVATE {
		t.Fatalf("the base's word on the approval: %+v", kept.verdict)
	}
	if !net.reaches(log) {
		t.Fatal("the grant does not reach past the base")
	}
}

// An approval that fails whatever a spend check would say is refused by a reader without one too, and no base takes
// that back: here one person's word where the rule asks for two.
func TestAReaderWithoutTheSpendCheckRefusesWhatFailsAnyway(t *testing.T) {
	net := newTestSpendNet(t)
	ruleId := testConfigId("spent grant rule").Bytes()
	net.withDialRule(ruleId, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 2)
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
	decision := net.deviceDecision(net.phone, grant, testConfigId("spent grant approval"), net.member, net.laptop.sidecarId)
	refused := net.post(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, testSpendGrantActivate(net.header(), grant, decision))
	grantAt := refused.Pin.GetVersion()
	settings := testConfigLogSettings()
	settings.AclSpendCheck = nil
	log, err := net.replay(settings, grantAt)
	if err != nil {
		t.Fatal(err)
	}
	if kept := log.keptEntry(grantAt); refused.Accepted() || !kept.verdictHeld || kept.verdict.Accepted() || errors.Is(kept.verdict.Refusal, ErrAclSpendCheckUnbuilt) {
		t.Fatalf("one approval of two: %v with the check, %+v without", refused.Refusal, kept)
	}
	// a base that says it took effect
	refused.Refusal = nil
	net.verdicts[grantAt] = refused
	fork := &ConfigForkError{}
	if _, err := log.Apply(net.baseOverGrant(), net.source); !errors.As(err, &fork) || !fork.RefusedBase {
		t.Fatalf("a base that says one approval of two sufficed: %v", err)
	}
}

// What such a reader can judge it still holds a base to.
func TestAReaderWithoutTheSpendCheckStillRefusesAForgedBase(t *testing.T) {
	net, _ := newTestSpentGrantNet(t)
	baseAt := net.push(net.baseOverGrant()).Pin.GetVersion()
	folded := net.statesAt[baseAt]
	rows := folded.Rows()
	for _, member := range rows.GetMembers() {
		member.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
	}
	forged := net.makeBase(net.owner, rows, baseAt, folded.Base().GetConfigVersion()+1, folded.threshold)
	unspending := testConfigLogSettings()
	unspending.AclSpendCheck = nil
	for name, settings := range map[string]*ConfigLogSettings{"without the check": unspending, "with it": testConfigLogSettings()} {
		log, err := net.replay(settings, baseAt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fork := &ConfigForkError{}
		if _, err := log.Apply(forged, net.source); !errors.As(err, &fork) || !fork.RefusedBase {
			t.Errorf("%s, a base that makes everybody an Owner: %v", name, err)
		}
	}
}

// Only a reader with the check can tell a base that calls a good approval refused.
func TestABaseThatDeniesAGoodApprovalIsRefused(t *testing.T) {
	net, grantAt := newTestSpentGrantNet(t)
	log, err := net.replay(testConfigLogSettings(), grantAt)
	if err != nil {
		t.Fatal(err)
	}
	verdict := net.verdicts[grantAt]
	verdict.Refusal = ErrConfigRefused
	net.verdicts[grantAt] = verdict
	fork := &ConfigForkError{}
	if _, err := log.Apply(net.baseOverGrant(), net.source); !errors.As(err, &fork) || !fork.RefusedBase {
		t.Fatalf("a base that calls a spent approval refused: %v", err)
	}
}
