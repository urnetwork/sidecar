//go:build !ios_extension

// A version-7 publish's GrantActivate, BR5's re-file of one live publication (the owner's answer to
// tls-signin-br5-atomic-refile-action, QD-1867): it activates the successor and retires its exact predecessor in one
// fold, refuses a predecessor that is not the publication's exact live grant, an expiry other than the predecessor's
// and a predecessor retired already, and a base's re-application retires the predecessor again, even where the
// successor ends at that base.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's publish re-filed under members-device, naming predecessor and expiring at expiresMs, approved and
// activated as its statement from the laptop.
func (self *aclGrantFileWorld) refileStatement(t *testing.T, predecessor []byte, expiresMs int64) (*AclStatement, *protocol.GrantActivate) {
	t.Helper()
	action := self.publishAction(self.cast.laptop, aclGrantFileHost, aclGrantFileSocket, "publish", "listen")
	action.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE)
	action.PredecessorGrantId = predecessor
	action.PublishGeneration = bytes.Repeat([]byte{0x67}, canonicalActionPublishGenerationByteCount)
	action.ExpiresMillis = expiresMs
	stored := buildTestAction(t, action)
	if stored.Action.GetVersion() != canonicalActionVersionTlsRefile {
		t.Fatalf("the re-file built at version %d", stored.Action.GetVersion())
	}
	activate := newAclTestGrantOf(stored.Bytes, self.cast.laptop).
		approve(t, self.cast.member, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, aclTestDecisionNotAfter).activate()
	return self.cast.fixture.statement(bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate, self.cast.laptop), activate
}

// Whether rows hold an active rule of grantId, and whether they keep it spent.
func aclGrantRefileRows(rows *protocol.AclRows, grantId []byte) (ruled bool, spent bool) {
	ruled = slices.ContainsFunc(rows.GetRules(), func(rule *protocol.AclRule) bool { return bytes.Equal(rule.GetRuleId(), grantId) })
	spent = slices.ContainsFunc(rows.GetSpentGrants(), func(grant *protocol.AclSpentGrant) bool { return bytes.Equal(grant.GetGrantId(), grantId) })
	return
}

// The re-file activates its successor and retires its predecessor in the same fold, keeping the predecessor's spent
// row and its retain time; the successor carries the new audience and the predecessor's expiry.
func TestAclGrantRefileRetiresThePredecessorInOneFold(t *testing.T) {
	world := newAclGrantFileWorld(t)
	fixture := world.cast.fixture
	predecessorId := world.publishActivate.GetGrantId()
	state := fixture.state(t)
	predecessor := state.grantRule(predecessorId)
	if predecessor == nil {
		t.Fatal("the world holds no publish grant")
	}
	retainUntilMs := state.spentGrant(predecessorId).GetRetainUntilMs()

	statement, activate := world.refileStatement(t, predecessorId, predecessor.expiresMs)
	verdict, err := state.CheckStatement(statement, &aclTestSpendCheck{})
	if err != nil {
		t.Fatalf("the re-file was refused: %v", err)
	}
	rows, _, err := state.ApplyStatement(statement, verdict)
	if err != nil {
		t.Fatal(err)
	}
	if ruled, spent := aclGrantRefileRows(rows, predecessorId); ruled || !spent {
		t.Errorf("the predecessor: ruled %t, spent %t", ruled, spent)
	}
	for _, grant := range rows.GetSpentGrants() {
		if bytes.Equal(grant.GetGrantId(), predecessorId) && grant.GetRetainUntilMs() != retainUntilMs {
			t.Errorf("the predecessor's retain moved from %d to %d", retainUntilMs, grant.GetRetainUntilMs())
		}
	}
	index := slices.IndexFunc(rows.GetRules(), func(rule *protocol.AclRule) bool { return bytes.Equal(rule.GetRuleId(), activate.GetGrantId()) })
	if index < 0 {
		t.Fatal("the successor did not activate")
	}
	successor := rows.GetRules()[index]
	if successor.GetAudience() != protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE || successor.GetExpires() != predecessor.expiresMs {
		t.Errorf("the successor's audience %s, expiry %d, want the predecessor's %d", successor.GetAudience(), successor.GetExpires(), predecessor.expiresMs)
	}

	// the predecessor is retired, so a second re-file naming it is refused, and so is the same entry again
	fixture.rows = rows
	again, _ := world.refileStatement(t, predecessorId, predecessor.expiresMs)
	if _, err := fixture.state(t).CheckStatement(again, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) && !errors.Is(err, ErrConfigReplay) {
		t.Errorf("a re-file of a retired predecessor: %v", err)
	}
}

// A predecessor that is no grant of the publication, and an expiry other than the predecessor's, refuse the entry
// whole, so nothing folds.
func TestAclGrantRefileRefusesAStalePredecessorOrExpiry(t *testing.T) {
	world := newAclGrantFileWorld(t)
	state := world.cast.fixture.state(t)
	predecessorId := world.publishActivate.GetGrantId()
	predecessor := state.grantRule(predecessorId)
	for name, c := range map[string]struct {
		predecessor []byte
		expiresMs   int64
	}{
		"another grant":     {predecessor: bytes.Repeat([]byte{0x99}, 32), expiresMs: predecessor.expiresMs},
		"the dial grant":    {predecessor: world.activate.GetGrantId(), expiresMs: predecessor.expiresMs},
		"a later expiry":    {predecessor: predecessorId, expiresMs: predecessor.expiresMs + 1},
		"an earlier expiry": {predecessor: predecessorId, expiresMs: predecessor.expiresMs - 1},
	} {
		statement, _ := world.refileStatement(t, c.predecessor, c.expiresMs)
		if _, err := state.CheckStatement(statement, &aclTestSpendCheck{}); !errors.Is(err, ErrConfigAuthority) && !errors.Is(err, ErrConfigRule) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A base's re-application of the re-file retires the predecessor again over rows that still hold it, and still
// retires it where the rows lack the successor's requests rule, so the successor ends at that base.
func TestAclGrantRefileReapplicationRetiresThePredecessor(t *testing.T) {
	world := newAclGrantFileWorld(t)
	fixture := world.cast.fixture
	predecessorId := world.publishActivate.GetGrantId()
	state := fixture.state(t)
	statement, activate := world.refileStatement(t, predecessorId, state.grantRule(predecessorId).expiresMs)

	rows, _, err := state.ReapplyStatement(statement, aclBodyVerdict(statement))
	if err != nil {
		t.Fatal(err)
	}
	if ruled, spent := aclGrantRefileRows(rows, predecessorId); ruled || !spent {
		t.Errorf("re-applied: the predecessor ruled %t, spent %t", ruled, spent)
	}
	if ruled, _ := aclGrantRefileRows(rows, activate.GetGrantId()); !ruled {
		t.Error("re-applied: the successor did not activate")
	}

	without := aclRowsCopy(fixture.rows)
	without.Requests = slices.DeleteFunc(slices.Clone(fixture.rows.GetRequests()), func(request *protocol.AclRequestRule) bool {
		return bytes.Equal(request.GetRuleId(), world.publishRule)
	})
	fixture.rows = without
	rows, _, err = fixture.state(t).ReapplyStatement(statement, aclBodyVerdict(statement))
	if err != nil {
		t.Fatal(err)
	}
	if ruled, spent := aclGrantRefileRows(rows, predecessorId); ruled || !spent {
		t.Errorf("re-applied without its rule: the predecessor ruled %t, spent %t", ruled, spent)
	}
	if ruled, spent := aclGrantRefileRows(rows, activate.GetGrantId()); ruled || !spent {
		t.Errorf("re-applied without its rule: the successor ruled %t, spent %t", ruled, spent)
	}
}

// The log counts a person's Suspend from team_roles on alone, as for everything else it judges (logDeny). Before that a
// re-file is judged as if nobody were suspended: a suspended person's device re-files, and still counts as a second
// holder of the name. From then on the device is out of both.
func TestAclGrantRefileCountsAPersonsSuspendFromTeamRolesOn(t *testing.T) {
	world := newAclGrantFileWorld(t)
	cast, fixture := world.cast, world.cast.fixture
	// a device's row names its member, as every admission writes it: a person's Suspend stops their devices by it
	fixture.admission(cast.laptop).Row.MemberId, fixture.admission(cast.stranger).Row.MemberId = cast.member.Bytes(), cast.strangerUser.Bytes()
	predecessorId := world.publishActivate.GetGrantId()
	statement, _ := world.refileStatement(t, predecessorId, fixture.state(t).grantRule(predecessorId).expiresMs)

	alone := proto.Clone(fixture.rows).(*protocol.AclRows)
	fixture.rule([]Id{fixture.sidecarAtom(cast.stranger)}, []*protocol.AclTarget{{PublicName: aclGrantFileHost}, {PublicName: aclGrantFileSocket}},
		protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
	shared := proto.Clone(fixture.rows).(*protocol.AclRows)
	for _, c := range []struct {
		name      string
		rows      *protocol.AclRows
		suspended Id
		before    bool
		from      bool
	}{
		{name: "nobody suspended", rows: alone, before: true, from: true},
		{name: "the publisher's person suspended", rows: alone, suspended: cast.member, before: true},
		{name: "a second publisher", rows: shared},
		{name: "a second publisher whose person is suspended", rows: shared, suspended: cast.strangerUser, from: true},
	} {
		fixture.rows = proto.Clone(c.rows).(*protocol.AclRows)
		if c.suspended != (Id{}) {
			fixture.rows.Suspensions = append(fixture.rows.Suspensions, &protocol.AclSuspension{Subject: c.suspended.Bytes(), SuspendId: aclTestSuspendId(c.name)})
		}
		for features, takes := range map[AuthFeature]bool{0: c.before, AuthFeatureTeamRoles: c.from} {
			_, err := aclTestLogState(t, fixture, features).CheckStatement(statement, &aclTestSpendCheck{})
			if takes && err != nil || !takes && !errors.Is(err, ErrConfigAuthority) {
				t.Errorf("%s, features %d: %v, want the re-file taken %t", c.name, features, err, takes)
			}
		}
	}
}
