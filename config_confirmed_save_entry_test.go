//go:build !ios_extension && !sidecar_http && !js

// A person's confirmed save beside another device's statement, which reaches the log between the save's plan and its base
// (§7's native ACL confirmation: the writer replans, and signs where the confirmed plan still holds). Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The email of the person a save names.
const testEntryDuringSaveEmail = "cleo@acme.example"

// A Team's Owner's device whose saves the log can overtake.
type testEntryDuringSave struct {
	*testNetworkDisclosureReview
	heads *testEntryDuringSaveHeads
	// the person a save names, and the device of theirs that admits another
	cleo       Id
	cleoLaptop testConfigDevice
}

// The device's config ref. A save reads its head after the state it plans at, so what reading lands comes between that
// state and the save's base.
type testEntryDuringSaveHeads struct {
	*testNetworkDisclosureReviewRef
	// runs as the head is read
	reading func()
}

func (self *testEntryDuringSaveHeads) CurrentConfigHead(ctx context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error) {
	if self.reading != nil {
		self.reading()
	}
	return self.testNetworkDisclosureReviewRef.CurrentConfigHead(ctx)
}

// The newest head alone, which is all a plan reads.
func (self *testEntryDuringSaveHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if configVersion != self.tip.Version || !bytes.Equal(configHeadSha256, self.tip.Chain[:]) {
		return nil, ErrConfigHeadUnavailable
	}
	return self.tip.Head, nil
}

// That Team: a team record, a bridge block, a policy document, roles of its own, and the person cleo with one device.
func newTestEntryDuringSave(t *testing.T) *testEntryDuringSave {
	t.Helper()
	review := newTestNetworkDisclosureReview(t, true)
	world := &testEntryDuringSave{testNetworkDisclosureReview: review, heads: &testEntryDuringSaveHeads{testNetworkDisclosureReviewRef: review.ref}}
	// the settings of the config head in force, which the world keeps for the heads that follow it
	features := world.net.source.settings[world.ref.tip.Chain]
	features.AuthFeatures |= uint32(AuthFeatureTeamRoles)
	head, err := world.ref.tip.Head.WithFile(ConfigHeadServiceSettingsPath, world.net.sign(world.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, features))
	if err != nil {
		t.Fatal(err)
	}
	head, err = head.WithFile(ConfigHeadBridgeBlockPath, world.net.sign(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, testBridgeBlock()))
	if err != nil {
		t.Fatal(err)
	}
	world.ref.tip.Head = head
	world.land(func() {
		// folded no further than the head's bridge rows are
		foldedThrough := world.net.log.State().Base().GetFoldedThrough()
		if verdict := world.net.fold(world.net.owner, foldedThrough, world.ref.tip.Version); !verdict.Accepted() || !world.net.log.State().AuthFeatureOn(AuthFeatureTeamRoles) {
			t.Fatalf("the base that turns the Team's own roles on: %v", verdict.Refusal)
		}
		testConsentRowsRepo(world.net, world.net.owner, "the team's record", protocol.RepoKind_REPO_KIND_TEAM_RECORD)
		world.cleo, world.cleoLaptop = world.net.consentedMember("cleo")
	})
	client := world.ref.client
	client.args.Heads, client.confirmedAclWriter.args.Heads = world.heads, world.heads
	// no answer of api's about the services' features is current, which a role's plan asks for
	world.core.generation.core.requests = NewMonitorValue(sidecarCoreRequest{})
	world.core.sidecarApi = newTestSidecarApi(t, answerWith(200, `{"tier":"team","limits":{},"enforced":false}`))
	return world
}

// Puts what sign signs in the log, which the device's client follows.
func (self *testEntryDuringSave) land(sign func()) {
	self.t.Helper()
	sign()
	self.ref.client.position.Set(self.net.n)
}

// Lands sign's entries once, as the save's plan reads the head for the planReads-th time: the head it plans on.
func (self *testEntryDuringSave) landWhilePlanned(planReads int, sign func()) {
	reads := 0
	self.heads.reading = func() {
		if reads += 1; reads == planReads {
			self.heads.reading = nil
			self.land(sign)
		}
	}
}

// Someone joins the Team with a device, which changes nothing of what a save here shows.
func (self *testEntryDuringSave) someoneJoins() {
	self.net.consentedMember("a person who joins meanwhile")
}

// The members a save that names cleo proposes.
func (self *testEntryDuringSave) subjects() *AclWriterSubjects {
	return &AclWriterSubjects{Members: map[string]Id{testEntryDuringSaveEmail: self.cleo}}
}

// The plan an Owner confirms of a role of the Team's own, with cleo in it and what it reaches, and its save.
func (self *testEntryDuringSave) role() func() error {
	self.t.Helper()
	const group = "group:builders"
	editing := &AclPolicyEditing{
		Edits: []*AclPolicyEdit{
			{Act: AclPolicyEditRoleAdd, Role: &AclOwnRole{Id: NewId(), Name: "builders", Group: group}},
			{Act: AclPolicyEditPersonAdd, Group: group, Email: testEntryDuringSaveEmail},
			{Act: AclPolicyEditRuleAdd, Kind: TeamAccessRuleGrant, Rule: &AclPolicyRuleFields{
				Src: []string{group}, Dst: []string{"autogroup:member"}, Allow: []string{"dial"}, Ports: []string{"tcp:22"},
			}},
		},
		Members: self.subjects().Members,
	}
	plan, err := self.core.PlanAclPolicyEdits(self.t.Context(), editing)
	if err != nil {
		self.t.Fatal(err)
	}
	if plan.Digest == "" || len(plan.People) != 1 || plan.People[0].MemberId != self.cleo {
		self.t.Fatalf("the plan of a role is %+v", plan)
	}
	return func() error {
		_, err := self.core.SaveAclPolicyEdits(self.t.Context(), editing, plan.Digest, SidecarActConfirmed)
		return err
	}
}

// The plan an Owner confirms of rules that name cleo, and its save.
func (self *testEntryDuringSave) policy() func() error {
	self.t.Helper()
	source := []byte(`{"grants": [{"src": ["user:` + testEntryDuringSaveEmail + `"], "dst": ["autogroup:member"], "allow": ["dial"], "ip": ["tcp:22"]}]}`)
	plan, err := self.core.PlanAclPolicyWithSubjects(self.t.Context(), source, self.subjects())
	if err != nil {
		self.t.Fatal(err)
	}
	return func() error {
		_, err := self.core.SaveAclPolicyWithSubjects(self.t.Context(), source, plan.Digest, SidecarActConfirmed, self.subjects())
		return err
	}
}

// The save of a public name's sign-in routes, which an Owner makes with no plan to confirm.
func (self *testEntryDuringSave) routes() func() error {
	return func() error {
		_, err := self.core.SaveTlsBlock(self.t.Context(), func(source []byte) ([]byte, error) {
			return SetTlsEndpointRoutes(source, "tls/443/blog", []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}})
		}, SidecarActConfirmed)
		return err
	}
}

// Fails unless one head past version was pushed and one base names it.
func (self *testEntryDuringSave) requireSavedOnce(name string, version uint64) {
	self.t.Helper()
	base := self.net.log.State().Base()
	if self.ref.prepared != 1 || self.transport.requestCount() != 1 || self.ref.tip.Version != version+1 || base.GetConfigVersion() != version+1 {
		self.t.Fatalf("%s: %d heads pushed, %d bases sent, the ref at %d and the base's head at %d, %d before the save",
			name, self.ref.prepared, self.transport.requestCount(), self.ref.tip.Version, base.GetConfigVersion(), version)
	}
}

// Fails where a head was pushed or a base sent.
func (self *testEntryDuringSave) requireNothingSaved(name string) {
	self.t.Helper()
	if self.ref.prepared != 0 || self.transport.requestCount() != 0 {
		self.t.Fatalf("%s: %d heads pushed and %d bases sent", name, self.ref.prepared, self.transport.requestCount())
	}
}

// The saves whose plan a person confirms by its digest, and how often such a plan reads the head. An edit's plan reads it
// once for the document it edits and once for the save it plans.
var testEntryDuringSaveConfirmed = map[string]struct {
	confirm   func(world *testEntryDuringSave) func() error
	planReads int
}{
	"a role":   {confirm: (*testEntryDuringSave).role, planReads: 2},
	"a policy": {confirm: (*testEntryDuringSave).policy, planReads: 1},
}

// Another person's device joins between the plan a save makes of what the Owner confirmed and the save's base
// (TestE2eUserTeam3OwnRole: ur admin roles add was refused and told her to run a preview again, though nothing she had
// looked at changed). The save goes through, once.
func TestAConfirmedSaveIsMadeOverAnEntryThatLandsMeanwhile(t *testing.T) {
	for name, c := range testEntryDuringSaveConfirmed {
		world := newTestEntryDuringSave(t)
		save := c.confirm(world)
		version, before := world.ref.tip.Version, world.net.n
		world.landWhilePlanned(c.planReads, world.someoneJoins)
		if err := save(); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		world.requireSavedOnce(name, version)
		// the person, their device and the save's base
		if world.net.n != before+3 {
			t.Fatalf("%s: the log went from %d to %d", name, before, world.net.n)
		}
	}
}

// A device of the person the save names joins meanwhile, which the Owner was not shown: she is asked to look again, and
// nothing is saved.
func TestAConfirmedSaveIsRefusedWhereAnEntryChangesWhatItShowed(t *testing.T) {
	for name, c := range testEntryDuringSaveConfirmed {
		world := newTestEntryDuringSave(t)
		save := c.confirm(world)
		world.landWhilePlanned(c.planReads, func() { world.net.admitDevice(world.cleoLaptop, world.net.device("cleo's phone", world.cleo), 0) })
		if err := save(); !errors.Is(err, ErrAclSaveUnconfirmed) {
			t.Fatalf("%s: %v", name, err)
		}
		world.requireNothingSaved(name)
	}
}

// A log that takes an entry during each of a save's plans ends the save at PublishAttemptCount of them, with nothing saved.
func TestAConfirmedSaveEndsWhereEveryPlanIsOvertaken(t *testing.T) {
	for name, c := range testEntryDuringSaveConfirmed {
		world := newTestEntryDuringSave(t)
		save := c.confirm(world)
		world.ref.client.confirmedAclWriter.settings.PublishAttemptCount = 3
		reads := 0
		world.heads.reading = func() {
			// a plan reads the head, then its publish does, which finds the plan overtaken
			if reads += 1; reads%(c.planReads+1) == c.planReads {
				world.land(func() { world.net.consentedMember(fmt.Sprintf("person %d who joins meanwhile", reads)) })
			}
		}
		if err := save(); !errors.Is(err, ErrAclSaveStale) || reads != (c.planReads+1)*3 {
			t.Fatalf("%s: %v after %d reads of the head", name, err, reads)
		}
		world.requireNothingSaved(name)
	}
}

// In a browser the person answers with their presence key before the save. An entry that reaches the log while the save is
// planned again after that answer has it planned once more, and they aren't asked a second time.
func TestAConfirmedSaveInABrowserAsksOnceOverAnEntryThatLandsMeanwhile(t *testing.T) {
	for _, c := range []struct {
		name      string
		confirm   func(world *testEntryDuringSave) func() error
		planReads int
	}{
		{name: "a role", confirm: (*testEntryDuringSave).role, planReads: 2},
		{name: "a policy", confirm: (*testEntryDuringSave).policy, planReads: 1},
		{name: "an endpoint's sign-in routes", confirm: (*testEntryDuringSave).routes, planReads: 1},
	} {
		world := newTestEntryDuringSave(t)
		key := newTestPresenceKey(t, "the Owner's answers", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
		var dora Id
		var doraLaptop testConfigDevice
		world.land(func() {
			dora, doraLaptop = world.net.consentedMember("dora")
			if verdict := world.net.registerPresenceKey(world.net.owner, key); !verdict.Accepted() {
				t.Fatal(verdict.Refusal)
			}
		})
		saver := &testHarnessSaver{t: t, key: key}
		saver.on(world.core)
		save := c.confirm(world)
		version, before := world.ref.tip.Version, world.net.n
		// the plan the person is asked about, then the one after their answer. Somebody else lets a device of theirs in
		world.landWhilePlanned(2*c.planReads, func() { world.net.admitDevice(doraLaptop, world.net.device("dora's phone", dora), 0) })
		if err := save(); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		world.requireSavedOnce(c.name, version)
		if world.net.n != before+2 || !slices.Equal(saver.asked, []HarnessSave{HarnessSaveAccessRules}) {
			t.Errorf("%s: asked for %v, the log went from %d to %d", c.name, saver.asked, before, world.net.n)
		}
	}
}

// What an Owner or an Admin changes by one act, with no digest: each saves over the entry too, once. A rule a card adds
// stands on the head its plan showed, and the others edit one part of the newest head's document.
func TestAPersonsChangeIsSavedOverAnEntryThatLandsMeanwhile(t *testing.T) {
	document := func(world *testEntryDuringSave, edited []byte, err error) {
		t.Helper()
		if err == nil {
			world.ref.tip.Head, err = world.ref.tip.Head.WithFile(ConfigHeadPolicyPath, edited)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	const disclosureId, provider = "inference:local", "engy"
	for name, prepare := range map[string]func(world *testEntryDuringSave) (save func(ctx context.Context) error){
		"a listener's rule": func(world *testEntryDuringSave) func(ctx context.Context) error {
			base := &ListenersRuleBase{Version: world.ref.tip.Version, Chain: world.ref.tip.Chain}
			return func(ctx context.Context) error {
				return (&listenersSidecarRules{sidecar: world.core}).Save(ctx, []byte(`{"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`), base)
			}
		},
		"an endpoint's sign-in routes": func(world *testEntryDuringSave) func(ctx context.Context) error {
			save := world.routes()
			return func(context.Context) error { return save() }
		},
		"the network's acknowledgment": func(world *testEntryDuringSave) func(ctx context.Context) error {
			_, shown := world.open(disclosureId, "en")
			return func(ctx context.Context) error {
				_, err := world.core.AckNetworkDisclosure(ctx, &ComputeNetworkDisclosureAckArgs{
					Id: shown.Id, Version: shown.Version, Revision: shown.Revision, Locale: shown.Locale, Origin: SidecarActConfirmed,
				})
				return err
			}
		},
		"an acknowledgment taken back": func(world *testEntryDuringSave) func(ctx context.Context) error {
			_, shown := world.open(disclosureId, "en")
			world.ref.tip.Head = world.headWithAcknowledgment(shown, true, true)
			return func(ctx context.Context) error {
				_, err := world.core.RemoveNetworkDisclosure(ctx, &ComputeNetworkDisclosureRemoveArgs{Id: shown.Id, Origin: SidecarActConfirmed})
				return err
			}
		},
		"a stopped provider kept": func(world *testEntryDuringSave) func(ctx context.Context) error {
			edited, err := editDirectStopped(world.ref.tip.Head.File(ConfigHeadPolicyPath), provider, true)
			document(world, edited, err)
			return func(ctx context.Context) error {
				return world.core.setDirectStopped(ctx, ComputeProviderDecision{Provider: provider, Answer: "keep"})
			}
		},
		"the indexer's reports": func(world *testEntryDuringSave) func(ctx context.Context) error {
			return func(ctx context.Context) error {
				return (&networkSupportIndexerSource{sidecar: world.core}).SetSupportIndexerGrant(ctx, &SupportAutoGrant{GrantedSeconds: 10, ExpiresSeconds: 20})
			}
		},
	} {
		world := newTestEntryDuringSave(t)
		save := prepare(world)
		version, before := world.ref.tip.Version, world.net.n
		world.landWhilePlanned(1, world.someoneJoins)
		if err := save(t.Context()); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		world.requireSavedOnce(name, version)
		if world.net.n != before+3 {
			t.Errorf("%s: the log went from %d to %d", name, before, world.net.n)
		}
	}
}
