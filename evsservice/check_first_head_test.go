// The network's first config head (check_first_head.go): the one push the log names commits however old it is, on its
// own signature and once, and no other push does.

package evsservice

import (
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network's newest state whose log ends at base, as sidecar.ConfigState tells it.
type firstHeadTestAuthView struct {
	*sidecartest.FakeGkmAuthView
	base *bridge.ProjectionHeader
}

func (self *firstHeadTestAuthView) Base() *bridge.ProjectionHeader {
	return self.base
}

// The check fixture's newest state with the log's newest base, none while base is nil.
type firstHeadTestGateViews struct {
	check *checkFixture
	base  *bridge.ProjectionHeader
}

func (self *firstHeadTestGateViews) View(networkId sidecar.Id) (sidecar.GkmAuthView, EvsAuthAnswer) {
	view, answer := (&pushTestGateViews{check: self.check}).View(networkId)
	if self.base == nil || answer != EvsAuthAllowed {
		return view, answer
	}
	return &firstHeadTestAuthView{FakeGkmAuthView: self.check.auth, base: self.base}, answer
}

// The base at version that names the first head statementBytes commits.
func (self *checkFixture) firstHeadBase(statementBytes []byte, version uint64) *bridge.ProjectionHeader {
	self.t.Helper()
	statement, err := sidecar.ParseEvsStatement(statementBytes)
	if err != nil {
		self.t.Fatal(err)
	}
	pushId, err := sidecar.IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		self.t.Fatal(err)
	}
	chain := sidecar.EvsChainNext(sidecar.EvsChainStart(self.repoId, self.refId), pushId, statement.Sha256)
	return &bridge.ProjectionHeader{ConfigVersion: version, ConfigHeadSha256: chain[:]}
}

// A push fixture whose repo is of kind, and the views its engine reads.
func newFirstHeadFixture(t *testing.T, kind protocol.RepoKind) (*pushFixture, *firstHeadTestGateViews) {
	fixture := newPushFixture(t, nil)
	views := &firstHeadTestGateViews{check: fixture.check}
	fixture.engine.deps.GateViews = views
	fixture.putRepo(kind, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	return fixture, views
}

// A push of path on the ref as it stands, signed age ago: the signature is hedged, so a retry sends the same body.
func (self *pushFixture) aged(age time.Duration, path string) *protocol.EvsPushRequest {
	plan := self.plan()
	plan.TimeMs = self.clock.Now().Add(-age).UnixMilli()
	self.create(plan, path)
	return self.body(plan)
}

func (self *pushFixture) postAsWriter(body *protocol.EvsPushRequest) *protocol.EvsRefusalReply {
	self.t.Helper()
	recorder := self.post(self.token(self.check.signerId), body)
	if recorder.Code == http.StatusOK {
		return nil
	}
	return refusalOf(self.t, recorder)
}

// A set-up held up for a day, by a phone put away or a clock that ran ahead, finishes: its first head commits, once.
// No later push has the exception, nor another push in the first one's place.
func TestPushTakesTheFirstHeadTheLogNamesAtAnyTime(t *testing.T) {
	for name, age := range map[string]time.Duration{"a day behind": 26 * time.Hour, "a day ahead": -26 * time.Hour} {
		t.Log(name)
		fixture, views := newFirstHeadFixture(t, protocol.RepoKind_REPO_KIND_CONFIG)
		first, rival := fixture.aged(age, "first"), fixture.aged(26*time.Hour, "rival")
		views.base = fixture.check.firstHeadBase(first.GetStatement(), 1)

		if refusal := fixture.postAsWriter(rival); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE {
			t.Fatalf("an old push the log doesn't name: %v", refusal)
		}
		token := fixture.token(fixture.check.signerId)
		fixture.requireCommitted(fixture.post(token, first), 1)
		fixture.requireCommitted(fixture.post(token, first), 1)
		if version := fixture.head().Version(); version != 1 {
			t.Fatalf("the ref stands at %d after a retry", version)
		}

		fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		if refusal := fixture.postAsWriter(fixture.aged(26*time.Hour, "second")); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE {
			t.Fatalf("an old push on the first head: %v", refusal)
		}
		// a ref records one refusal in each interval
		fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		if refusal := fixture.postAsWriter(rival); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE {
			t.Fatalf("the refused push again, past the first head: %v", refusal)
		}
		if version := fixture.head().Version(); version != 1 {
			t.Fatalf("the ref moved to %d on an old push", version)
		}
	}
}

// Whatever leaves open whether the log names the push leaves it refused for its age.
func TestPushRefusesAnOldFirstHeadTheLogDoesNotName(t *testing.T) {
	for name, world := range map[string]struct {
		kind protocol.RepoKind
		base func(fixture *pushFixture, first *protocol.EvsPushRequest) *bridge.ProjectionHeader
	}{
		"no base read yet": {protocol.RepoKind_REPO_KIND_CONFIG, func(fixture *pushFixture, first *protocol.EvsPushRequest) *bridge.ProjectionHeader {
			return nil
		}},
		"a base that names no head": {protocol.RepoKind_REPO_KIND_CONFIG, func(fixture *pushFixture, first *protocol.EvsPushRequest) *bridge.ProjectionHeader {
			return &bridge.ProjectionHeader{ConfigVersion: 1}
		}},
		"another push named": {protocol.RepoKind_REPO_KIND_CONFIG, func(fixture *pushFixture, first *protocol.EvsPushRequest) *bridge.ProjectionHeader {
			return fixture.check.firstHeadBase(fixture.aged(26*time.Hour, "another").GetStatement(), 1)
		}},
		"a later base": {protocol.RepoKind_REPO_KIND_CONFIG, func(fixture *pushFixture, first *protocol.EvsPushRequest) *bridge.ProjectionHeader {
			return fixture.check.firstHeadBase(first.GetStatement(), 2)
		}},
		"a repo of another kind": {protocol.RepoKind_REPO_KIND_GENERAL, func(fixture *pushFixture, first *protocol.EvsPushRequest) *bridge.ProjectionHeader {
			return fixture.check.firstHeadBase(first.GetStatement(), 1)
		}},
	} {
		t.Log(name)
		fixture, views := newFirstHeadFixture(t, world.kind)
		first := fixture.aged(26*time.Hour, "first")
		views.base = world.base(fixture, first)
		for range 2 {
			if refusal := fixture.postAsWriter(first); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE {
				t.Fatalf("answered %v", refusal)
			}
			// a ref records one refusal in each interval
			fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		}
		if version := fixture.head().Version(); version != 0 {
			t.Fatalf("the ref stands at %d", version)
		}
	}
}

// A set-up that evs refused for its age before it had read the log's first entry isn't refused for good: the record has
// lapsed, and the device can sign no other push for the head the log names. A refusal that still stands is answered.
func TestPushOutlastsALapsedRefusalOnceTheLogNamesIt(t *testing.T) {
	t.Log("too old")
	{
		fixture, views := newFirstHeadFixture(t, protocol.RepoKind_REPO_KIND_CONFIG)
		first := fixture.aged(26*time.Hour, "first")
		if refusal := fixture.postAsWriter(first); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE || refusal.GetRecorded() {
			t.Fatalf("an old push of a log not read yet: %v", refusal)
		}
		// the record of so old a push has lapsed, and the head keeps none that has: a retry is judged anew
		fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		if refusal := fixture.postAsWriter(first); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE || refusal.GetRecorded() {
			t.Fatalf("its retry: %v", refusal)
		}
		views.base = fixture.check.firstHeadBase(first.GetStatement(), 1)
		fixture.requireCommitted(fixture.post(fixture.token(fixture.check.signerId), first), 1)
	}
	t.Log("still standing")
	{
		fixture, views := newFirstHeadFixture(t, protocol.RepoKind_REPO_KIND_CONFIG)
		first := fixture.aged(0, "first")
		views.base = fixture.check.firstHeadBase(first.GetStatement(), 1)
		fixture.putRepo(protocol.RepoKind_REPO_KIND_CONFIG, protocol.EvsRepoState_EVS_REPO_KEYING)
		if refusal := fixture.postAsWriter(first); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING {
			t.Fatalf("a push to a repo without its key: %v", refusal)
		}
		fixture.putRepo(protocol.RepoKind_REPO_KIND_CONFIG, protocol.EvsRepoState_EVS_REPO_ACTIVE)
		if refusal := fixture.postAsWriter(first); refusal.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING || !refusal.GetRecorded() {
			t.Fatalf("its retry while the record stands: %v", refusal)
		}
		fixture.clock.Advance(fixture.settings.PushTimeBound + 2*time.Second)
		fixture.requireCommitted(fixture.post(fixture.token(fixture.check.signerId), first), 1)
	}
}

// The exception is from the time alone: who signed the push is held as for any other, and it is for one whole push on an
// empty ref.
func TestCheckSignatureHoldsTheFirstHeadToItsSigner(t *testing.T) {
	fixture := newCheckFixture(t)
	named := func(sign sidecar.EvsSignFunction) *PushView {
		plan := fixture.plan()
		plan.TimeMs = fixture.now.Add(-26 * time.Hour).UnixMilli()
		plan.Changes = []*sidecar.EvsPlannedChange{fixture.change(plan, checkTestPath("first"), 0, 1)}
		view := fixture.viewSigned(plan, sign)
		view.Repo.Kind = protocol.RepoKind_REPO_KIND_CONFIG
		view.Auth = &firstHeadTestAuthView{FakeGkmAuthView: fixture.auth, base: fixture.firstHeadBase(view.Statement.Bytes, 1)}
		return view
	}
	own := checkTestSign(fixture.signingKey, fixture.signerId)
	requireCheckPass(t, "the push the log names", CheckSignature(named(own)))
	requireCheckRefusal(t, "signed under another key", CheckSignature(named(checkTestSign(fixture.otherKey, fixture.signerId))), EvsCheckReasonSignature)

	for _, c := range []struct {
		name   string
		change func(view *PushView)
		reason EvsCheckReason
	}{
		{"sent by another device", func(view *PushView) { view.TokenSidecarId = fixture.otherId }, EvsCheckReasonSignerMismatch},
		{"for another repo", func(view *PushView) { view.RepoId = testId("check other repo") }, EvsCheckReasonRepoMismatch},
		{"no state", func(view *PushView) { view.Auth = nil }, EvsCheckReasonGateUnknown},
		{"a state without its base", func(view *PushView) { view.Auth = fixture.auth }, EvsCheckReasonTimeStale},
		{"a chain step 4 could not establish", func(view *PushView) { view.BaseChain = nil }, EvsCheckReasonTimeStale},
		{"a ref that has a head", func(view *PushView) { view.Head = checkTestHead(view, 1) }, EvsCheckReasonTimeStale},
		{"a part", func(view *PushView) { view.Stage = PushStagePart }, EvsCheckReasonTimeStale},
		{"a seal", func(view *PushView) { view.Stage = PushStageSeal }, EvsCheckReasonTimeStale},
	} {
		view := named(own)
		c.change(view)
		requireCheckRefusal(t, c.name, CheckSignature(view), c.reason)
	}

	// a device the newest state admits no key for: one taken away, or one of a network made again
	view := named(own)
	base := view.Auth.(*firstHeadTestAuthView).base
	view.Auth = &firstHeadTestAuthView{FakeGkmAuthView: sidecartest.NewFakeGkmAuthLog().Append(&sidecartest.FakeGkmAuthFixture{
		Rows:         sidecartest.FakeGkmAuthRows(),
		IdentityKeys: map[sidecar.Id][]byte{fixture.otherId: checkTestPublicKey(fixture.otherKey)},
	}), base: base}
	requireCheckRefusal(t, "from a device that isn't admitted", CheckSignature(view), EvsCheckReasonSignature)
}
