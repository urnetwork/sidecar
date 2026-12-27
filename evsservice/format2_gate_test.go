// The tests of format 2's purge and drop modes as evs reads them (§19.11, D-OPS-10): what each spelling of
// sidecar.yml's line answers, its rereads, and that a host without gates deletes nothing; and a format-2 push checked by
// format 2's own rules, from any network and whatever that line says.

package evsservice

import (
	"cmp"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Format-2 pushes pass with no rule of their own, for a test of what comes after the check.
func (self *pushFixture) passFormat2Rules() {
	self.t.Helper()
	self.engine.deps.Format2Rules = func(view *PushView) *EvsCheckRefusal { return nil }
}

// A creation of path as a versionless file (versioning 1), which only format 2 takes.
func (self *pushFixture) createVersionless(plan *sidecar.EvsPushPlan, labels ...string) {
	self.t.Helper()
	entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsEntryVersion{
		Version: plan.BaseVersion + 1, PushId: plan.PushId.Bytes(), BaseVersion: plan.BaseVersion, TimeMs: plan.TimeMs,
		Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), PaddedSize: 4096, SealedFields: []byte("sealed fields"),
		Versioning: uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS),
		Chain:      []*protocol.EvsLocator{{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: []byte("inline record")}},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{TokenPath: checkTestPath(labels...), EntryVersion: entryBytes})
}

// plan's request body built as format 2 and signed by the fixture's writer.
func (self *pushFixture) bodyFormat2(plan *sidecar.EvsPushPlan) *protocol.EvsPushRequest {
	self.t.Helper()
	built, err := sidecar.NewEvsStatementBuilder(checkTestSign(self.check.signingKey, self.check.signerId)).BuildFormat2(plan)
	if err != nil {
		self.t.Fatal(err)
	}
	return &protocol.EvsPushRequest{Statement: built.Statement.Bytes, Payload: built.Payload}
}

// repo/ as the cluster holds it, with its ETag.
func (self *pushFixture) repo() (*protocol.EvsRepoObject, string) {
	self.t.Helper()
	read, err := NewRepoCache(self.clock, self.settings).ReadFresh(self.ctx, self.cluster, self.check.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	return read.Object, read.Etag
}

// §19.11's line as the engine reads it: an absent file and an absent line observe, and so does a mode that is not
// exactly `on`. The keys of the rollout an older file may still carry say nothing.
func TestFormat2ModesTable(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	gate := NewFormat2Gate(host.ServiceHost())
	for _, c := range []struct {
		name  string
		file  string
		purge sidecar.Format2Mode
		drop  sidecar.Format2Mode
	}{
		{name: "an empty file", file: ""},
		{name: "no format2 line", file: "sidecar:\n  evs: {enabled: true, percent: 100}\n"},
		{name: "both on, as released", file: "sidecar:\n  format2: {purge: \"on\", drop: \"on\"}\n", purge: sidecar.Format2On, drop: sidecar.Format2On},
		{name: "both observing", file: "sidecar:\n  format2: {purge: observe, drop: observe}\n"},
		{name: "purge on", file: "sidecar:\n  format2: {purge: on}\n", purge: sidecar.Format2On},
		{name: "drop on", file: "sidecar:\n  format2: {drop: \"on\"}\n", drop: sidecar.Format2On},
		{name: "modes that are not on", file: "sidecar:\n  format2: {purge: \"On\", drop: delete}\n"},
		{name: "a rollout's keys", file: "sidecar:\n  format2: {enabled: false, networks: [], percent: 0, purge: on, drop: on}\n", purge: sidecar.Format2On, drop: sidecar.Format2On},
	} {
		if err := host.Gates.Set(c.file); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		wantPurge, wantDrop := cmp.Or(c.purge, sidecar.Format2Observe), cmp.Or(c.drop, sidecar.Format2Observe)
		if gate.PurgeMode() != wantPurge || gate.DropMode() != wantDrop {
			t.Errorf("%s: purge %s drop %s, want %s and %s", c.name, gate.PurgeMode(), gate.DropMode(), wantPurge, wantDrop)
		}
	}
}

// The engine keeps no answer of its own: the host's next read moves it at once, a file the reader refuses leaves the last
// good one, and a host with no gates, or none at all, observes.
func TestFormat2ModesFollowTheHostAndFailClosed(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(t.Context(), clock, nil, nil, nil)
	gate := NewFormat2Gate(host.ServiceHost())
	if gate.PurgeMode() != sidecar.Format2Observe || gate.DropMode() != sidecar.Format2Observe {
		t.Fatal("modes nobody set delete")
	}
	if err := host.Gates.Set("sidecar:\n  format2: {purge: on, drop: on}\n"); err != nil {
		t.Fatal(err)
	}
	if gate.PurgeMode() != sidecar.Format2On || gate.DropMode() != sidecar.Format2On {
		t.Fatal("the modes did not follow the host's read")
	}
	if err := host.Gates.Set("sidecar: [not, a, map"); err == nil {
		t.Fatal("the fake read a broken file")
	}
	if gate.PurgeMode() != sidecar.Format2On || gate.DropMode() != sidecar.Format2On {
		t.Fatal("a broken later read moved the modes")
	}
	if err := host.Gates.Set("sidecar:\n  format2: {purge: observe, drop: observe}\n"); err != nil {
		t.Fatal(err)
	}
	if gate.PurgeMode() != sidecar.Format2Observe || gate.DropMode() != sidecar.Format2Observe {
		t.Fatal("the switch back to observing did not reach the engine")
	}
	for name, closed := range map[string]Format2Gate{
		"no host":            NewFormat2Gate(nil),
		"a host of no gates": NewFormat2Gate(&sidecar.ServiceHost{}),
		"the closed gate":    ClosedFormat2Gate{},
	} {
		if closed.PurgeMode() != sidecar.Format2Observe || closed.DropMode() != sidecar.Format2Observe {
			t.Errorf("%s: deletes", name)
		}
	}
}

// With no stand-in for format 2's rules, EVS2-M10-06's own check the push, whatever sidecar.yml's line says: a
// versionless version riding inline breaks the citation rule and answers 409 VERSIONING, recorded, nothing committing and the repo not
// raised. A DROP's own rules are check_drop.go's (check_drop_test.go).
func TestFormat2PushIsCheckedByItsOwnRules(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.engine.deps.Format2Rules = nil
	plan := fixture.plan()
	fixture.createVersionless(plan, "a")
	_, etag := fixture.repo()
	recorder := fixture.post(fixture.token(fixture.check.signerId), fixture.bodyFormat2(plan))
	requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING)
	if head := fixture.head(); head.Version() != 0 || len(head.Head.GetRefused()) != sidecar.EvsRefusalByteCount {
		t.Fatalf("the citation rule's VERSIONING was not recorded, or the push committed: %v", head.Head)
	}
	if object, after := fixture.repo(); object.GetFormat() != sidecar.EvsRepoFormat1 || after != etag {
		t.Fatal("a refused format-2 push raised the repo")
	}
}

// A push that carries no format-2 value raises nothing, a body built by format 2's builder too.
func TestPushWithNoFormat2ValueRaisesNothing(t *testing.T) {
	fixture := newPushFixture(t, nil)
	_, etag := fixture.repo()
	closed := fixture.plan()
	fixture.create(closed, "a")
	fixture.requireCommitted(fixture.push(closed), 1)

	fixture.passFormat2Rules()
	plain := fixture.plan()
	fixture.create(plain, "b")
	fixture.requireCommitted(fixture.push(plain), 2)
	built := fixture.plan()
	fixture.create(built, "c")
	fixture.requireCommitted(fixture.post(fixture.token(fixture.check.signerId), fixture.bodyFormat2(built)), 3)
	if object, after := fixture.repo(); object.GetFormat() != sidecar.EvsRepoFormat1 || after != etag {
		t.Fatalf("a format-1 push raised the repo: format %d", object.GetFormat())
	}
}

// A deleting job whose composition named no modes reads its host's, and one on a host without gates does not start.
func TestDeletingJobsNeedTheirHostsModes(t *testing.T) {
	fake := sidecartest.NewFakeHost(t.Context(), sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), nil, nil, nil)
	sidecartest.RegisterEvsTwins(fake.Redis)
	host := fake.ServiceHost()
	if err := fake.Gates.Set("sidecar:\n  format2: {purge: on, drop: on}\n"); err != nil {
		t.Fatal(err)
	}
	sweep, err := NewSweep(host, &SweepDeps{})
	if err != nil || sweep.format2.PurgeMode() != sidecar.Format2On {
		t.Fatalf("a sweep that was named no modes: %v", err)
	}
	bare := *host
	bare.Gates = nil
	for name, start := range map[string]func() error{
		"purge":          func() error { _, err := newPurger(t.Context(), &bare, &PurgerDeps{}); return err },
		"sweep":          func() error { _, err := NewSweep(&bare, &SweepDeps{}); return err },
		"evacuation":     func() error { _, err := NewEvacuator(&bare, &EvacuatorDeps{}); return err },
		"drops' deletes": func() error { _, err := NewDropDelete(&bare, &DropDeleteDeps{}); return err },
	} {
		if err := start(); err == nil || !strings.Contains(err.Error(), "gates") {
			t.Errorf("the %s on a host without gates: %v", name, err)
		}
	}
}
