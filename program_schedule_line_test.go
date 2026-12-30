//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Two devices change one schedule before either has read the other's change (DESIGN-COMPUTE §29.10, choice 224). Whatever the
// order in which a reader meets the entries, the same change stands, and the vault's other schedule stays proved.
func TestProgramScheduleTwoChangesOfOneVersion(t *testing.T) {
	type versions = []*programScheduleVersion
	after := func(previous *programScheduleVersion, pushed int64, change func(version *programScheduleVersion)) *programScheduleVersion {
		version := &programScheduleVersion{entryId: NewId(), writer: NewId(), writtenMillis: pushed, pushTimeMillis: pushed,
			body: proto.Clone(previous.body).(*protocol.ProgramScheduleBody)}
		version.body.Replaces = previous.entryId.Bytes()
		change(version)
		return version
	}
	off := func(version *programScheduleVersion) { version.body.State = programScheduleStateOff }
	pause := func(version *programScheduleVersion) { version.body.State = programScheduleStatePaused }
	narrow := func(version *programScheduleVersion) { version.body.CatchUpMinutes-- }
	ask := func(version *programScheduleVersion) {
		version.actionId, version.body.State, version.body.ApprovalId = make([]byte, sha256.Size), programScheduleStateActive, NewId().Bytes()
		version.body.Trigger = "daily 08:00"
	}
	approve := func(version *programScheduleVersion) {
		ask(version)
		version.approved = true
	}
	claims := func(previous *programScheduleVersion, pushed, at int64) *programScheduleVersion {
		return after(previous, pushed, func(version *programScheduleVersion) {
			version.writer, version.enclaveWriter = recordIdOf(version.body.GetRunnerSidecarId()), true
			version.body.LastTimeMillis, version.body.LastRunId, version.body.LastOutcome = at, NewId().Bytes(), ProgramScheduleRunning
		})
	}
	for _, c := range []struct {
		name string
		// what the vault has beside the activation, and the one of them that stands
		more func(base *programScheduleVersion) (versions, *programScheduleVersion)
		// the schedule is off by what an overtaken device did last
		stopped bool
		// the time up to which it ran, and today's runs
		last  int64
		count int
	}{
		{name: "off after an approval", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			turned := after(base, 310, off)
			return versions{after(base, 300, approve), turned}, turned
		}},
		{name: "paused after an approval", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			paused := after(base, 310, pause)
			return versions{after(base, 300, approve), paused}, paused
		}},
		{name: "off after a pause", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			turned := after(base, 310, off)
			return versions{after(base, 300, pause), turned}, turned
		}},
		{name: "narrowed after an approval", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			approved := after(base, 300, approve)
			return versions{approved, after(base, 310, narrow)}, approved
		}},
		{name: "narrowed before an approval", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			narrowed := after(base, 300, narrow)
			return versions{narrowed, after(base, 310, approve)}, narrowed
		}},
		{name: "narrowed after an approval that was narrowed itself", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			approved := after(base, 300, approve)
			narrowed := after(approved, 310, narrow)
			return versions{approved, narrowed, after(base, 320, narrow)}, narrowed
		}},
		{name: "two approvals", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			first := after(base, 300, approve)
			return versions{after(base, 310, approve), first}, first
		}},
		{name: "two approvals of one moment", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			one, other := after(base, 300, approve), after(base, 300, approve)
			if one.entryId.Cmp(other.entryId) < 0 {
				return versions{one, other}, one
			}
			return versions{one, other}, other
		}},
		{name: "one that is not in the log yet", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			first := after(base, 310, approve)
			return versions{first, after(base, math.MaxInt64, func(version *programScheduleVersion) {
				approve(version)
				version.writtenMillis = 300
			})}, first
		}},
		{name: "three changes", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			turned := after(base, 320, off)
			return versions{after(base, 300, approve), after(base, 310, narrow), turned}, turned
		}},
		{name: "one that nobody approved", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			approved := after(base, 310, approve)
			return versions{after(base, 300, ask), approved}, approved
		}},
		{name: "wider under the old approval", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			approved := after(base, 310, approve)
			return versions{after(base, 300, func(version *programScheduleVersion) { version.body.CatchUpMinutes++ }), approved}, approved
		}},
		{name: "two that nobody approved", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			return versions{after(base, 300, ask), after(base, 310, ask)}, base
		}},
		{name: "changed further on both", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			first, second := after(base, 300, approve), after(base, 310, approve)
			further := after(first, 320, narrow)
			return versions{first, second, further, after(second, 330, narrow)}, further
		}},
		{name: "off on the overtaken one", stopped: true, more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			first, second := after(base, 300, approve), after(base, 310, approve)
			return versions{first, second, after(second, 320, off)}, first
		}},
		{name: "off on the overtaken one, then approved again", more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			first, second := after(base, 300, approve), after(base, 310, approve)
			again := after(first, 330, approve)
			return versions{first, second, after(second, 320, off), again}, again
		}},
		{name: "a run on the overtaken one", last: 312, count: 1, more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			second := after(base, 310, approve)
			turned := after(base, 320, off)
			return versions{second, claims(second, 312, 312), turned}, turned
		}},
		{name: "two changes beside a run", last: 200, count: 1, more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			first := after(base, 300, approve)
			return versions{claims(base, 200, 200), first, after(base, 310, approve)}, first
		}},
		{name: "the runner that a change replaced had its run", last: 200, count: 2, more: func(base *programScheduleVersion) (versions, *programScheduleVersion) {
			moved := after(base, 210, func(version *programScheduleVersion) {
				approve(version)
				version.body.RunnerSidecarId = NewId().Bytes()
			})
			claimed := claims(moved, 220, 200)
			return versions{claims(base, 205, 200), moved, claimed}, claimed
		}},
	} {
		_, base, _, _ := testProgramRunnerChain()
		base.pushTimeMillis = 100
		_, other, _, _ := testProgramRunnerChain()
		more, stands := c.more(base)
		for _, order := range testProgramVersionOrders(append(versions{base}, more...)) {
			catalog := &programScheduleCatalog{complete: true, versions: append(versions{other}, order...)}
			history, err := catalog.history()
			if err != nil {
				t.Fatalf("%s: no schedule of the vault opens: %v", c.name, err)
			}
			head := history.heads[recordIdOf(base.body.GetScheduleId())]
			state := stands.body.GetState()
			if c.stopped {
				state = programScheduleStateOff
			}
			if head.entryId != stands.entryId || head.body.GetState() != state || !bytes.Equal(head.body.GetApprovalId(), stands.body.GetApprovalId()) ||
				head.uncheckedWriter != (Id{}) {
				t.Fatalf("%s: the schedule stands as %v, not as %v", c.name, head.body, stands.body)
			}
			if history.heads[recordIdOf(other.body.GetScheduleId())] != other {
				t.Fatalf("%s: the other schedule is lost", c.name)
			}
			if last := history.lastTime(head); last.UnixMilli() != c.last {
				t.Fatalf("%s: it ran up to %d, not up to %d", c.name, last.UnixMilli(), c.last)
			}
			if count, _, err := history.usage(recordIdOf(base.body.GetProgramId()), time.UnixMilli(400), nil); err != nil || count != c.count {
				t.Fatalf("%s: %d runs today, not %d, %v", c.name, count, c.count, err)
			}
			if len(history.entries) == len(catalog.versions) {
				t.Fatalf("%s: nothing was overtaken", c.name)
			}
		}
	}

	// what an enclave signs that is no run of its schedule stands for nothing beside a change either
	_, base, _, _ := testProgramRunnerChain()
	catalog := &programScheduleCatalog{complete: true, versions: versions{base, after(base, 300, approve), after(base, 310, func(version *programScheduleVersion) {
		off(version)
		version.writer, version.enclaveWriter = recordIdOf(version.body.GetRunnerSidecarId()), true
	})}}
	if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
		t.Fatalf("an enclave's own change of the schedule: %v", err)
	}
}

// Of two changes that both give the schedule new terms, one takes part only with the signed yes of the person whose device
// wrote it, to the very terms that it says. What becomes of the device that gave the yes, and what a reader knows of it, takes
// that yes from nobody: else the order would change later, and with it the change that stands.
func TestProgramScheduleChangeBesideAnotherNeedsItsOwnApproval(t *testing.T) {
	for name, spoil := range map[string]func(fixture *testTemplateHistory, version *RecordReadEntry, answer *RecordReadEntry){
		"": nil,
		"another's signature": func(fixture *testTemplateHistory, version *RecordReadEntry, answer *RecordReadEntry) {
			forged := &bridge.Signed{}
			if err := proto.Unmarshal(answer.Body, forged); err != nil {
				t.Fatal(err)
			}
			forged.Signature[0] ^= 1
			answer.Body = testConfigMarshal(t, forged)
		},
		"no yes": func(fixture *testTemplateHistory, version *RecordReadEntry, answer *RecordReadEntry) {
			answer.State = RecordEntryErased
		},
		"other terms": func(fixture *testTemplateHistory, version *RecordReadEntry, answer *RecordReadEntry) {
			body := &protocol.ProgramScheduleBody{}
			if err := proto.Unmarshal(version.Body, body); err != nil {
				t.Fatal(err)
			}
			body.Trigger = "every 5 minutes"
			version.Body = testConfigMarshal(t, body)
		},
		"its approver's device is taken out since": func(fixture *testTemplateHistory, version *RecordReadEntry, answer *RecordReadEntry) {
			net := fixture.net
			net.mustPost(fixture.sponsor, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(fixture.phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
			fixture.auth = newConfigRecordAuth(net.log.State(), fixture.at)
			for _, held := range answer.Copies {
				// the state of that time is gone, as after the next base
				held.AuthPin = nil
			}
		},
		"its answer is by a device that this reader never judged": func(fixture *testTemplateHistory, version *RecordReadEntry, answer *RecordReadEntry) {
			log := fixture.log
			log.withApart, log.apart = log.ordered, []*RecordReadEntry{answer}
			log.ordered = slices.DeleteFunc(slices.Clone(log.ordered), func(entry *RecordReadEntry) bool { return entry == answer })
			answer.Right = RecordEntryRightUnchecked
		},
	} {
		fixture := newTestTemplateHistory(t)
		change := func(replaces []byte) (*RecordReadEntry, *RecordReadEntry) {
			approvalId, action := fixture.approve(fixture.net.member, fixture.sponsor, fixture.phone, fixture.terms)
			answer := fixture.log.ordered[len(fixture.log.ordered)-1]
			selected := fixture.version.Program.Template.Selection
			return fixture.add(fixture.sponsor, NewId(), RecordKindProgramSchedule, RecordSourceApprover, testConfigMarshal(t, &protocol.ProgramScheduleBody{
				ProgramId: fixture.version.Program.Id.Bytes(), ScheduleId: selected.ScheduleId.Bytes(), Replaces: replaces,
				ManifestSha256: bytes.Clone(fixture.terms.Schedule.ManifestSha256[:]), ApprovalId: approvalId.Bytes(), State: programScheduleStateActive,
				RunnerSidecarId: fixture.runner.sidecarId.Bytes(), Trigger: selected.Schedule, Zone: selected.Zone, CatchUpMinutes: 30, PauseLimitMinutes: 60,
			}), action), answer
		}
		base, _ := change(nil)
		first, answer := change(base.EntryId.Bytes())
		second, _ := change(base.EntryId.Bytes())
		want := first
		if spoil != nil {
			spoil(fixture, first, answer)
			if !strings.HasPrefix(name, "its ") {
				want = second
			}
		}
		catalog := &programScheduleCatalog{complete: true}
		for _, entry := range fixture.log.ordered {
			if entry.Kind() == RecordKindProgramSchedule {
				catalog.versions = append(catalog.versions, programThreadScheduleEntry(entry))
			}
		}
		programScheduleApprovals(fixture.auth, fixture.log, catalog.versions)
		heads, err := catalog.heads()
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if head := heads[fixture.version.Program.Template.Selection.ScheduleId]; head == nil || head.entryId != want.EntryId {
			t.Fatalf("%q: another change stands", name)
		}
	}
}
