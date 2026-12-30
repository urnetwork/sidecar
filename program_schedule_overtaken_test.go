//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"math"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The device whose change of a schedule another device's overtook says so, with when it made its own and whose stands, in
// whatever order it reads the entries, until a change that had read both, or its own next one (DESIGN-COMPUTE §29.10, choice
// 224). No other device says anything.
func TestProgramScheduleSaysWhatWasOvertaken(t *testing.T) {
	type versions = []*programScheduleVersion
	laptop, phone := NewId(), NewId()
	after := func(previous *programScheduleVersion, writer Id, pushed int64, change func(version *programScheduleVersion)) *programScheduleVersion {
		version := &programScheduleVersion{entryId: NewId(), writer: writer, writtenMillis: pushed - 5, pushTimeMillis: pushed,
			body: proto.Clone(previous.body).(*protocol.ProgramScheduleBody)}
		version.body.Replaces = previous.entryId.Bytes()
		change(version)
		return version
	}
	off := func(version *programScheduleVersion) { version.body.State = programScheduleStateOff }
	pause := func(version *programScheduleVersion) { version.body.State = programScheduleStatePaused }
	ask := func(version *programScheduleVersion) {
		version.actionId, version.body.State, version.body.ApprovalId = make([]byte, sha256.Size), programScheduleStateActive, NewId().Bytes()
		version.body.Trigger = "daily 08:00"
	}
	approve := func(version *programScheduleVersion) {
		ask(version)
		version.approved = true
	}
	later := func(version *programScheduleVersion) {
		approve(version)
		version.body.Trigger = "daily 09:00"
	}
	claims := func(previous *programScheduleVersion, pushed int64) *programScheduleVersion {
		return after(previous, recordIdOf(previous.body.GetRunnerSidecarId()), pushed, func(version *programScheduleVersion) {
			version.enclaveWriter = true
			version.body.LastTimeMillis, version.body.LastRunId, version.body.LastOutcome = pushed, NewId().Bytes(), ProgramScheduleRunning
		})
	}
	for _, c := range []struct {
		name string
		// what the vault has beside the activation
		more func(base *programScheduleVersion) versions
		// when the laptop made the change that it tells of, 0 for none, and the device whose change stands
		told   int64
		stands Id
	}{
		{name: "off on the phone", told: 295, stands: phone, more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, 300, approve), after(base, phone, 310, off)}
		}},
		{name: "off on the laptop", more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, 310, off), after(base, phone, 300, approve)}
		}},
		{name: "the phone's was first", told: 305, stands: phone, more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, 310, later), after(base, phone, 300, approve)}
		}},
		{name: "one that is not in the log yet", told: math.MaxInt64 - 5, stands: phone, more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, math.MaxInt64, later), after(base, phone, 300, approve)}
		}},
		{name: "beside a run", told: 305, stands: phone, more: func(base *programScheduleVersion) versions {
			return versions{claims(base, 290), after(base, laptop, 310, later), after(base, phone, 300, approve)}
		}},
		{name: "after a run that the phone hadn't read", told: 305, stands: phone, more: func(base *programScheduleVersion) versions {
			ran := claims(base, 290)
			return versions{ran, after(ran, laptop, 310, later), after(base, phone, 300, func(version *programScheduleVersion) {
				approve(version)
				version.body.RunnerSidecarId = phone.Bytes()
			})}
		}},
		{name: "the laptop's last one of two", told: 315, stands: phone, more: func(base *programScheduleVersion) versions {
			first := after(base, laptop, 310, later)
			return versions{first, after(first, laptop, 320, pause), after(base, phone, 300, approve)}
		}},
		{name: "none that can stand", told: 295, more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, 300, ask), after(base, phone, 310, ask)}
		}},
		{name: "both the same", more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, 310, off), after(base, phone, 300, off)}
		}},
		{name: "both the same terms", more: func(base *programScheduleVersion) versions {
			return versions{after(base, laptop, 310, approve), after(base, phone, 300, approve)}
		}},
		{name: "off by the laptop's own", more: func(base *programScheduleVersion) versions {
			first := after(base, laptop, 310, later)
			return versions{first, after(first, laptop, 320, off), after(base, phone, 300, approve)}
		}},
		{name: "changed on the phone before it read the laptop's", told: 315, stands: phone, more: func(base *programScheduleVersion) versions {
			stands := after(base, phone, 300, approve)
			return versions{stands, after(base, laptop, 320, later), after(stands, phone, 330, pause)}
		}},
		{name: "a run since", told: 305, stands: phone, more: func(base *programScheduleVersion) versions {
			stands := after(base, phone, 300, approve)
			return versions{stands, after(base, laptop, 310, later), claims(stands, 330)}
		}},
		{name: "changed on the phone after a run that came later", more: func(base *programScheduleVersion) versions {
			stands := after(base, phone, 300, approve)
			ran := claims(stands, 330)
			return versions{stands, after(base, laptop, 310, later), ran, after(ran, phone, 340, pause)}
		}},
		{name: "changed on the laptop since", more: func(base *programScheduleVersion) versions {
			stands := after(base, phone, 300, approve)
			return versions{stands, after(base, laptop, 310, later), after(stands, laptop, 330, later)}
		}},
	} {
		_, base, _, _ := testProgramRunnerChain()
		base.writer, base.pushTimeMillis = laptop, 100
		_, other, _, _ := testProgramRunnerChain()
		other.writer = laptop
		schedule := recordIdOf(base.body.GetScheduleId())
		for _, order := range testProgramVersionOrders(append(versions{base}, c.more(base)...)) {
			catalog := &programScheduleCatalog{complete: true, versions: append(versions{other}, order...)}
			history, err := catalog.history()
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			told := catalog.overtakenChanges(laptop, history.heads)
			if c.told == 0 {
				if len(told) != 0 {
					t.Fatalf("%s: the laptop says %+v", c.name, told[schedule])
				}
				continue
			}
			device := ""
			if c.stands != (Id{}) {
				device = c.stands.String()
			}
			if said := told[schedule]; len(told) != 1 || said == nil || !said.Time.Equal(time.UnixMilli(c.told)) || said.Device != device {
				t.Fatalf("%s: the laptop says %+v, not %d and %q", c.name, said, c.told, device)
			}
			if told := catalog.overtakenChanges(NewId(), history.heads); len(told) != 0 {
				t.Fatalf("%s: a device that changed nothing says %+v", c.name, told[schedule])
			}
		}
	}
}
