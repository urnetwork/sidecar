//go:build !ios_extension && !sidecar_http

// A verified history supplied entirely in memory. The read ledger checks
// that the container never even asks for the held bytes.
package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// A path with one untrusted version on top of a clean version.
type testHarnessHold struct {
	hold      *HarnessHold
	view      *HarnessHoldView
	path      HarnessHoldPath
	proof     *HarnessHoldWriter
	history   *EvsHistory
	read      []uint64
	changed   func()
	wrongPush bool
}

// The signed actor is independent of the enclave whose view we are reading.
func newTestHarnessHold() *testHarnessHold {
	repoId := testConfigId("notes repo")
	fileId, guest := testConfigId("studio enclave"), testConfigId("guest")
	writer, agent := testConfigId("device"), testConfigId("writer")
	member := testConfigId("sponsor")
	path := HarnessHoldPath{RepoId: repoId, Path: "notes/a.md"}
	newest := &EvsHistoryVersion{
		Version: 2, State: "kept", PushId: testConfigId("newer push"), SignerSidecarId: writer,
		Provenance: &EvsPushProvenance{State: EvsProvenanceVerified, AgentId: &agent, Tainted: true},
	}
	older := &EvsHistoryVersion{
		Version: 1, State: "kept", Created: true, PushId: testConfigId("older push"), SignerSidecarId: writer,
		Provenance: &EvsPushProvenance{State: EvsProvenanceUnattributed},
	}
	settings := &EnclaveSettingsRead{EnclaveId: fileId, Version: 8, WriterSidecarId: writer,
		File: &EnclaveSettingsFile{EnclaveId: fileId, Role: "agents", Name: "studio", Incarnations: []*EnclaveProvisionState{
			{Incarnation: 1, Step: EnclaveStepRunning, SidecarId: &guest},
		}}}
	test := &testHarnessHold{
		path: path, view: &HarnessHoldView{SponsorId: member, EnclaveId: fileId, DeviceId: guest, Incarnation: 1, Egress: "auto", Settings: settings},
		history: &EvsHistory{Path: path.Path, RefId: testConfigId("main"), HeadVersion: 4, Whole: true, Versions: []*EvsHistoryVersion{newest, older}},
		proof:   &HarnessHoldWriter{Path: path.Path, Version: newest.Version, RepoId: repoId, PushId: newest.PushId, WriterId: writer, AgentId: agent, RunId: testConfigId("writer run"), SponsorId: member},
	}
	test.hold = &HarnessHold{
		Observe: func(context.Context) (*HarnessHoldView, error) { return test.view, nil },
		Repo: func(id Id) HarnessHoldRepo {
			if id != repoId {
				return nil
			}
			return test
		},
		Writer: func(context.Context, Id, Id) (*HarnessHoldWriter, error) { return test.proof, nil },
	}
	return test
}

// Read only the main path's newest life with provenance, on the current head.
func (self *testHarnessHold) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if !args.Fresh || !args.NewestLife || !args.Provenance || args.Path != self.path.Path || args.RefId != nil || args.RefName != nil {
		return nil, ErrHarnessHoldUnavailable
	}
	return self.history, nil
}

// A changed host or push can be injected after selecting the visible version.
func (self *testHarnessHold) ReadVersion(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if !args.Fresh || !args.Provenance || !args.NoWait || args.Version == 0 || args.Path != self.path.Path || args.MaxByteCount <= 0 {
		return nil, ErrHarnessHoldUnavailable
	}
	self.read = append(self.read, args.Version)
	for _, version := range self.history.Versions {
		if version.Version != args.Version {
			continue
		}
		text := "older"
		if args.Version == 2 {
			text = "held text"
		}
		if _, err := io.WriteString(out, text); err != nil {
			return nil, err
		}
		if self.changed != nil {
			self.changed()
		}
		push := version.PushId
		if self.wrongPush {
			push = testConfigId("substitute push")
		}
		return &EvsFileInfo{
			Path: args.Path, RefId: self.history.RefId, Size: uint64(len(text)), Version: args.Version,
			PushId: push, SignerSidecarId: version.SignerSidecarId, Provenance: version.Provenance,
		}, nil
	}
	return nil, ErrEvsPathAbsent
}

// A fallback is visibly held. No bytes are taken from the concealed version.
func TestHarnessHeldVersionReadsAsPrevious(t *testing.T) {
	test := newTestHarnessHold()
	selected, data, err := test.hold.Read(t.Context(), test.path, 64)
	if err != nil || !selected.Held || !selected.Untrusted || string(data) != "older" || !slices.Equal(test.read, []uint64{1}) {
		t.Fatal("fallback", selected, string(data), test.read, err)
	}
	held, err := test.hold.Held(t.Context(), []HarnessHoldPath{test.path, test.path})
	if err != nil || len(held) != 1 || held[0].Version != 2 || !held[0].Attributed || !held[0].Tainted ||
		held[0].RunId != test.proof.RunId || len(test.read) != 1 {
		t.Fatal("metadata only", held, test.read, err)
	}
	test.view.Settings.File.Released = []*EnclaveReleasedVersion{{
		RepoId: test.path.RepoId, Path: test.path.Path, Version: 2, EffectKey: strings.Repeat("ab", 32),
	}}
	selected, data, err = test.hold.Read(t.Context(), test.path, 64)
	if err != nil || selected.Held || !selected.Untrusted || string(data) != "held text" || !slices.Equal(test.read, []uint64{1, 2}) {
		t.Fatal("exact release", selected, test.read, err)
	}
}

// Missing attribution stays held. A creation or a removal prevents the
// old file with the same path from being exposed as the current version.
func TestHarnessTaintedVersionHeldFromContainer(t *testing.T) {
	for _, stop := range []string{"creation", "removal", "unreadable"} {
		test := newTestHarnessHold()
		test.history.Versions[0].Provenance = nil
		switch stop {
		case "creation":
			test.history.Versions[0].Created = true
		case "removal":
			test.history.Versions[1].Removed = true
		case "unreadable":
			test.history.Versions[1].State = "dropped"
		}
		selected, data, err := test.hold.Read(t.Context(), test.path, 64)
		if err != nil || !selected.Held || selected.Visible != nil || data != nil || len(test.read) != 0 {
			t.Fatal(stop, selected, err)
		}
		held, err := test.hold.Held(t.Context(), []HarnessHoldPath{test.path})
		if err != nil || len(held) != 1 || held[0].ProvenanceKnown || held[0].Attributed {
			t.Fatal("unknown attributed", held, err)
		}
	}
}

// The isolated exception ends when an approved service can be dialed. The
// producing container exception requires proof from the same sponsor.
func TestHarnessHoldIsolationAndContainer(t *testing.T) {
	test := newTestHarnessHold()
	check := func(want bool) {
		t.Helper()
		selected, err := test.hold.Select(t.Context(), test.path)
		if err != nil || selected.Held != want || !selected.Untrusted {
			t.Fatal("selection", selected, err)
		}
	}
	test.view.Egress = "none"
	check(false)
	test.view.DialsServices = true
	check(true)
	test.proof.Container, test.proof.ReachesOut = true, true
	check(false)
	test.proof.Private = true
	check(true)
	test.proof.Private = false
	test.proof.SponsorId = testConfigId("other sponsor")
	check(true)
	test.proof.SponsorId = test.view.SponsorId
	test.proof.PushId = testConfigId("other push")
	check(true)
	test.hold.Writer = nil
	check(true)
}

// Even an approved selection is withdrawn on a changed identity, receipt
// or sponsor version. Too much data is refused before any is returned.
func TestHarnessHoldRechecksBeforeDelivery(t *testing.T) {
	test := newTestHarnessHold()
	test.changed = func() { test.view.Settings.Version++ }
	if _, data, err := test.hold.Read(t.Context(), test.path, 64); !errors.Is(err, ErrHarnessHoldUnavailable) || data != nil {
		t.Fatal("changed settings", err)
	}
	test.changed = nil
	test.wrongPush = true
	if _, data, err := test.hold.Read(t.Context(), test.path, 64); !errors.Is(err, ErrHarnessHoldUnavailable) || data != nil {
		t.Fatal("changed push", err)
	}
	test.wrongPush = false
	if _, data, err := test.hold.Read(t.Context(), test.path, 1); !errors.Is(err, ErrEvsReadTooLarge) || data != nil {
		t.Fatal("oversize", err)
	}
	test.view.DeviceId = testConfigId("replacement")
	if _, err := test.hold.Select(t.Context(), test.path); !errors.Is(err, ErrHarnessHoldUnavailable) {
		t.Fatal("replacement", err)
	}
}
