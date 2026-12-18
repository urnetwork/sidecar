// A local daemon exposes only the sponsor's inventory and the selected refs.
package main

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A single device with one held version.
type testUrEnclaveRelease struct {
	testUrEnclaveResolver
	list  sidecar.HarnessReleaseList
	filed atomic.Bool
}

// Other networks have no access to the inventory.
func (self *testUrEnclaveRelease) enclaveRelease(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveReleaseController, error) {
	if network != "work" {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return self, nil
}

// Return signed metadata for the resolved stable id.
func (self *testUrEnclaveRelease) Held(ctx context.Context, id sidecar.Id) (*sidecar.HarnessReleaseList, error) {
	if id != self.id {
		return nil, sidecar.ErrHarnessHoldUnavailable
	}
	return &self.list, nil
}

// Only the exact selection may request a separate approval.
func (self *testUrEnclaveRelease) Release(ctx context.Context, list *sidecar.HarnessReleaseList, refs []string, origin sidecar.SidecarActOrigin) error {
	if origin != sidecar.SidecarActConfirmed || !list.Matches("studio", self.id) || len(list.Held) != 1 ||
		*list.Held[0] != *self.list.Held[0] || !slices.Equal(refs, []string{self.list.Held[0].Ref}) {
		return sidecar.ErrSidecarGateDenied
	}
	self.filed.Store(true)
	return nil
}

// A listing, duplicate, wrong ref or declined request must never file.
func TestUrEnclaveReleaseExplicitRefs(t *testing.T) {
	held := &sidecar.HarnessHeldVersion{
		HarnessHoldVersion: sidecar.HarnessHoldVersion{RepoId: sidecar.NewId(), Path: "draft.md", Version: 7},
		PushId:             sidecar.NewId(), WriterId: sidecar.NewId(), AgentId: sidecar.NewId(), RunId: sidecar.NewId(),
		ProvenanceKnown: true, Attributed: true, Tainted: true,
	}
	held.Ref = held.HarnessHoldVersion.Ref()
	for _, sample := range []struct {
		refs    []string
		answer  string
		refused bool
	}{
		{},
		{refs: []string{held.Ref, held.Ref}, refused: true},
		{refs: []string{"unknown"}, refused: true},
		{refs: []string{held.Ref}, answer: "n"},
		{refs: []string{held.Ref}, answer: "y"},
	} {
		target := &testUrEnclaveRelease{}
		target.id = sidecar.NewId()
		target.list = sidecar.HarnessReleaseList{Name: "studio", EnclaveId: target.id, GuestId: sidecar.NewId(), Incarnation: 6,
			Version: 8, Egress: "auto", Held: []*sidecar.HarnessHeldVersion{held}}
		daemon := startTestControlDaemon(t, target, nil)
		cli, output, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{sample.answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := append([]string{"ur", "enclave", "release", "studio"}, sample.refs...)
		code := cli.main(t.Context(), append(args, "--network=work"))
		if (code != urExitOk) != sample.refused || target.filed.Load() != (sample.answer == "y") ||
			(tty.written.Len() != 0) != (sample.answer != "") {
			t.Fatalf("request %+v, code %d, filed %v, %s", sample, code, target.filed.Load(), stderr.String())
		}
		if !sample.refused && (!strings.Contains(output.String(), held.Ref) || !strings.Contains(output.String(), held.Path)) {
			t.Fatal("omitted the selected version", output.String())
		}
	}
}
