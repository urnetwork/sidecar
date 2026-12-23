// A local daemon exposes only the sponsor's inventory and the selected refs.
package main

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A single device with one held version.
type testUrEnclaveRelease struct {
	testUrEnclaveResolver
	list  sidecar.HarnessReleaseList
	reads atomic.Int32
	filed atomic.Bool
	// Closed once the person has approved the release, nil where they approve at once.
	approved chan struct{}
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
	self.reads.Add(1)
	return &self.list, nil
}

// Only the exact selection may request a separate approval.
func (self *testUrEnclaveRelease) Release(ctx context.Context, list *sidecar.HarnessReleaseList, refs []string, origin sidecar.SidecarActOrigin) error {
	if origin != sidecar.SidecarActConfirmed || !list.Matches("studio", self.id) || len(list.Held) != 1 ||
		*list.Held[0] != *self.list.Held[0] || !slices.Equal(refs, []string{self.list.Held[0].Ref}) {
		return sidecar.ErrSidecarGateDenied
	}
	self.filed.Store(true)
	if self.approved != nil {
		select {
		case <-self.approved:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// A person may take longer over the approval than any request to the daemon may take.
func TestUrEnclaveReleaseWaitsForItsPerson(t *testing.T) {
	held := &sidecar.HarnessHeldVersion{HarnessHoldVersion: sidecar.HarnessHoldVersion{RepoId: sidecar.NewId(), Path: "notes/plan.md", Version: 3},
		PushId: sidecar.NewId(), WriterId: sidecar.NewId(), AgentId: sidecar.NewId(), RunId: sidecar.NewId(), Tainted: true, ProvenanceKnown: true, Attributed: true}
	target := &testUrEnclaveRelease{approved: make(chan struct{})}
	target.id = sidecar.NewId()
	held.Ref = held.HarnessHoldVersion.Ref()
	target.list = sidecar.HarnessReleaseList{Name: "studio", EnclaveId: target.id, GuestId: sidecar.NewId(), Incarnation: 6,
		Version: 8, Egress: "auto", Held: []*sidecar.HarnessHeldVersion{held}}
	for _, method := range urEnclaveReleaseMethods(target) {
		if method.Long != (method.Name == urEnclaveReleaseMethod) {
			t.Errorf("%s is bounded as no wait for a person is: %t", method.Name, method.Long)
		}
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, output, stderr := newTestUrCli(daemon.socketPath)
	cli.settings.CallTimeout = 2 * time.Second
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	approving := time.AfterFunc(3*time.Second, func() { close(target.approved) })
	defer approving.Stop()
	if code := cli.main(t.Context(), []string{"ur", "enclave", "release", "studio", held.Ref, "--network=work"}); code != urExitOk ||
		!strings.Contains(output.String(), "Release submitted") {
		t.Fatalf("a release approved after three seconds ended with %d: %s%s", code, output.String(), stderr.String())
	}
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

// Both spellings read the same current inventory without a prompt or a write.
func TestUrEnclaveHeldMetadata(t *testing.T) {
	held := &sidecar.HarnessHeldVersion{HarnessHoldVersion: sidecar.HarnessHoldVersion{
		RepoId: sidecar.NewId(), Path: "draft.md", Version: 7,
	}, Waits: "your release of this version"}
	held.Ref = held.HarnessHoldVersion.Ref()
	target := &testUrEnclaveRelease{}
	target.id = sidecar.NewId()
	target.list = sidecar.HarnessReleaseList{Name: "studio", EnclaveId: target.id, GuestId: sidecar.NewId(), Incarnation: 6,
		Version: 8, Egress: "auto", Held: []*sidecar.HarnessHeldVersion{held}}
	daemon := startTestControlDaemon(t, target, nil)
	var first string
	for i, verb := range []string{"release", "held"} {
		cli, output, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) {
			t.Fatal("a metadata request prompted for confirmation")
			return nil, nil
		}
		args := []string{"ur", "enclave", verb, "studio", "--network=work"}
		if code := cli.main(t.Context(), args); code != urExitOk || target.reads.Load() != int32(i+1) || target.filed.Load() {
			t.Fatalf("%s returned %d after %d reads, filed %v, %s", verb, code, target.reads.Load(), target.filed.Load(), stderr.String())
		}
		if got := output.String(); !strings.Contains(got, held.Ref) || !strings.Contains(got, held.Path) ||
			!strings.Contains(got, "attribution unavailable  waits for your release of this version") || i != 0 && first != got {
			t.Fatalf("%s metadata %q, earlier %q", verb, got, first)
		} else {
			first = got
		}
	}
}

// A reference or mutation switch cannot select a release through the read command.
func TestUrEnclaveHeldRejectsSelection(t *testing.T) {
	target := &testUrEnclaveRelease{}
	target.id = sidecar.NewId()
	daemon := startTestControlDaemon(t, target, nil)
	for _, extra := range [][]string{{"ref"}, {"release", "ref"}, {"--yes"}, {"--force"}, {"--ref=ref"}} {
		cli, _, _ := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		args := append([]string{"ur", "enclave", "held", "studio", "--network=work"}, extra...)
		if code := cli.main(t.Context(), args); code == urExitOk || target.reads.Load() != 0 || target.filed.Load() || tty.written.Len() != 0 {
			t.Fatalf("invalid inventory request %v returned %d after %d reads", args, code, target.reads.Load())
		}
	}
}

// A missing network or mismatched name or id must not expose the inventory.
func TestUrEnclaveHeldRequiresCurrentTarget(t *testing.T) {
	for _, sample := range []struct {
		network string
		name    string
		replace bool
		reads   int32
	}{
		{network: "other", name: "studio"},
		{network: "work", name: "different", reads: 1},
		{network: "work", name: "studio", replace: true, reads: 1},
	} {
		target := &testUrEnclaveRelease{}
		target.id = sidecar.NewId()
		target.list = sidecar.HarnessReleaseList{Name: sample.name, EnclaveId: target.id, GuestId: sidecar.NewId(), Incarnation: 6, Version: 8, Egress: "auto"}
		if sample.replace {
			target.list.EnclaveId = sidecar.NewId()
		}
		daemon := startTestControlDaemon(t, target, nil)
		cli, output, _ := newTestUrCli(daemon.socketPath)
		args := []string{"ur", "enclave", "held", "studio", "--network=" + sample.network}
		if code := cli.main(t.Context(), args); code == urExitOk || output.Len() != 0 || target.reads.Load() != sample.reads || target.filed.Load() {
			t.Fatalf("mismatch %+v returned %d after %d reads with output %q", sample, code, target.reads.Load(), output.String())
		}
	}
}
