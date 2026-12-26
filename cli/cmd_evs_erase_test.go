// ur evs erase and ur evs erasures (§11.12's file and holders rows; STORE-4): the preview goes to the terminal, the path
// and the word typed there send the one confirmed erasure, anything else typed, no terminal or --dry-run erases nothing,
// only the erasure is a Confirm method, both erase methods get the caller's pid, by which the daemon refuses an agent's,
// and the listing names each device that may still hold a copy, with the copies no device reports. What an erasure
// destroys is the root's (evs_file_erase_test.go).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon target that erases a repo's files, as a test sets it.
type testUrEvsEraseTarget struct {
	testUrDaemonTarget
	reply    *urEvsErasePreviewReply
	listed   *urEvsErasuresReply
	refuse   error
	pids     []int
	previews []*urEvsEraseParams
	erasures []*urEvsEraseParams
}

func (self *testUrEvsEraseTarget) evsErasePreview(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasePreviewReply, error) {
	self.pids = append(self.pids, pid)
	if self.refuse != nil {
		return nil, self.refuse
	}
	self.previews = append(self.previews, params)
	return self.reply, nil
}

func (self *testUrEvsEraseTarget) evsErase(ctx context.Context, params *urEvsEraseParams, pid int) (*urEvsErasure, error) {
	self.pids = append(self.pids, pid)
	self.erasures = append(self.erasures, params)
	return &urEvsErasure{ErasureId: sidecar.NewId().String(), State: sidecar.SidecarErasureDone}, nil
}

func (self *testUrEvsEraseTarget) evsErasures(ctx context.Context, params *urEvsEraseParams) (*urEvsErasuresReply, error) {
	return self.listed, nil
}

func TestEvsEraseAsksForThePathAndTheWord(t *testing.T) {
	previewId, tablet := sidecar.NewId(), sidecar.NewId()
	target := &testUrEvsEraseTarget{reply: &urEvsErasePreviewReply{
		PreviewId: previewId.String(), Path: "team/plan.md", Route: string(sidecar.EvsFileEraseHistory), VersionCount: 3, FreedBytes: 4096, SealedBytes: 64,
		Holders: []*urEvsEraseHolder{{SidecarId: tablet.String(), Name: "Tablet"}},
	}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	repoId := sidecar.NewId().String()
	args := []string{"ur", "evs", "erase", repoId, "team/plan.md", "--ref=drafts"}
	if code := cli.main(t.Context(), append(args, "--dry-run")); code != urExitOk || len(target.erasures) != 0 ||
		!strings.Contains(stdout.String(), "3 version(s)") || !strings.Contains(stdout.String(), "Tablet ("+tablet.String()+"), no sync known") ||
		!strings.Contains(stdout.String(), sidecar.SidecarErasureUnknownCopies) {
		t.Fatalf("a dry run: exit %d, %d erasures: %s %s", code, len(target.erasures), stdout.String(), stderr.String())
	}
	if asked := target.previews[0]; asked.RepoId != repoId || asked.Ref != "drafts" || asked.Path != "team/plan.md" {
		t.Fatalf("the preview's params %+v", asked)
	}
	cli.openTty = func() (urTty, error) { return nil, os.ErrNotExist }
	if code := cli.main(t.Context(), args); code != urExitFailed || len(target.erasures) != 0 {
		t.Fatalf("with no terminal: exit %d", code)
	}
	for _, lines := range [][]string{{"team/plan"}, {"team/plan.md", "yes"}, {"y"}, {"team/plan.md", ""}} {
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), args); code != urExitFailed || len(target.erasures) != 0 {
			t.Fatalf("typed %q: exit %d, %d erasures", lines, code, len(target.erasures))
		}
	}
	tty := &testTty{lines: []string{"team/plan.md", "erase"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	stdout.Reset()
	if code := cli.main(t.Context(), args); code != urExitOk || len(target.erasures) != 1 || !strings.Contains(stdout.String(), "team/plan.md is erased") {
		t.Fatalf("typed whole: exit %d, %d erasures: %s %s", code, len(target.erasures), stdout.String(), stderr.String())
	}
	if erase := target.erasures[0]; erase.RepoId != repoId || erase.PreviewId != previewId.String() || erase.ConfirmPath != "team/plan.md" || erase.ConfirmWord != sidecar.EvsFileEraseConfirmWord {
		t.Fatalf("the erasure's params %+v", erase)
	}
	if !strings.Contains(tty.written.String(), "Tablet") || !strings.Contains(tty.written.String(), sidecar.SidecarErasureUnknownCopies) {
		t.Fatalf("the terminal was not told who keeps a copy: %q", tty.written.String())
	}
	for _, pid := range target.pids {
		if pid != os.Getpid() {
			t.Fatalf("the daemon was given caller %d of %d", pid, os.Getpid())
		}
	}
	// the daemon's refusal, an agent's caller among them, ends the command before anything is asked
	target.refuse = errUrEvsEraseHarness
	cli.openTty = func() (urTty, error) { t.Fatal("asked after a refusal"); return nil, nil }
	if code := cli.main(t.Context(), args); code != urExitFailed || !strings.Contains(stderr.String(), errUrEvsEraseHarness.Error()) || len(target.erasures) != 1 {
		t.Fatalf("under an agent: exit %d: %s", code, stderr.String())
	}
}

// A file whose name holds a control is erased by the name the question shows: no terminal shows the name itself, and what
// it shows for one that is not quoted could be another file's.
func TestEvsEraseTakesAPathATerminalDoesNotShow(t *testing.T) {
	const path = "team/secret\x1b[2K\nteam/plan.md"
	target := &testUrEvsEraseTarget{reply: &urEvsErasePreviewReply{PreviewId: sidecar.NewId().String(), Path: path, VersionCount: 1}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	args := []string{"ur", "evs", "erase", sidecar.NewId().String(), path}
	const shown = `"team/secret\x1b[2K\nteam/plan.md"`
	for _, lines := range [][]string{{"team/plan.md", "erase"}, {"team/secret[2K", "erase"}} {
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), args); code != urExitFailed || len(target.erasures) != 0 {
			t.Fatalf("typed %q: exit %d, %d erasures", lines, code, len(target.erasures))
		}
	}
	tty := &testTty{lines: []string{shown, "erase"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || len(target.erasures) != 1 {
		t.Fatalf("typed as shown: exit %d, %d erasures: %s", code, len(target.erasures), stderr.String())
	}
	if target.erasures[0].ConfirmPath != path {
		t.Errorf("the daemon was given %q", target.erasures[0].ConfirmPath)
	}
	if !strings.Contains(tty.written.String(), shown+": ") || !strings.Contains(stdout.String(), shown+" is erased") {
		t.Errorf("the name is shown as %q and %q", tty.written.String(), stdout.String())
	}
}

// Only the erasure is a Confirm method, and a target that runs no Sidecar serves none of the three.
func TestEvsEraseMethodsConfirm(t *testing.T) {
	confirm := map[string]bool{}
	for _, method := range urEvsEraseMethods(&testUrEvsEraseTarget{}) {
		confirm[method.Name] = method.Confirm
	}
	if len(confirm) != 3 || !confirm[urMethodEvsErase] || confirm[urMethodEvsErasePreview] || confirm[urMethodEvsErasures] {
		t.Fatalf("the methods' confirm flags: %v", confirm)
	}
	if methods := urEvsEraseMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Fatal("a target with no sidecar serves the erase methods")
	}
	if err := (&urDaemonNetwork{noSidecar: "signed out"}).evsEraseCaller(t.Context(), "", 1); err == nil || errors.Is(err, errUrEvsEraseHarness) {
		t.Fatalf("a daemon with no sidecar judges a caller: %v", err)
	}
}

func TestEvsErasuresNamesWhoMayHoldACopy(t *testing.T) {
	laptop, tablet, phone := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	target := &testUrEvsEraseTarget{listed: urEvsErasuresOf([]*sidecar.SidecarErasure{
		{
			ErasureId: sidecar.NewId(), State: sidecar.SidecarErasureRewriting, Finish: at.Add(26 * time.Hour), Path: "team/plan.md", ErasedAt: at, EraserSidecarId: laptop,
			HoldersKnown: true, Holders: []*sidecar.SidecarErasureHolder{{SidecarId: tablet, LastSync: at.Add(-time.Hour)}, {SidecarId: phone, Removed: true}},
		},
		{ErasureId: sidecar.NewId(), State: sidecar.SidecarErasureDone, ErasedAt: at, HoldersKnown: true},
		{ErasureId: sidecar.NewId(), State: sidecar.SidecarErasureDone, ErasedAt: at},
		{ErasureId: sidecar.NewId(), State: sidecar.SidecarErasureWaiting, Path: "team/cut.md", EraserSidecarId: laptop, NextTry: at.Add(time.Hour)},
		{ErasureId: sidecar.NewId(), State: sidecar.SidecarErasureStalled, Path: "team/left.md", EraserSidecarId: phone, ErasedAt: at},
		{ErasureId: sidecar.NewId(), State: sidecar.SidecarErasureStalled, EraserSidecarId: tablet, ErasedAt: at},
	}, map[sidecar.Id]string{laptop: "Laptop", tablet: "Tablet"})}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	args := []string{"ur", "evs", "erasures", sidecar.NewId().String()}
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{
		"team/plan.md, erasure ", "2026-12-22 10:00:00Z by Laptop: no version is served; the store starts deleting them by 2026-12-23 12:00:00Z",
		"Tablet (" + tablet.String() + "), last known sync 2026-12-22 09:00:00Z\n",
		phone.String() + ", no sync known, access removed: it will not sync again\n",
		"every device that could read it has read past the erasure since, and UR deletes its copies there as that sync ends\n",
		" by Laptop: waiting, next try 2026-12-22 11:00:00Z\n  its content is not destroyed yet\n",
		": stalled; ur evs erasures on a repo admin's device goes on with it; if it stays stalled there, erase the path again, which erases the file there now too\n",
		" by Tablet: stalled; a device of the person who erased it ends it by itself once one is online, as does any other device that may finish it\n",
		"which devices have synced since is not known now", sidecar.SidecarErasureUnknownCopies,
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the listing lacks %q: %s", want, stdout.String())
		}
	}
	stdout.Reset()
	if code := cli.main(t.Context(), append(args, "--json")); code != urExitOk {
		t.Fatalf("--json: exit %d: %s", code, stderr.String())
	}
	reply := &urEvsErasuresReply{}
	if err := json.Unmarshal([]byte(stdout.String()), reply); err != nil || len(reply.Erasures) != 6 || len(reply.Erasures[0].Holders) != 2 ||
		reply.Erasures[0].Holders[0].SidecarId != tablet.String() || reply.UnknownCopies != sidecar.SidecarErasureUnknownCopies {
		t.Fatalf("--json: %s: %v", stdout.String(), err)
	}
}

// An erasure and a repo's name whose work takes longer than a call may take still end well: the daemon's methods have no
// request bound and stop once their caller leaves, so only ur's connection is under CallTimeout.
func TestEvsEraseAndNameOutlastTheCallTimeout(t *testing.T) {
	const callTimeout = 2 * time.Second
	for _, method := range append(urEvsEraseMethods(&testUrEvsEraseTarget{}), urEvsNameMethods(&testUrEvsNameTarget{})...) {
		if want := method.Name == urMethodEvsErase || method.Name == urMethodEvsName; method.Long != want {
			t.Errorf("%s is long: %t", method.Name, method.Long)
		}
	}
	// it starts after the caller's own timeout did, so the answer comes when that has passed
	slow := func(answer any) func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		return func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			work, cancel := context.WithTimeout(ctx, callTimeout+callTimeout/2)
			defer cancel()
			<-work.Done()
			return answer, ctx.Err()
		}
	}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodEvsErasePreview, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urEvsErasePreviewReply{PreviewId: sidecar.NewId().String(), Path: "plan.md", Route: string(sidecar.EvsFileEraseHistory), VersionCount: 1}, nil
			}},
			{Name: urMethodEvsErase, Confirm: true, Long: true, Handler: slow(&urEvsErasure{ErasureId: sidecar.NewId().String(), State: sidecar.SidecarErasureDone})},
			{Name: urMethodEvsName, Confirm: true, Long: true, Handler: slow(struct{}{})},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	repoId := sidecar.NewId().String()
	for _, row := range []struct {
		args    []string
		answers []string
		said    string
	}{
		{[]string{"ur", "evs", "erase", repoId, "plan.md"}, []string{"plan.md", sidecar.EvsFileEraseConfirmWord}, "plan.md is erased"},
		{[]string{"ur", "evs", "name", repoId, "notes"}, []string{"y"}, `is "notes" now`},
	} {
		cli, stdout, stderr := newTestUrCli(started.socketPath)
		cli.settings.CallTimeout = callTimeout
		tty := &testTty{lines: row.answers}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), row.args); code != urExitOk || !strings.Contains(stdout.String(), row.said) {
			t.Errorf("%q: %d, %q, %q", row.args, code, stdout.String(), stderr.String())
		}
	}
}
