// ur history (EVS2-M10-23): each part reaches its method over a target that hosts a Sidecar, the daemon's refusal
// printed; a cancel asks on the terminal before anything is sent, and with no terminal sends nothing; the drop and the
// cancel are Confirm methods, which only a control session a person answered for runs, so no agent's session reaches
// them; and the dry run's, the drop's and the listing's lines. What the drop does against evs is the root's
// (evs_drop_push_test.go).

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestHistoryReachesTheDaemonsMethods(t *testing.T) {
	repoId := sidecar.NewId()
	target := &testUrEvsTarget{err: errors.New("the evs client is not up")}
	daemon := startTestControlDaemon(t, target, nil)
	for _, args := range [][]string{
		{"ur", "history", "drop", repoId.String() + ":notes/plan.md", "--dry-run"},
		{"ur", "history", "drop", repoId.String() + ":notes/plan.md", "--detach"},
		{"ur", "history", "drops", repoId.String()},
	} {
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(context.Background(), args); code == urExitOk || !strings.Contains(stderr.String(), "the evs client is not up") {
			t.Errorf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "history", "drop", "not-a-repo:a.txt"}); code == urExitOk || !strings.Contains(stderr.String(), "is no repo id") {
		t.Errorf("a bad repo id: exit %d: %s", code, stderr.String())
	}
	cli, _, stderr = newTestUrCli(daemon.socketPath)
	if code := cli.main(context.Background(), []string{"ur", "history", "drop", repoId.String() + ":a.txt", sidecar.NewId().String() + ":b.txt"}); code == urExitOk || !strings.Contains(stderr.String(), "one repo at a time") {
		t.Errorf("two repos: exit %d: %s", code, stderr.String())
	}
	// a cancel asks on the terminal first: with none, nothing is sent
	cli, _, stderr = newTestUrCli(daemon.socketPath)
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if code := cli.main(context.Background(), []string{"ur", "history", "cancel", repoId.String(), "00112233445566778899aabbccddeeff"}); code == urExitOk || strings.Contains(stderr.String(), "the evs client is not up") {
		t.Errorf("a cancel with no terminal: exit %d: %s", code, stderr.String())
	}
}

// The drop and the cancel run only as Confirm methods; the dry run and the listing are any control call's.
func TestHistoryDropAndCancelAreConfirmMethods(t *testing.T) {
	methods := urHistoryMethods(&testUrEvsTarget{err: errors.New("down")})
	confirm := map[string]bool{}
	for _, method := range methods {
		confirm[method.Name] = method.Confirm
	}
	if !confirm[urMethodHistoryDrop] || !confirm[urMethodHistoryCancel] || confirm[urMethodHistoryPreview] || confirm[urMethodHistoryDrops] {
		t.Fatalf("Confirm methods %v", confirm)
	}
	if len(methods) != 4 {
		t.Fatalf("%d methods", len(methods))
	}
}

func TestHistoryLines(t *testing.T) {
	// newest first: the one that stands, or the removal, is no old version, nor is one that an earlier drop took
	versions := func(newest *sidecar.EvsHistoryVersion, count int) []*sidecar.EvsHistoryVersion {
		listed := []*sidecar.EvsHistoryVersion{newest}
		for range count {
			listed = append(listed, &sidecar.EvsHistoryVersion{EntrySha256: []byte{1}, State: sidecar.EvsVersionStateKept})
		}
		return append(listed, &sidecar.EvsHistoryVersion{EntrySha256: []byte{1}, State: sidecar.EvsVersionStateDropped})
	}
	preview := &sidecar.EvsDropPreview{
		Lineages: []*sidecar.EvsDropLineage{
			{Path: "notes/plan.md", DropPath: &protocol.EvsDropPath{Boundary: sidecar.EvsDropBoundaryWritten, Count: 7},
				Versions: versions(&sidecar.EvsHistoryVersion{EntrySha256: []byte{1}, State: sidecar.EvsVersionStateKept}, 5)},
			{Path: "old.txt", LaterPath: "notes/plan.md", DropPath: &protocol.EvsDropPath{Boundary: sidecar.EvsDropBoundaryRemoved, Count: 4},
				Versions: versions(&sidecar.EvsHistoryVersion{Removed: true}, 3)},
		},
		Batches:    []*sidecar.EvsDropPreviewBatch{{}, {}},
		FreedBytes: 4096, SharedBytes: 512, InlineBytes: 100, PackedBytes: 7, YoungBytes: 9,
	}
	lines := strings.Join(urHistoryPreviewLines(preview), "\n")
	for _, want := range []string{"notes/plan.md: 5 older version(s) dropped, its head stays", "old.txt: 3 older version(s) dropped, removed; its removal stays (an earlier path of notes/plan.md)",
		"frees 4096 bytes", "512 bytes stay shared", "in 2 DROP pushes"} {
		if !strings.Contains(lines, want) {
			t.Errorf("the dry run does not show %q:\n%s", want, lines)
		}
	}
	if strings.Contains(lines, "compaction") || !strings.Contains(lines, "100 bytes stay in small files") {
		t.Errorf("the dry run of content held inline:\n%s", lines)
	}
	if strings.Contains(lines, "never stored") {
		t.Errorf("the dry run names changes that this device doesn't hold:\n%s", lines)
	}
	preview.FullCopies, preview.UnsentCount = sidecar.EvsDropFullCopies, 2
	shown := urHistoryPreviewLines(preview)
	if lines := strings.Join(shown, "\n"); !strings.Contains(lines, "2 change(s) of deleted files, written on this device and never stored, go too") {
		t.Errorf("the dry run doesn't say that this device's own changes go:\n%s", lines)
	}
	stays := []string{sidecar.EvsDropSmallFiles, sidecar.EvsDropFullCopies, sidecar.EvsDropOfflineDevices, sidecar.EvsDropRestorePoints}
	if len(shown) < len(stays) || !slices.Equal(shown[len(shown)-len(stays):], stays) {
		t.Errorf("the dry run ends with %q, want %q", shown, stays)
	}
	preview.Follow = true
	preview.LeftOut = []*sidecar.EvsDropLeftOut{{Path: "used.txt", LaterPath: "old.txt", Reason: sidecar.EvsDropLeftOutReused}}
	if lines := strings.Join(urHistoryPreviewLines(preview), "\n"); !strings.Contains(lines, "used.txt, an earlier path of old.txt: "+sidecar.EvsDropLeftOutReused) ||
		!strings.Contains(lines, sidecar.EvsDropFollowMoved) {
		t.Errorf("the dry run doesn't name what it leaves out:\n%s", lines)
	}
	dropId := sidecar.NewId()
	notBefore := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	result := &sidecar.EvsDropHistoryResult{Pushes: []*sidecar.EvsDropPushResult{{DropId: dropId, Version: 9, NotBefore: notBefore}}}
	dropped := strings.Join(urHistoryDropLines(result), "\n")
	if !strings.Contains(dropped, "at ref version 9, pending until 2026-11-25 12:00:00Z") || !strings.Contains(dropped, "left to the backfill") {
		t.Errorf("the drop shows:\n%s", dropped)
	}
	if strings.Contains(dropped, "Small files") {
		t.Errorf("a drop of no content held inline says that some stays:\n%s", dropped)
	}
	result.InlineBytes = 100
	if shown := urHistoryDropLines(result); shown[len(shown)-1] != sidecar.EvsDropSmallFilesStay {
		t.Errorf("the drop ends with %q, want %q", shown[len(shown)-1], sidecar.EvsDropSmallFilesStay)
	}
	drops := []*sidecar.EvsDrop{
		{Status: &protocol.EvsDropStatus{DropId: dropId.Bytes(), Version: 9, State: protocol.EvsDropState_EVS_DROP_PENDING, NotBeforeMs: notBefore.UnixMilli()}, Paths: []string{"notes/plan.md"}},
		{Status: &protocol.EvsDropStatus{DropId: sidecar.NewId().Bytes(), Version: 4, State: protocol.EvsDropState_EVS_DROP_OBSERVED}},
	}
	listed, listedLines := urHistoryDropsOf(drops)
	text := strings.Join(listedLines, "\n")
	if len(listed) != 2 || listed[1].State != string(sidecar.SidecarDropExecuting) || !strings.Contains(text, "checked, not deleted yet") ||
		!strings.Contains(text, "pending, until 2026-11-25") || !strings.Contains(text, "  notes/plan.md") {
		t.Errorf("the listing:\n%s", text)
	}
	waiting := &sidecar.EvsDrop{Status: &protocol.EvsDropStatus{
		DropId: dropId.Bytes(), Version: 9, State: protocol.EvsDropState_EVS_DROP_PENDING, NotBeforeMs: notBefore.UnixMilli(),
		Reason: protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNPROVEN,
	}}
	listed, listedLines = urHistoryDropsOf([]*sidecar.EvsDrop{waiting})
	if text := strings.Join(listedLines, "\n"); listed[0].Wait != waiting.WaitText() || !strings.Contains(text, "can't tell whether this drop already ran") {
		t.Errorf("a drop evs can't tell of:\n%s", text)
	}
	if text := drops[0].WaitText(); text != "" || listed[0].State != string(sidecar.SidecarDropPending) {
		t.Errorf("a drop in its window waits for %q", text)
	}
	if _, empty := urHistoryDropsOf(nil); len(empty) != 1 || empty[0] != "no drops" {
		t.Errorf("an empty listing %v", empty)
	}
}
