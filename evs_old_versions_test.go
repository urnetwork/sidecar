//go:build !ios_extension && !sidecar_http

// The old versions of a ref by path (evs_old_versions.go), against the stand-in evs at format 2.

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// repo's old versions, a line a file by its path: the versions and what is said beside them.
func evsTestOldVersions(t *testing.T, repo *EvsRepo) []string {
	t.Helper()
	old, err := repo.OldVersions(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, file := range old.Files {
		if file.ByteCount == 0 {
			t.Errorf("%s: %d old versions that take nothing", file.Path, file.VersionCount)
		}
		line := fmt.Sprintf("%s %d", file.Path, file.VersionCount)
		if file.Removed {
			line += " removed"
		}
		if file.Dropping {
			line += " dropping"
		}
		lines = append(lines, line)
	}
	slices.Sort(lines)
	return lines
}

func evsTestOldVersionsAre(t *testing.T, repo *EvsRepo, what string, want ...string) {
	t.Helper()
	if got := evsTestOldVersions(t, repo); !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// A file has all its versions but the one that stands, and a removed one all of them, whether it or its folder was
// removed. A file written once has none.
func TestEvsOldVersionsCountsWhatDoesNotStand(t *testing.T) {
	writer, _, _ := newEvsTestDropPusher(t)
	evsTestOldVersionsAre(t, writer.repo, "nothing was written")
	for i := range 3 {
		writer.mustWrite(t, "notes/plan.md", fmt.Sprintf("plan %d", i))
	}
	writer.mustWrite(t, "once.md", "once")
	for i := range 2 {
		writer.mustWrite(t, "gone.md", fmt.Sprintf("gone %d", i))
		writer.mustWrite(t, "folder/deep/below.md", fmt.Sprintf("below %d", i))
	}
	evsTestOldVersionsAre(t, writer.repo, "all stand", "folder/deep/below.md 1", "gone.md 1", "notes/plan.md 2")
	writer.mustWrite(t, "gone.md", "")
	writer.removeFolder(t, "folder")
	evsTestOldVersionsAre(t, writer.repo, "two were removed", "folder/deep/below.md 2 removed", "gone.md 2 removed", "notes/plan.md 2")
	writer.mustWrite(t, "gone.md", "back")
	evsTestOldVersionsAre(t, writer.repo, "one came back", "folder/deep/below.md 2 removed", "gone.md 2", "notes/plan.md 2")
}

// What a drop lists isn't offered again while it waits and once it ran. A cancelled drop took nothing.
func TestEvsOldVersionsLeavesOutWhatADropTakes(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	for i := range 3 {
		writer.mustWrite(t, "notes.md", fmt.Sprintf("notes %d", i))
		writer.mustWrite(t, "beside.md", fmt.Sprintf("beside %d", i))
	}
	dropped := writer.drop(t, server, "notes.md", false)
	says := func(state protocol.EvsDropState) {
		server.stateLock.Lock()
		defer server.stateLock.Unlock()
		server.drops = []*protocol.EvsDropStatus{writer.dropStatus(dropped, state)}
	}
	says(protocol.EvsDropState_EVS_DROP_PENDING)
	evsTestOldVersionsAre(t, writer.repo, "the drop waits", "beside.md 2")
	writer.mustWrite(t, "notes.md", "notes after")
	evsTestOldVersionsAre(t, writer.repo, "written after the drop", "beside.md 2", "notes.md 1 dropping")
	says(protocol.EvsDropState_EVS_DROP_DONE)
	evsTestOldVersionsAre(t, writer.repo, "the drop ran", "beside.md 2", "notes.md 1 dropping")
	says(protocol.EvsDropState_EVS_DROP_CANCELLED)
	evsTestOldVersionsAre(t, writer.repo, "the drop was cancelled", "beside.md 2", "notes.md 4")
}

// A history past the bound is said to be too long, and nothing of it is counted.
func TestEvsOldVersionsTooLong(t *testing.T) {
	writer, _, _ := newEvsTestDropPusher(t)
	for i := range 3 {
		writer.mustWrite(t, "notes.md", fmt.Sprintf("notes %d", i))
	}
	writer.test.client.settings.OldVersionsPushCount = 2
	if old, err := writer.repo.OldVersions(t.Context(), nil); old != nil || !errors.Is(err, ErrEvsOldVersionsTooLong) {
		t.Errorf("answered %v, %v", old, err)
	}
	writer.test.client.settings.OldVersionsPushCount = 3
	evsTestOldVersionsAre(t, writer.repo, "at the bound", "notes.md 2")
}

// The files of a folder that a person was shown are checked under the folder's name, which is what they type.
func TestEvsDropPreviewUnderAFolder(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	for i := range 2 {
		writer.mustWrite(t, "notes/a.md", fmt.Sprintf("a %d", i))
		writer.mustWrite(t, "notes/b.md", fmt.Sprintf("b %d", i))
	}
	server.expectPath(t, "notes/a.md")
	server.expectPath(t, "notes/b.md")
	preview, err := writer.repo.DropHistoryPreview(t.Context(), &EvsDropPreviewArgs{Paths: []string{"notes/a.md", "notes/b.md"}, Under: "notes"})
	if err != nil {
		t.Fatal(err)
	}
	if typed := EvsDropConfirmText(preview); typed != "notes" || len(preview.Lineages) != 2 {
		t.Errorf("%q is typed for %d files", typed, len(preview.Lineages))
	}
	check := oldVersionsCheckOf(preview)
	if len(check.Files) != 2 || check.Files[0].Path != "notes/a.md" || check.VersionCount != 2 || check.Files[1].VersionCount != 1 || check.CheckId == "" ||
		!slices.Equal(check.Stays, []string{OldVersionsStaysMayFullCopies, OldVersionsStaysOffline, OldVersionsStaysUndoCopies}) {
		t.Errorf("the check %+v", check)
	}
	for name, args := range map[string]*EvsDropPreviewArgs{
		"a file elsewhere": {Paths: []string{"notes/a.md", "note"}, Under: "notes"},
		"no files":         {Under: "notes"},
		"a whole folder":   {Paths: []string{"notes/a.md"}, Under: "notes", Recursive: true},
	} {
		if _, err := writer.repo.DropHistoryPreview(t.Context(), args); !errors.Is(err, ErrEvsDropPath) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// lines as text, one each: the line's id and its value by kind.
func testOldVersionsLines(lines []*ApprovalLine) []string {
	shown := []string{}
	for _, line := range lines {
		for _, value := range line.Values {
			switch value.Kind {
			case ApprovalValueWord:
				shown = append(shown, fmt.Sprintf("%s: %s", line.Id, value.Id))
			case ApprovalValueCount, ApprovalValueTime:
				shown = append(shown, fmt.Sprintf("%s: %s %d", line.Id, value.Kind, value.Number))
			default:
				shown = append(shown, fmt.Sprintf("%s: %s %q", line.Id, value.Kind, value.Text))
			}
		}
	}
	return shown
}

// The window that asks for the person's key is told what the check itself found: the file or folder that it was made for,
// how many versions, and when they go. A check of several names has no such window.
func TestOldVersionsDeleteFacts(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	for i := range 3 {
		writer.mustWrite(t, "notes/a.md", fmt.Sprintf("a %d", i))
		writer.mustWrite(t, "notes/b.md", fmt.Sprintf("b %d", i))
	}
	// it has no old version, so the whole folder's drop leaves it alone
	writer.mustWrite(t, "notes/new.md", "new")
	server.expectPath(t, "notes/a.md")
	server.expectPath(t, "notes/b.md")
	place := &oldVersionsNamedPlace{repoId: NewId(), name: "Notes"}
	for name, test := range map[string]struct {
		args *EvsDropPreviewArgs
		want []string
	}{
		"a file":         {args: &EvsDropPreviewArgs{Paths: []string{"notes/a.md"}}, want: []string{`file: content "notes/a.md"`, `place: content "Notes"`, "old_versions: count 2"}},
		"a shown folder": {args: &EvsDropPreviewArgs{Paths: []string{"notes/a.md", "notes/b.md"}, Under: "notes"}, want: []string{`folder: content "notes"`, `place: content "Notes"`, "old_versions: count 4"}},
		"a whole folder": {args: &EvsDropPreviewArgs{Paths: []string{"notes"}, Recursive: true}, want: []string{`folder: content "notes"`, `place: content "Notes"`, "old_versions: count 4"}},
		"two names":      {args: &EvsDropPreviewArgs{Paths: []string{"notes/a.md", "notes/b.md"}}},
	} {
		preview, err := writer.repo.DropHistoryPreview(t.Context(), test.args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		week, err := oldVersionsDeleteFacts(preview, place, 1_800_000_060_000, 1_800_000_000_000)
		now, nowErr := oldVersionsDeleteFacts(preview, place, 0, 0)
		if test.want == nil {
			if !errors.Is(err, ErrEvsDropConfirm) || !errors.Is(nowErr, ErrEvsDropConfirm) {
				t.Errorf("%s: %v, %v", name, err, nowErr)
			}
			continue
		}
		want := append([]string{"act: versions_deleted"}, test.want...)
		if got := testOldVersionsLines(week); err != nil || !slices.Equal(got, append(slices.Clone(want), "runs_at: time 1800000060000", "stop_until: time 1800000000000")) {
			t.Errorf("%s in 7 days: %q, %v", name, got, err)
		}
		if got := testOldVersionsLines(now); nowErr != nil || !slices.Equal(got, append(slices.Clone(want), "runs_at: at_once")) {
			t.Errorf("%s now: %q, %v", name, got, nowErr)
		}
		// what only this device has and that goes too is said before the time
		preview.UnsentCount = 2
		alone, err := oldVersionsDeleteFacts(preview, place, 0, 0)
		if got := testOldVersionsLines(alone); err != nil || !slices.Equal(got, append(slices.Clone(want), "unsent: count 2", "runs_at: at_once")) {
			t.Errorf("%s with changes that never got into the storage: %q, %v", name, got, err)
		}
		if check := oldVersionsCheckOf(preview); check.UnsentCount != 2 {
			t.Errorf("%s: the check has %d of them", name, check.UnsentCount)
		}
	}
}

// A stop's window names the deletion by its first file, how many more there are and its time, and says so where this
// device can't name them.
func TestOldVersionsStopFacts(t *testing.T) {
	place := &oldVersionsNamedPlace{repoId: NewId(), name: "Notes"}
	for _, test := range []struct {
		paths []string
		want  []string
	}{
		{want: []string{"file: not_read"}},
		{paths: []string{"a.md"}, want: []string{`file: content "a.md"`}},
		{paths: []string{"a.md", "b.md", "c.md"}, want: []string{`file: content "a.md"`, "more_files: count 2"}},
	} {
		want := slices.Concat([]string{"act: deletion_stopped"}, test.want, []string{`place: content "Notes"`, "runs_at: time 1800000000000"})
		if got := testOldVersionsLines(oldVersionsStopFacts(&OldVersionsDrop{RunsAtMs: 1_800_000_000_000, Paths: test.paths}, place)); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", test.paths, got, want)
		}
	}
}

// A place is named as the page names it, one without a name by the beginning of its number.
func TestOldVersionsFactsNameThePlace(t *testing.T) {
	place := &oldVersionsNamedPlace{repoId: NewId()}
	for name, want := range map[string]string{
		"Notes": `place: content "Notes"`,
		"":      fmt.Sprintf("place: code %q", place.repoId.String()[:8]),
	} {
		place.name = name
		if got := testOldVersionsLines(oldVersionsStopFacts(&OldVersionsDrop{Paths: []string{"a.md"}}, place)); !slices.Contains(got, want) {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
}

// Each refusal has its code, and an error that is none has none.
func TestOldVersionsRefusalCodes(t *testing.T) {
	for _, test := range []struct {
		err  error
		code string
	}{
		{err: nil, code: ""},
		{err: errors.New("no answer"), code: ""},
		{err: &EvsError{Status: 503}, code: ""},
		{err: fmt.Errorf("a drop: %w", ErrEvsDropConfirm), code: OldVersionsCodeTyped},
		{err: ErrEvsDropPreviewMissing, code: OldVersionsCodeChanged},
		{err: ErrEvsDropState, code: OldVersionsCodeTooLate},
		{err: ErrOldVersionsUnconfirmed, code: OldVersionsCodeNotAllowed},
		{err: ErrOldVersionsLocked, code: OldVersionsCodeLocked},
		{err: ErrSidecarActPresence, code: OldVersionsCodeUnlock},
		{err: &EvsError{Status: 403}, code: OldVersionsCodeNotAllowed},
		{err: &EvsError{Quota: &protocol.EvsQuotaRefusal{LimitKey: quotaLimitKeyDropsPerDay}}, code: OldVersionsCodeLimit},
		{err: &EvsError{Quota: &protocol.EvsQuotaRefusal{LimitKey: "evs_stored_bytes"}}, code: OldVersionsCodeStorageFull},
		{err: &EvsError{Status: 429, Quota: &protocol.EvsQuotaRefusal{LimitKey: "evs_drop_upload_bytes_per_day", RetryAfterMs: 1000}}, code: OldVersionsCodeLimit},
		{err: fmt.Errorf("a drop past its day: %w", &EvsError{Status: 429, Quota: &protocol.EvsQuotaRefusal{LimitKey: quotaLimitKeyDropUploadBytesPerDay}}), code: OldVersionsCodeLimit},
	} {
		if code := OldVersionsRefusalOf(test.err); code != test.code {
			t.Errorf("%v: %q, want %q", test.err, code, test.code)
		}
	}
}

// An act that no person confirmed does nothing, before anything is read.
func TestOldVersionActsNeedAPerson(t *testing.T) {
	acts := (&Sidecar{}).OldVersionActs()
	if _, err := acts.Delete(t.Context(), &OldVersionsDeleteArgs{CheckId: "00"}); !errors.Is(err, ErrOldVersionsUnconfirmed) {
		t.Errorf("a deletion: %v", err)
	}
	if err := acts.Stop(t.Context(), Id{}, Id{}, false); !errors.Is(err, ErrOldVersionsUnconfirmed) {
		t.Errorf("a stop: %v", err)
	}
}
