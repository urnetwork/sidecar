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
	if len(check.Files) != 2 || check.Files[0].Path != "notes/a.md" || check.VersionCount != 4 || check.CheckId == "" ||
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
