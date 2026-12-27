//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A repository that is shown to the Team from a browser: by the person's press in the key origin's sheet, under the name that
// the core has for it (owner decisions 1441 and 1535). Synthetic values only.

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A browser whose key origin's sheet answers with says, and what it was asked.
func (self *testRepoAccess) inBrowser(says error) *[]*HarnessSaveStep {
	asked := &[]*HarnessSaveStep{}
	self.sidecar.SetHarnessSavePresence(func(context.Context, *HarnessSaveStep) SidecarPresenceCheck { return nil })
	self.sidecar.SetHarnessSavePress(func(ctx context.Context, step *HarnessSaveStep) error {
		*asked = append(*asked, step)
		return says
	})
	return asked
}

// The sheet says which repository, by the core's name for it, and which Team sees it, and what is shown is exactly that.
func TestRepoIsShownFromABrowserByThePersonsPress(t *testing.T) {
	test := newTestRepoAccess(t)
	names := func(context.Context) (map[Id]string, error) { return map[Id]string{test.repoId: "invoices"}, nil }
	asked := test.inBrowser(nil)
	shown, err := test.sidecar.confirmRepoShown(t.Context(), test.repoId, names)
	if err != nil {
		t.Fatal(err)
	}
	if shown.RepoId != test.repoId || shown.DisplayName != "invoices" || !shown.Confirmed || shown.Description != "" || shown.Topics != nil || shown.Roles != nil {
		t.Errorf("what is shown is %+v", shown)
	}
	if len(*asked) != 1 || (*asked)[0].Save != HarnessSaveTeamRepository {
		t.Fatalf("asked %d times: %+v", len(*asked), *asked)
	}
	said := testFactTexts((*asked)[0].Facts)
	for _, text := range []string{"act: repository_shown", "repository: invoices | " + test.repoId.String()} {
		if !slices.Contains(said, text) {
			t.Errorf("the sheet doesn't say %q: %q", text, said)
		}
	}
	if !slices.ContainsFunc((*asked)[0].Facts, func(line *ApprovalLine) bool { return line.Id == HarnessSaveFactNetwork }) {
		t.Errorf("the sheet doesn't say which Team sees it: %q", said)
	}
}

// A new one is asked for the same way, under the name that it gets, and has no id yet. An app is asked nothing here.
func TestNewRepoIsShownFromABrowserByThePersonsPress(t *testing.T) {
	test := newTestRepoAccess(t)
	if err := test.sidecar.confirmNewRepoShown(t.Context(), "invoices"); err != nil {
		t.Errorf("an app: %v", err)
	}
	asked := test.inBrowser(nil)
	if err := test.sidecar.confirmNewRepoShown(t.Context(), "invoices"); err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 1 || (*asked)[0].Save != HarnessSaveTeamRepository {
		t.Fatalf("asked %d times: %+v", len(*asked), *asked)
	}
	facts := (*asked)[0].Facts
	if said := testFactTexts(facts); !slices.Contains(said, "act: repository_shown") || !slices.Contains(said, "repository: invoices") {
		t.Errorf("the sheet says %q", said)
	}
	if !slices.ContainsFunc(facts, func(line *ApprovalLine) bool { return line.Id == HarnessSaveFactNetwork }) {
		t.Error("the sheet doesn't say which Team sees it")
	}
	test.inBrowser(errors.New("put away"))
	if err := test.sidecar.confirmNewRepoShown(t.Context(), "invoices"); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("put away: %v", err)
	}
}

// Put away, a repository without a name of the core's, and one that isn't theirs to show: nothing is shown, and for the last
// two nobody is asked. The page's own name for it never counts.
func TestRepoIsNotShownWithoutThePersonsPress(t *testing.T) {
	test := newTestRepoAccess(t)
	names := func(context.Context) (map[Id]string, error) { return map[Id]string{test.repoId: "invoices"}, nil }
	none := func(context.Context) (map[Id]string, error) { return nil, nil }
	asked := test.inBrowser(errors.New("put away"))
	if shown, err := test.sidecar.confirmRepoShown(t.Context(), test.repoId, names); shown != nil || !errors.Is(err, ErrSidecarActPresence) || len(*asked) != 1 {
		t.Errorf("put away: %+v, %v, asked %d times", shown, err, len(*asked))
	}
	asked = test.inBrowser(nil)
	if shown, err := test.sidecar.confirmRepoShown(t.Context(), test.repoId, none); shown != nil || !errors.Is(err, ErrHarnessConfigRefused) {
		t.Errorf("without a name: %+v, %v", shown, err)
	}
	test.sidecar.identity.SidecarId = test.reader
	if shown, err := test.sidecar.confirmRepoShown(t.Context(), test.repoId, names); shown != nil || err == nil {
		t.Errorf("of another person: %+v, %v", shown, err)
	}
	if len(*asked) != 0 {
		t.Errorf("asked %d times for what can't be shown", len(*asked))
	}
}
