//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
)

// A request for a new repository.
func testRepositoryCreateAction(t *testing.T, git bool) *StoredCanonicalAction {
	t.Helper()
	stored, err := NewRepositoryCreateAction(&RepositoryCreate{Name: "garden", Git: git})
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// A card whose words don't follow from its body is refused, and so is a name that no repository can have.
func TestRepositoryCreateReadsBack(t *testing.T) {
	for _, git := range []bool{false, true} {
		device := testRepositoryCreateAction(t, git).Action.GetDeviceAction()
		create, err := parseRepositoryCreate(device)
		connect.AssertEqual(t, err, nil)
		connect.AssertEqual(t, *create, RepositoryCreate{Name: "garden", Git: git})
		connect.AssertEqual(t, device.GetTitle(), "Make a new repository")
		connect.AssertEqual(t, device.GetTarget(), "garden")
		connect.AssertEqual(t, strings.Contains(strings.Join(device.GetLines(), "\n"), "for Git"), git)
		if kind := SidecarActionRepositoryCreate; !approvalPersonAlone(kind) || approvalAutoKind(kind) || !approvalComputeKind(kind) {
			t.Error("somebody else than the person can decide")
		}
		device.Lines[1] = "It is harmless"
		if _, err := parseRepositoryCreate(device); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a card with other words: %v", err)
		}
	}
	for _, name := range []string{"", " ", " garden", "garden ", ".", "..", ".git", "a/b", `a\b`, "a\nb", "<name>", "a\u202eb", strings.Repeat("a", 2000)} {
		if _, err := NewRepositoryCreateAction(&RepositoryCreate{Name: name}); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// The page names the repository as what an agent wrote, and says in words of ours what a yes does. An agent's second
// request for the same name is said for support.
func TestApprovalLinesOfARepository(t *testing.T) {
	again, err := NewRepositoryCreateAction(&RepositoryCreate{Name: "b\u00fccher", Attempt: 2})
	connect.AssertEqual(t, err, nil)
	for _, each := range []struct {
		action *StoredCanonicalAction
		want   []string
	}{
		{action: testRepositoryCreateAction(t, false), want: []string{"repository outside | content garden"}},
		{action: again, want: []string{"repository outside | content b\u00fccher", "(repository.attempt) support | "}},
	} {
		got := testApprovalLinesOfCompute(t, each.action)
		for _, want := range each.want {
			if !slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, want) }) {
				t.Errorf("no line %q in\n%s", want, strings.Join(got, "\n"))
			}
		}
	}
}
