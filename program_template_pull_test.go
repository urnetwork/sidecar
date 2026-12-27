//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A template's branch and draft at a git host with real git behind it, over a signed-in connection (DESIGN-COMPUTE
// §41.12, §25.8, QD-2096). The person's yes is the test's; what it allows is the product's.

package sidecar_test

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

const testTemplatePullBranch = "ur/guardrails/20261214"

// The repository, its connection and a template's runs over them. change adjusts what the runs do beside their work.
func newTestTemplatePull(t *testing.T, args *testImportRepositoryArgs, change func(world *testImportRepositoryWorld, runs *sidecar.TemplatePullArgsForTest)) (*testImportRepositoryWorld, *sidecar.TemplatePullForTest) {
	t.Helper()
	world := newTestImportRepositoryWorld(t, args)
	runs := &sidecar.TemplatePullArgsForTest{Services: world.services, Connection: world.connection, Repository: testImportHostRepository,
		Start: time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC),
		Object: func(oid string) (string, []byte, error) {
			kind, err := exec.CommandContext(t.Context(), "git", "-C", world.folder, "cat-file", "-t", oid).Output()
			if err != nil {
				return "", nil, err
			}
			content, err := exec.CommandContext(t.Context(), "git", "-C", world.folder, "cat-file", strings.TrimSpace(string(kind)), oid).Output()
			return strings.TrimSpace(string(kind)), content, err
		}}
	if change != nil {
		change(world, runs)
	}
	return world, sidecar.NewTemplatePullForTest(t, runs)
}

// Says in the host's CI how the head of the program's branch did.
func (self *testImportRepositoryWorld) status(state string) {
	self.t.Helper()
	if err := self.host.SetStatus(self.t.Context(), testImportHostRepository, testTemplatePullBranch, &computetest.FakeGitStatus{Context: "ci", State: state, Login: "marc"}); err != nil {
		self.t.Fatal(err)
	}
}

// The files of the pull request the tests look at.
func testTemplatePullFiles() map[string]string {
	return map[string]string{"rates.go": "package api\n", "docs/plan.md": "plan\n"}
}

// One tap is one push, one draft and one ready mark, and the mark comes only once CI has passed. The next run adds a
// commit to the same pull request.
func TestTemplatePullOpensMarksAndUpdatesOneDraft(t *testing.T) {
	state := "pending"
	world, runs := newTestTemplatePull(t, &testImportRepositoryArgs{ready: true}, func(world *testImportRepositoryWorld, runs *sidecar.TemplatePullArgsForTest) {
		runs.Wait = func() {
			if state == "pending" {
				if pulls := world.hostPulls(); len(pulls) != 1 || !pulls[0].Draft {
					t.Errorf("before CI ended the host has %+v", pulls)
				}
			}
			world.status(state)
			state = "success"
		}
	})
	base := world.hostHeads()["main"]
	first := runs.Run(t.Context(), base, testTemplatePullFiles(), map[string]string{"rates.go": "package api\n\nconst rate = 1\n"})
	pulls := world.hostPulls()
	if first.State != sidecar.ProgramTemplateDeliveryReady || first.Reason != "" || first.Branch != testTemplatePullBranch || first.Head != world.hostHeads()[first.Branch] || first.Pull != "1" ||
		len(pulls) != 1 || pulls[0].Draft || !pulls[0].Open || pulls[0].Author != "dana" || pulls[0].Head != first.Branch || pulls[0].Base != "main" || pulls[0].Title != "Guardrails: 1 fix" {
		t.Fatalf("the first run left %+v as %+v", first, pulls)
	}
	files, err := world.host.Files(t.Context(), testImportHostRepository, first.Branch)
	if err != nil || len(files) != 2 || files["rates.go"] != "package api\n\nconst rate = 1\n" || files["docs/plan.md"] != "plan\n" {
		t.Fatalf("the branch holds %q: %v", files, err)
	}

	// the program's own next commit, on the same branch
	second := runs.Run(t.Context(), base, testTemplatePullFiles(), map[string]string{"docs/plan.md": "a better plan\n"})
	if second.State != sidecar.ProgramTemplateDeliveryReady || second.Branch != first.Branch || second.Pull != "1" || second.Head == first.Head || second.Head != world.hostHeads()[first.Branch] || len(world.hostPulls()) != 1 {
		t.Fatalf("the second run left %+v as %+v", second, world.hostPulls())
	}
	pushes := world.hostPushes(first.Branch)
	if len(pushes) != 2 || slices.ContainsFunc(pushes, func(push *computetest.FakeGitPush) bool { return push.Forced || push.Refused != "" }) || world.hostHeads()["main"] != base {
		t.Fatalf("the program pushed %+v", pushes)
	}
	if created, changed, marked := world.host.Calls("pulls.create"), world.host.Calls("pulls.change"), world.host.Calls("graphql"); len(created) != 1 || !strings.Contains(created[0].Body, `"draft":true`) || len(changed) != 1 || len(marked) != 1 {
		t.Fatalf("the host was asked %d drafts, %d changes and %d marks", len(created), len(changed), len(marked))
	}
	if !slices.Equal(runs.Asked, []string{"Open pull request: Guardrails, 1 fix in acme/api", "Update pull request: Guardrails, 2 fixes in acme/api"}) {
		t.Fatalf("the person was asked %q", runs.Asked)
	}
}

// A draft whose CI fails, and one the network's signed rules list no ready mark for, stays the person's to mark.
func TestTemplatePullLeavesADraftItMayNotMark(t *testing.T) {
	for name, one := range map[string]struct {
		ready bool
		state string
		ci    string
	}{
		"red":      {ready: true, state: "failure", ci: sidecar.ProgramTemplateCiFailing},
		"unlisted": {state: "success", ci: sidecar.ProgramTemplateCiPassing},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world, runs := newTestTemplatePull(t, &testImportRepositoryArgs{ready: one.ready}, func(world *testImportRepositoryWorld, runs *sidecar.TemplatePullArgsForTest) {
				runs.Wait = func() { world.status(one.state) }
			})
			left := runs.Run(t.Context(), world.hostHeads()["main"], testTemplatePullFiles(), map[string]string{"rates.go": "package api\n\nconst rate = 1\n"})
			if pulls := world.hostPulls(); left.State != sidecar.ProgramTemplateDeliveryDraft || left.Ci != one.ci || len(pulls) != 1 || !pulls[0].Draft || len(world.host.Calls("graphql")) != 0 {
				t.Fatalf("the run left %+v as %+v", left, pulls)
			}
		}()
	}
}

// Nothing leaves to a repository that hasn't the commit the run was read at, under a definition that lists no push, or
// onto a branch somebody else made while the person read. The work stays the member's.
func TestTemplatePullKeepsWhatItMayNotSend(t *testing.T) {
	change := map[string]string{"rates.go": "package api\n\nconst rate = 1\n"}
	func() {
		defer sidecar.NameTestCaseForTest(t, "another history")()
		world, runs := newTestTemplatePull(t, &testImportRepositoryArgs{ready: true}, nil)
		world.person.Commit(world.folder, "Not at the host", map[string]*string{"docs/plan.md": evsgit.Text("another plan\n")})
		base := world.person.MustGit(world.folder, "rev-parse", "HEAD")
		left := runs.Run(t.Context(), strings.TrimSpace(base), map[string]string{"rates.go": "package api\n", "docs/plan.md": "another plan\n"}, change)
		if left.State != sidecar.ProgramTemplateDeliveryKept || left.Reason != sidecar.ProgramTemplateDeliveryNoHost || runs.Kept[left.Branch] != left.Head || len(runs.Asked) != 0 || len(world.hostPulls()) != 0 || world.hostHeads()[left.Branch] != "" {
			t.Fatalf("the run left %+v and asked %q", left, runs.Asked)
		}
	}()
	func() {
		defer sidecar.NameTestCaseForTest(t, "unlisted push")()
		world, runs := newTestTemplatePull(t, &testImportRepositoryArgs{ready: true, rules: func(rules []any) []any {
			return slices.DeleteFunc(rules, func(rule any) bool { return rule.(map[string]any)["path"] == "/*/*/git-receive-pack" })
		}}, nil)
		left := runs.Run(t.Context(), world.hostHeads()["main"], testTemplatePullFiles(), change)
		if left.State != sidecar.ProgramTemplateDeliveryKept || left.Reason != sidecar.ProgramTemplateDeliveryNoHost || runs.Kept[left.Branch] != left.Head || len(runs.Asked) != 0 || len(world.hostPulls()) != 0 || world.hostHeads()[left.Branch] != "" {
			t.Fatalf("the run left %+v and asked %q", left, runs.Asked)
		}
	}()
	func() {
		defer sidecar.NameTestCaseForTest(t, "another's branch")()
		theirs := ""
		world, runs := newTestTemplatePull(t, &testImportRepositoryArgs{ready: true}, func(world *testImportRepositoryWorld, runs *sidecar.TemplatePullArgsForTest) {
			runs.Answer = func() {
				var err error
				if theirs, err = world.host.Commit(t.Context(), &computetest.FakeGitCommitArgs{Repository: testImportHostRepository, Branch: testTemplatePullBranch, Author: "marc", Message: "Mine", Files: map[string]string{"mine": "mine\n"}}); err != nil {
					t.Fatal(err)
				}
			}
		})
		left := runs.Run(t.Context(), world.hostHeads()["main"], testTemplatePullFiles(), change)
		if left.State != sidecar.ProgramTemplateDeliveryKept || left.Reason != sidecar.ProgramTemplateDeliveryUncertain || len(runs.Asked) != 1 || len(world.hostPulls()) != 0 || world.hostHeads()[testTemplatePullBranch] != theirs {
			t.Fatalf("the run left %+v, and the branch stands at %s, not %s", left, world.hostHeads()[testTemplatePullBranch], theirs)
		}
	}()
}

// A red check on a later page keeps the draft a draft, as does a list that can't be read to its end.
func TestTemplatePullReadsEveryCheckBeforeItsMark(t *testing.T) {
	world, runs := newTestTemplatePull(t, &testImportRepositoryArgs{ready: true}, func(world *testImportRepositoryWorld, runs *sidecar.TemplatePullArgsForTest) {
		runs.PageCount = 1
		runs.Wait = func() {
			for name, state := range map[string]string{"build": "success", "lint": "failure", "test": "success"} {
				if err := world.host.SetStatus(t.Context(), testImportHostRepository, testTemplatePullBranch, &computetest.FakeGitStatus{Context: name, State: state, Login: "marc"}); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
	left := runs.Run(t.Context(), world.hostHeads()["main"], testTemplatePullFiles(), map[string]string{"rates.go": "package api\n\nconst rate = 1\n"})
	if pulls := world.hostPulls(); left.State != sidecar.ProgramTemplateDeliveryDraft || left.Ci != sidecar.ProgramTemplateCiFailing || len(pulls) != 1 || !pulls[0].Draft || len(world.host.Calls("graphql")) != 0 {
		t.Fatalf("the run left %+v as %+v", left, pulls)
	}

	settings, refused, broken := sidecar.DefaultThreadSettings(), sidecar.ThreadHostRefusedForTest(), errors.New("no answer")
	settings.HostHeadPageCount = 3
	for name, c := range map[string]struct {
		answers []error
		read    bool
		asked   int
		err     error
	}{
		"to its end":    {answers: []error{nil, nil}, read: true, asked: 2},
		"no right":      {answers: []error{refused}, asked: 1},
		"past its cap":  {answers: []error{nil, nil, nil, nil}, asked: 3},
		"without a way": {answers: []error{nil, broken}, read: true, asked: 2, err: broken},
	} {
		if read, asked, err := sidecar.TemplateCiPagesForTest(settings, c.answers...); read != c.read || asked != c.asked || !errors.Is(err, c.err) {
			t.Errorf("%s: read %v after %d pages, %v", name, read, asked, err)
		}
	}
}
