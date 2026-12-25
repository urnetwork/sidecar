//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A parked install whose runner stops and starts again (DESIGN-COMPUTE §41.7, §41.12), at a git host with real git
// behind it and on a real approval ledger.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

const testTemplateInstallBranch = "ur/guardrails/install"

// The repository and a parked install in it.
func newTestTemplateInstallPull(t *testing.T) (*testImportRepositoryWorld, *sidecar.TemplateInstallPullForTest) {
	t.Helper()
	var install *sidecar.TemplateInstallPullForTest
	world, _ := newTestTemplatePull(t, &testImportRepositoryArgs{ready: true}, func(world *testImportRepositoryWorld, runs *sidecar.TemplatePullArgsForTest) {
		install = sidecar.NewTemplateInstallPullForTest(t, runs, world.hostHeads()["main"], testTemplatePullFiles(), map[string]string{"rates.go": "package api\n\nconst rate = 1\n"})
	})
	return world, install
}

// Holds the host to the install's one push and one pull request, or to none.
func (self *testImportRepositoryWorld) installed(count int) {
	self.t.Helper()
	if pushes, pulls, drafts := self.hostPushes(testTemplateInstallBranch), self.hostPulls(), self.host.Calls("pulls.create"); len(pushes) != count || len(pulls) != count || len(drafts) != count {
		self.t.Fatalf("the host has %d pushes, %d pull requests and %d drafts sent, not %d of each", len(pushes), len(pulls), len(drafts), count)
	}
}

// A runner that stopped while its person was asked has asked once: the next start waits for that same request, and an
// answer given meanwhile is that answer, a no as much as a yes.
func TestTemplateInstallAsksOnceAcrossARestart(t *testing.T) {
	for name, yes := range map[string]bool{"yes": true, "no": false} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world, install := newTestTemplateInstallPull(t)
			if pull, _, err := install.Start(func(stop func()) { stop() }); !errors.Is(err, context.Canceled) || install.Asked() != 1 {
				t.Fatalf("the stopped runner left %q %v after %d questions", pull, err, install.Asked())
			}
			world.installed(0)
			install.Answer(yes)
			waited := 0
			pull, request, err := install.Start(func(stop func()) { waited++ })
			if install.Asked() != 1 {
				t.Fatalf("the person was asked %d times", install.Asked())
			}
			if !yes {
				if !sidecar.TemplateDeclinedByPersonForTest(err) || waited != 0 {
					t.Fatalf("their no came to %q %v after %d waits", pull, err, waited)
				}
				world.installed(0)
				return
			}
			if err != nil || pull != "1" || !install.Spent(request) || world.hostHeads()[testTemplateInstallBranch] != install.Head() {
				t.Fatalf("their yes came to %q %v", pull, err)
			}
			world.installed(1)
		}()
	}
}

// What an install delivered is delivered, whatever its person did with it while the runner waited for CI: the next
// start reads the same pull request back, sends nothing again and brings no deleted branch back.
func TestTemplateInstallDeliversOnceAcrossARestart(t *testing.T) {
	for name, then := range map[string]func(world *testImportRepositoryWorld) error{
		"open": func(world *testImportRepositoryWorld) error { return nil },
		"merged": func(world *testImportRepositoryWorld) error {
			if err := world.host.SetPullDraft(testImportHostRepository, 1, "dana", false); err != nil {
				return err
			}
			if _, err := world.host.MergePull(t.Context(), &computetest.FakeGitMergeArgs{Repository: testImportHostRepository, Number: 1, Login: "dana"}); err != nil {
				return err
			}
			return world.host.DeleteBranch(t.Context(), testImportHostRepository, testTemplateInstallBranch, "dana")
		},
		"closed": func(world *testImportRepositoryWorld) error {
			return world.host.ClosePull(testImportHostRepository, 1, "dana")
		},
		"added to": func(world *testImportRepositoryWorld) error {
			_, err := world.host.Commit(t.Context(), &computetest.FakeGitCommitArgs{Repository: testImportHostRepository, Branch: testTemplateInstallBranch, Author: "dana", Message: "Mine too", Files: map[string]string{"mine": "mine\n"}})
			return err
		},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world, install := newTestTemplateInstallPull(t)
			if standing := install.Standing(); standing != "" {
				t.Fatalf("pull request %s stands before the install", standing)
			}
			first, request, err := install.Start(func(stop func()) { install.Answer(true) })
			if err != nil || first != "1" {
				t.Fatalf("the install came to %q %v", first, err)
			}
			world.installed(1)
			if err := then(world); err != nil {
				t.Fatal(err)
			}
			head := world.hostHeads()[testTemplateInstallBranch]
			if standing := install.Standing(); standing != "1" {
				t.Fatalf("the install's pull request reads as %q", standing)
			}
			again, same, err := install.Start(func(stop func()) { t.Error("the person was asked again") })
			if err != nil || again != "1" || same != request || install.Asked() != 1 || world.hostHeads()[testTemplateInstallBranch] != head {
				t.Fatalf("the next start came to %q %v under another request, or moved the branch", again, err)
			}
			if pulls, drafts := world.hostPulls(), world.host.Calls("pulls.create"); len(pulls) != 1 || len(drafts) != 1 {
				t.Fatalf("the host has %d pull requests from %d drafts sent", len(pulls), len(drafts))
			}
		}()
	}
}

// A vault out of reach between the question and its answer ends neither: the runner reads again whether its run stands,
// and the yes is delivered under the one request. One that stays away ends the run, which has sent nothing.
func TestTemplateDeliveryOutlivesAVaultAway(t *testing.T) {
	world, install := newTestTemplateInstallPull(t)
	reads := install.VaultAway(2)
	pull, request, err := install.Start(func(stop func()) { install.Answer(true) })
	if err != nil || pull != "1" || install.Asked() != 1 || !install.Spent(request) || reads.Load() < 3 {
		t.Fatalf("their yes came to %q %v after %d questions and %d reads", pull, err, install.Asked(), reads.Load())
	}
	world.installed(1)

	world, install = newTestTemplateInstallPull(t)
	reads = install.VaultAway(3)
	if pull, _, err := install.Start(func(stop func()) { t.Error("the run waits for its person with no vault") }); err == nil || install.Asked() != 1 || reads.Load() != 3 {
		t.Fatalf("a vault that stayed away came to %q %v after %d questions and %d reads", pull, err, install.Asked(), reads.Load())
	}
	world.installed(0)
}

// A connection lost in the middle of the yes leaves its use uncertain. The next start finds the draft whose answer was
// lost. One that never arrived can't be told from it by the runner's own record, so it is not sent again: the install
// ends without a pull request, and its person isn't asked twice.
func TestTemplateInstallFinishesALostDelivery(t *testing.T) {
	for name, one := range map[string]struct {
		kind computetest.FakeGitFaultKind
		pull string
	}{
		"answer lost": {kind: computetest.FakeGitFaultDropAfter, pull: "1"},
		"draft lost":  {kind: computetest.FakeGitFaultDropBefore},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world, install := newTestTemplateInstallPull(t)
			fault, err := world.host.AddFault(&computetest.FakeGitFault{Kind: one.kind, Operation: "pulls.create", Count: -1})
			if err != nil {
				t.Fatal(err)
			}
			pull, sent, err := install.Start(func(stop func()) { install.Answer(true) })
			if err == nil || sent == (sidecar.Id{}) {
				t.Fatalf("the lost connection came to %q under %s", pull, sent)
			}
			fault.Remove()
			// a start that can't read the host names the request too: its push is there
			unread, err := world.host.AddFault(&computetest.FakeGitFault{Kind: computetest.FakeGitFaultDropBefore, Operation: "pulls", Count: -1})
			if err != nil {
				t.Fatal(err)
			}
			if pull, request, err := install.Start(func(stop func()) {}); err == nil || request != sent {
				t.Fatalf("a start that can't read the host came to %q under %s: %v", pull, request, err)
			}
			unread.Remove()
			if pushes := world.hostPushes(testTemplateInstallBranch); len(pushes) != 1 {
				t.Fatalf("the host has %d pushes", len(pushes))
			}
			drafts := len(world.host.Calls("pulls.create"))
			pull, request, err := install.Start(func(stop func()) {})
			if pull != one.pull || (err == nil) != (one.pull != "") || err == nil && !install.Spent(request) || install.Asked() != 1 {
				t.Fatalf("the next start came to %q %v after %d questions", pull, err, install.Asked())
			}
			if again := len(world.host.Calls("pulls.create")); again != drafts {
				t.Fatalf("the next start sent %d more drafts", again-drafts)
			}
			pulls := world.hostPulls()
			if pushes := world.hostPushes(testTemplateInstallBranch); len(pushes) != 1 || (len(pulls) != 0) != (one.pull != "") || len(pulls) == 1 && !pulls[0].Draft || 1 < len(pulls) {
				t.Fatalf("the host has %d pushes and %d pull requests", len(pushes), len(pulls))
			}
		}()
	}
}

// A runner that keeps running takes its own lost answer up as one that starts again does (DESIGN-COMPUTE §41.29): it
// finds the draft at the host and goes on, under the one yes, whose record says first that nobody knew and then that it
// was used. A draft the host never shows is not sent again, and the install ends without a pull request.
func TestTemplateInstallTakesUpItsOwnLostAnswer(t *testing.T) {
	for name, one := range map[string]struct {
		kind computetest.FakeGitFaultKind
		pull string
		uses []sidecar.ApprovalOutcomeState
	}{
		"answer lost": {kind: computetest.FakeGitFaultDropAfter, pull: "1", uses: []sidecar.ApprovalOutcomeState{sidecar.ApprovalOutcomeUncertain, sidecar.ApprovalOutcomeDone}},
		"draft lost":  {kind: computetest.FakeGitFaultDropBefore},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world, install := newTestTemplateInstallPull(t)
			fault, err := world.host.AddFault(&computetest.FakeGitFault{Kind: one.kind, Operation: "pulls.create", Count: -1})
			if err != nil {
				t.Fatal(err)
			}
			defer fault.Remove()
			answered := false
			pull, err := install.Finish(func() {
				if !answered {
					answered = true
					install.Answer(true)
				}
			})
			if pull != one.pull || (err == nil) != (one.pull != "") || install.Asked() != 1 || fault.ActedCount() != 1 {
				t.Fatalf("the install came to %q %v after %d questions and %d drafts sent", pull, err, install.Asked(), fault.ActedCount())
			}
			pulls := world.hostPulls()
			if pushes := world.hostPushes(testTemplateInstallBranch); len(pushes) != 1 || (len(pulls) == 1) != (one.pull != "") || 1 < len(pulls) {
				t.Fatalf("the host has %d pushes and %d pull requests", len(pushes), len(pulls))
			}
			uses := install.Uses()
			if one.uses != nil && !slices.Equal(uses, one.uses) || len(uses) == 0 || one.uses == nil && slices.Contains(uses, sidecar.ApprovalOutcomeDone) {
				t.Fatalf("the record says of their one yes: %v", uses)
			}
		}()
	}
}
