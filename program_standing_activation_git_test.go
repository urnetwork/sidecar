//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Only this schedule exercises a Git repository and publishes a branch.
// It uses the same host set as the clone and hook fixtures.
package sidecar_test

import (
	"bytes"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// The phone must see the exact opt-in before it grants the program this one branch.
// The enrolled scheduler must read the same consent and respect a later narrowing.
func TestProgramFinishStandingActivation(t *testing.T) {
	testStandingActivation(t, standingWithBranch, func(world *testRecordWorld, laptop *testRecordDevice, network sidecar.Id, requester *sidecar.Sidecar) ([]sidecar.ProgramStandingFinish, standingBranchRun) {
		t.Helper()
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		settings := evsgit.DefaultWorldSettings()
		settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
		gitWorld := evsgit.NewMemberWorld(t, settings, network, world.memberId)
		writer := gitWorld.Device("writer", nil)
		bundled := gitWorld.MemberDevice("runner", nil, requester.Identity().ClientId, &sidecartest.FakeGkmSigner{SidecarId: laptop.sidecarId, PrivateKey: laptop.key})
		sessionSettings := *settings
		sessionSettings.RepoKind = protocol.RepoKind_REPO_KIND_VAULT
		sessionWorld := evsgit.NewMemberRepoWorld(t, &sessionSettings, network, world.memberId, world.vaultId)
		sessions := sessionWorld.MemberDevice("session", nil, requester.Identity().ClientId, &sidecartest.FakeGkmSigner{SidecarId: laptop.sidecarId, PrivateKey: laptop.key})
		dir := writer.Clone()
		writer.Commit(dir, "start", map[string]*string{"README.md": evsgit.Text("original\n")})
		if body, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("fixture push: %s", body)
		}
		remote := gitWorldUrl(gitWorld)
		grant := []sidecar.ProgramStandingFinish{{Repository: remote, Destination: remote, Branch: "nightly", Target: string(sidecar.EvsMainRefName), Remote: "origin", Practice: sidecar.ThreadFinishMerge}}
		return grant, func(signed *sidecar.ProgramFinishWorldForTest, record, answers *sidecar.SidecarRecord, schedule sidecar.Id) {
			t.Helper()
			runStandingBranch(t, world, signed, requester, record, gitWorld, bundled, sessions, schedule, standingEntriesBeside(t, laptop, answers))
		}
	})
}

// Runs a read of laptop's while the phone, whose record answers is, writes an entry into their vault just before each of
// the read's listings of it from the first-th to the last-th, and answers how many listings there were. None from 0 to 0.
func standingEntriesBeside(t *testing.T, laptop *testRecordDevice, answers *sidecar.SidecarRecord) func(first, last int, read func()) int {
	return func(first, last int, read func()) int {
		t.Helper()
		var listed atomic.Int64
		laptop.tap.setListing(func(repoId sidecar.Id) {
			if repoId != laptop.world.vaultId {
				return
			}
			if count := int(listed.Add(1)); count < first || last < count {
				return
			}
			if _, err := answers.Writer().Append(testRecordNote(nil, "beside the runner's read")); err != nil {
				t.Error(err)
			} else if err := answers.Flush(t.Context()); err != nil {
				t.Error(err)
			}
		})
		defer laptop.tap.setListing(nil)
		read()
		return int(listed.Load())
	}
}

// Execute a pair of approved synthetic occurrences against the real journal,
// Git publication and signed transport, retaining the exact enrolled holder.
func runStandingBranch(t *testing.T, world *testRecordWorld, signed *sidecar.ProgramFinishWorldForTest, core *sidecar.Sidecar, record *sidecar.SidecarRecord, repo *evsgit.World, bundled, sessions *evsgit.Device, schedule sidecar.Id, beside func(first, last int, read func()) int) {
	t.Helper()
	files := sidecartest.NewFakeStore()
	directory, err := files.Root().Directory("session", "session")
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := sidecar.NewRedactor(bytes.NewReader(bytes.Repeat([]byte{0x38}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := sidecar.NewSessionJournal(&sidecar.SessionJournalArgs{Record: record, Store: directory, Redactor: redactor,
		Ingest: sidecar.DefaultSidecarSettings().Ingest, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	threads, err := sidecar.NewThreadStore(record, nil, world.clock)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &sidecar.GitEvsArgs{Evs: bundled.Client}
	signed.Exercise(t, core, journal, threads, schedule, world.vaultId, fixture, sessions.Client,
		func(now time.Time) { world.clock.AdvanceTo(now) }, beside)
	_, _, dir, _ := gitWorldClone(t, repo, bundled, "main", "")
	content, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil || string(content) != "verified nightly report\n" {
		t.Fatal("published branch not readable at the approved target", err)
	}
}
