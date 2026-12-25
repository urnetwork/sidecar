//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

// Why a container's Finish refuses, for a test beside a real EVS world.
var (
	ErrThreadContainerRemoteForTest = errThreadContainerRemote
	ErrThreadContainerBranchForTest = errThreadContainerBranch
	ErrThreadContainerPullForTest   = errThreadContainerPull
)

// The enclave whose agents' container is the folder at root, its Git run by git, and what its end check files there.
type ContainerThreadsForTest struct {
	container *testThreadContainer
	daemon    *Harness
	store     *ThreadStore
	enclave   Id
	name      string
}

// The enclave called name, for tests outside the package, its threads in memory: in those of beside, another enclave of
// the same person, where there is one.
func NewContainerThreadsForTest(root string, name string, beside *ContainerThreadsForTest, git func(ctx context.Context, directory string, args []string) (*GitResult, error)) *ContainerThreadsForTest {
	self := &ContainerThreadsForTest{container: &testThreadContainer{testHarnessBashContainer: newTestHarnessBashContainer(), root: root, git: git}, enclave: NewId(), name: name}
	if beside != nil {
		self.store = beside.store
	} else {
		self.store, _ = newThreadTestStore(nil)
	}
	self.daemon = &Harness{clock: RealClock{}, container: self.container}
	self.daemon.threads = &harnessThreads{harness: self.daemon, store: &testThreadEnclaveStore{ThreadStore: self.store, device: self.enclave}}
	return self
}

// Files the scan's finding of what on branch, or answers what became of it: nil where the scan finds none.
func (self *ContainerThreadsForTest) File(t *testing.T, what ThreadWhat, branch string) *ThreadFiling {
	t.Helper()
	scans, err := threadContainerScans(t.Context(), self.container, "/workspace", func(string) []EvsGitOid { return nil }, nil, self.store.Settings(), time.Now().UnixMilli(), nil)
	if err != nil || len(scans) != 1 || scans[0].Unverified != nil {
		t.Fatalf("the container's scan %+v, %v", scans, err)
	}
	for _, finding := range scans[0].Findings {
		if finding.What == what && finding.Where.Branch == branch {
			run, agent := NewId(), NewId()
			finding.Source = ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, SidecarId: &self.enclave}
			filed, err := self.store.File(t.Context(), &ThreadFileArgs{Thread: finding, Source: RecordSourceObserved, Container: scans[0].Container})
			if err != nil {
				t.Fatal(err)
			}
			return filed
		}
	}
	return nil
}

// Closes version as the person's Finish at commit does.
func (self *ContainerThreadsForTest) Finished(t *testing.T, version *ThreadVersion, commit EvsGitOid) {
	t.Helper()
	decision := &threadDecision{store: self.store, version: version}
	if _, err := decision.mark(t.Context(), ThreadStateFinished, ThreadEvidenceReachable, "Merged "+commit.String()); err != nil {
		t.Fatal(err)
	}
}

// Ends the Finish of version, which runner published and Finished closed.
func (self *ContainerThreadsForTest) Settle(t *testing.T, runner ThreadFinishRunner, version *ThreadVersion) {
	t.Helper()
	runner.(threadFinishSettler).settle(t.Context(), version)
}

// Has the enclave read version's repository again, and returns what is left open there.
func (self *ContainerThreadsForTest) Look(t *testing.T, version *ThreadVersion) []*ThreadVersion {
	t.Helper()
	if err := self.files().look(t.Context(), version.Thread); err != nil {
		t.Fatal(err)
	}
	return self.Open(t)
}

// The threads that count.
func (self *ContainerThreadsForTest) Open(t *testing.T) []*ThreadVersion {
	t.Helper()
	versions, err := self.store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(versions, func(version *ThreadVersion) bool { return !version.Thread.State.Counted() })
}

// The container's files, asked for through its own daemon.
func (self *ContainerThreadsForTest) files() *threadContainerFiles {
	return &threadContainerFiles{settings: self.store.Settings(), name: self.name, ask: func(ctx context.Context, request []byte, limit int64) ([]byte, error) {
		return self.daemon.answerThreadContainerWork(ctx, request)
	}}
}

// The person's Finish all of the container's repository by merges, on their device. Each merge is finish's.
func (self *ContainerThreadsForTest) FinishAll(t *testing.T, finish func() ThreadFinishRunner) (*ThreadPreview, error) {
	t.Helper()
	all := &ContainerFinishForTest{Repository: "/workspace", Enclaves: map[*ContainerThreadsForTest]func() ThreadFinishRunner{self: finish}}
	return all.Finish(t)
}

// A Finish all on the person's device, over work that enclaves with the same threads hold.
type ContainerFinishForTest struct {
	// The one repository finished, by merges; "" finishes the whole list, each repository as its history says.
	Repository string
	// Makes the merges of each enclave's work.
	Enclaves map[*ContainerThreadsForTest]func() ThreadFinishRunner
	// Makes the merges of what runs on the person's device saved; nil where there are none.
	Saved func() ThreadFinishRunner
}

// The sheet, confirmed and approved once as it shows the work, and how its Finish ended.
func (self *ContainerFinishForTest) Finish(t *testing.T) (*ThreadPreview, error) {
	t.Helper()
	approvals := 0
	var store *ThreadStore
	for enclave := range self.Enclaves {
		store = enclave.store
	}
	device := &Harness{clock: RealClock{}}
	device.threads = &harnessThreads{harness: device, store: store, work: threadWorkHost{
		approve: threadTestGate(&approvals),
		member:  self.Saved,
		branch: func(files *threadContainerFiles) ThreadFinishRunner {
			for enclave, finish := range self.Enclaves {
				if enclave.name == files.name {
					return finish()
				}
			}
			return nil
		},
		container: func(_ context.Context, holder Id) *threadContainerFiles {
			for enclave := range self.Enclaves {
				if enclave.enclave == holder {
					return enclave.files()
				}
			}
			return nil
		},
	}}
	choice := &ThreadChoice{Verb: ThreadFinish, All: true, Repository: self.Repository}
	if self.Repository != "" {
		choice.Practice = ThreadFinishMerge
	}
	sheet, err := device.PreviewThread(t.Context(), choice)
	if err != nil || sheet.Blocked != "" || sheet.Plan == nil {
		t.Fatalf("the sheet %+v, %v", sheet, err)
	}
	err = device.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed)
	if approvals != 1 {
		t.Errorf("the batch asked %d times", approvals)
	}
	return sheet, err
}

// Ends a run on the person's device, whose client is client: what it left in the workspace repo is saved in EVS and filed.
func (self *ContainerThreadsForTest) Saved(t *testing.T, repo *GitRepository, client Id) *ThreadVersion {
	t.Helper()
	run, agent := NewId(), NewId()
	filed, err := repo.PreserveThreadWorkspace(t.Context(), &ThreadWorkspaceArgs{Store: self.store,
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent}, Committer: &GitCommitter{ClientId: client, Name: "ur"}})
	if err != nil {
		t.Fatal(err)
	}
	return filed.Version
}

// The person's Finish of what a run on their device saved, published as client.
func (self *ContainerThreadsForTest) SavedRunner(args *GitEvsArgs, client Id) ThreadFinishRunner {
	return &threadMemberFinish{settings: self.store.Settings(), access: func(context.Context, *ThreadVersion) (*GitEvsArgs, Id, error) {
		return args, client, nil
	}}
}

// The thread filed as version, as it stands now.
func (self *ContainerThreadsForTest) Now(t *testing.T, version *ThreadVersion) *Thread {
	t.Helper()
	held, err := self.store.Get(t.Context(), version.Thread.Id)
	if err != nil {
		t.Fatal(err)
	}
	return held.Thread
}

// The person's Finish of version, whose device publishes as client and reaches the origin the container names only
// where may allows it.
func (self *ContainerThreadsForTest) Runner(args *GitEvsArgs, client Id, may func(address string) error) ThreadFinishRunner {
	return newThreadContainerFinish(self.files(), self.store.Settings(), func(ctx context.Context, holder Id, address string) (*GitEvsArgs, Id, error) {
		if holder != self.enclave {
			return nil, Id{}, ErrSidecarApprovalAuthority
		}
		if err := may(address); err != nil {
			return nil, Id{}, err
		}
		return args, client, nil
	})
}

// Exercise the real runner with an isolated EVS client's ephemeral fixture authority.
func MemberThreadFinishForTest(args *GitEvsArgs, client Id, version *ThreadVersion) ThreadFinishRunner {
	return &threadMemberFinish{settings: DefaultThreadSettings(), access: func(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error) {
		if v != version {
			return nil, Id{}, ErrSidecarApprovalAuthority
		}
		return args, client, nil
	}}
}

// Round-trip one authenticated run branch and check that stale reviews and a second Restore cannot move it.
func MemberThreadDropForTest(ctx context.Context, args *GitEvsArgs, client Id, t *Thread) error {
	holder := &threadDropLocal{settings: DefaultThreadSettings(), member: func(context.Context, *Thread) (*GitEvsArgs, Id, error) { return args, client, nil }}
	s, err := holder.inspect(ctx, t)
	if err != nil {
		return fmt.Errorf("inspect: %w", err)
	}
	if len(s.Loss.Commits) != 1 || s.Loss.Tip != t.Where.Oid.String() {
		return ErrThreadInvalid
	}
	stale := *s
	stale.BranchVersion++
	if err := holder.remove(ctx, t, &stale); err == nil {
		return ErrThreadInvalid
	}
	if err := holder.remove(ctx, t, s); err != nil {
		return fmt.Errorf("remove: %w", err)
	}
	if err := holder.restorable(ctx, t, s); err != nil {
		return fmt.Errorf("restore preview: %w", err)
	}
	if _, err := holder.inspect(ctx, t); err == nil {
		return ErrThreadInvalid
	}
	if err := holder.restore(ctx, t, s); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if err := holder.restore(ctx, t, s); err == nil {
		return ErrThreadInvalid
	}
	if err := holder.remove(ctx, t, s); err == nil {
		return ErrThreadInvalid
	}
	return nil
}
