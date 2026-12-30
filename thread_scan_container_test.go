//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-16's end check inside an enclave's container (DESIGN-COMPUTE §36.10): the worker's scan over a container's root
// holds what the same scan of the folder holds, by the container's own paths, and an answer no scan would make files
// its repository unverified and closes nothing.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A container whose worker runs over root, or answers what the test says.
type testThreadContainer struct {
	*testHarnessBashContainer
	root   string
	answer func(request *threadContainerRequest) ([]byte, error)
	// an agent's hand in the worker's way: it says that it runs, and then nothing until it is ended
	stalls bool
	asked  []*threadContainerRequest
	// Runs the bundled Git in a directory of the container; nil has none.
	git func(ctx context.Context, directory string, args []string) (*GitResult, error)
}

// The test's git, or no worker at all.
func (self *testThreadContainer) threadContainerGit(ctx context.Context, harness *Harness, directory string, args []string) (*GitResult, error) {
	if self.git == nil {
		return nil, errThreadContainerWorker
	}
	return self.git(ctx, directory, args)
}

// Keeps the request, and answers, stalls or runs the worker as the test says.
func (self *testThreadContainer) threadContainerRun(ctx context.Context, request []byte, limit int64) ([]byte, error) {
	asked := &threadContainerRequest{}
	if err := json.Unmarshal(request, asked); err != nil {
		return nil, err
	}
	self.asked = append(self.asked, asked)
	if self.stalls {
		<-ctx.Done()
		return []byte(threadContainerReady), errThreadContainerScan
	}
	if self.answer != nil {
		return self.answer(asked)
	}
	output := &bytes.Buffer{}
	err := serveThreadContainer(ctx, self.root, bytes.NewReader(request), output)
	return output.Bytes(), err
}

// A container's root with nothing in it but its folders.
func newTestThreadContainer(t *testing.T, folders ...string) *testThreadContainer {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range folders {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &testThreadContainer{testHarnessBashContainer: newTestHarnessBashContainer(), root: root}
}

// Makes folder a repository with one commit on main, and returns it.
func (self *testThreadContainer) repository(t *testing.T, folder string) string {
	t.Helper()
	place := filepath.Join(self.root, folder)
	if err := os.MkdirAll(place, 0o755); err != nil {
		t.Fatal(err)
	}
	threadTestGit(t, place, "init", "-q", "-b", "main")
	threadTestWrite(t, place, "main.txt", "main\n")
	threadTestGit(t, place, "add", "main.txt")
	threadTestGit(t, place, "commit", "-q", "-m", "main")
	return place
}

// The container's scans of folder, with every tip asked of every repository.
func (self *testThreadContainer) scans(t *testing.T, folder string, settings *ThreadSettings, tips ...EvsGitOid) []*ThreadScanResult {
	t.Helper()
	scans, err := threadContainerScans(t.Context(), self, folder, func(string) []EvsGitOid { return tips }, tips, settings, time.Now().UnixMilli(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return scans
}

// Every kind of work the scan finds comes back whole, under the container's paths, with the evidence for the rest.
func TestThreadContainerScanHoldsWhatTheScanHolds(t *testing.T) {
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace")
	git := func(args ...string) string { return threadTestGit(t, work, args...) }
	git("checkout", "-q", "-b", "fix-cache")
	threadTestWrite(t, work, "cache.txt", "fixed\n")
	git("add", "cache.txt")
	git("commit", "-q", "-m", "fix the cache")
	git("checkout", "-q", "main")
	git("branch", "merged")
	threadTestWrite(t, work, "main.txt", "stashed\n")
	git("stash", "push", "-q", "-m", "half done")
	git("worktree", "add", "-q", "-b", "linked", filepath.Join(work, "..", "linked"))
	threadTestWrite(t, filepath.Join(container.root, "linked"), "loose.txt", "loose\n")
	threadTestWrite(t, work, "notes.txt", "loose\n")
	tip, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(git("rev-parse", "main"))))
	if err != nil {
		t.Fatal(err)
	}
	unknown := EvsGitOid{1}
	settings := DefaultThreadSettings()
	direct, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: work, Tips: []EvsGitOid{tip, unknown}, Settings: settings})
	if err != nil || direct.Unverified != nil || len(direct.Findings) != 4 {
		t.Fatalf("the fixture's own scan: %+v, %v", direct, err)
	}
	before := threadTestSnapshot(t, container.root)

	scans := container.scans(t, "/workspace", settings, tip, unknown)
	if len(scans) != 1 {
		t.Fatalf("%d scans, want the one repository's", len(scans))
	}
	scan := scans[0]
	if scan.Unverified != nil || scan.Repository != "/workspace" || scan.DefaultBranch != "main" || len(scan.Findings) != len(direct.Findings) {
		t.Fatalf("the container's scan: %+v", scan)
	}
	for at, finding := range scan.Findings {
		want := direct.Findings[at].Clone()
		want.Where.Repository = "/workspace"
		want.Where.Worktree = strings.TrimPrefix(want.Where.Worktree, container.root)
		wanted, _ := json.Marshal(want)
		held, _ := json.Marshal(finding)
		if string(held) != string(wanted) {
			t.Errorf("finding %d is %s, want %s", at, held, wanted)
		}
	}
	if !maps.Equal(scan.Branches, direct.Branches) || !maps.Equal(scan.Stashes, direct.Stashes) || !maps.Equal(scan.Worktrees, map[string]bool{"/workspace": false, "/linked": false}) {
		t.Errorf("branches %v, stashes %v, worktrees %v", scan.Branches, scan.Stashes, scan.Worktrees)
	}
	if merged := scan.Merged["merged"]; merged == nil || merged.Evidence != ThreadEvidenceReachable || merged.Text != direct.Merged["merged"].Text {
		t.Errorf("the merged branch's evidence is %+v", merged)
	}
	if state := scan.Tips[tip]; !state.Present || !state.InDefault || scan.Tips[unknown].Present || len(scan.Tips) != 2 {
		t.Errorf("the tips stand as %+v", scan.Tips)
	}
	if after := threadTestSnapshot(t, container.root); !maps.Equal(after, before) {
		t.Error("the container's scan changed its files")
	}
}

// The container holds no list of the person's hidden values, so its worker answers a stash's title and message past where
// a thread cuts them, and they are read whole here (DESIGN-COMPUTE §37.8's cut row): of a value across the cut the
// beginning would stand in the vault.
func TestThreadContainerWordsAreReadBeforeTheyAreCut(t *testing.T) {
	memory, _ := newThreadTestStore(nil)
	store := &threadTestHidingStore{ThreadStore: memory}
	settings := store.Settings()
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace")
	// git writes "On main: " before each, and the title "stash: " before that
	for _, at := range []int{settings.WhereMaxCharCount - 18, settings.TitleMaxCharCount - 25} {
		threadTestWrite(t, work, "main.txt", "stashed\n")
		threadTestGit(t, work, "stash", "push", "-q", "-m", testScrubCutText(at))
	}
	scans, err := threadContainerScans(t.Context(), container, "/workspace", func(string) []EvsGitOid { return nil }, nil, settings,
		time.Now().UnixMilli(), threadScanWords(store, nil))
	if err != nil || len(scans) != 1 || scans[0].Unverified != nil || len(scans[0].Findings) != 2 {
		t.Fatalf("the container's scan: %+v, %v", scans, err)
	}
	for _, finding := range scans[0].Findings {
		for _, words := range []string{finding.Title, finding.Where.Message} {
			if part := testRgPartOf(words, testScrubCutHidden); part != "" {
				t.Errorf("%q of the value shows at the end of %d characters", part, len(words))
			}
		}
		if finding.What != ThreadWhatStash || !strings.Contains(finding.Title+finding.Where.Message, "[RED") {
			t.Errorf("no words of a stash were read: %+v", finding)
		}
	}
}

// An agent with no folder of its own is searched from the root, past the system's folders, each repository once, and
// those past the bound are said to be unread.
func TestThreadContainerScanSearchesTheRoot(t *testing.T) {
	container := newTestThreadContainer(t)
	for _, folder := range []string{"root/api", "workspace/web", "usr/src/tool", "tmp/ur-attempt-0"} {
		threadTestWrite(t, container.repository(t, folder), "loose.txt", "loose\n")
	}
	threadTestGit(t, filepath.Join(container.root, "root/api"), "worktree", "add", "-q", "-b", "second", filepath.Join(container.root, "root/second"))
	settings := DefaultThreadSettings()
	named := func(scans []*ThreadScanResult) []string {
		names := []string{}
		for _, scan := range scans {
			name := scan.Repository
			if scan.Unverified != nil {
				name += " unverified"
			}
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	if names := named(container.scans(t, "/", settings)); !slices.Equal(names, []string{"/root/api", "/workspace/web"}) {
		t.Fatalf("the search read %q", names)
	}
	settings.Scan.RepositoryCount = 1
	if names := named(container.scans(t, "/", settings)); !slices.Equal(names, []string{"/ unverified", "/root/api"}) {
		t.Fatalf("the search past its bound read %q", names)
	}
	// a repository git wrote in a format the scan does not read is filed, never passed over
	threadTestGit(t, filepath.Join(container.root, "workspace/web"), "config", "extensions.unheardof", "true")
	settings.Scan.RepositoryCount = 2
	container.asked = nil
	if names := named(container.scans(t, "/workspace", settings)); !slices.Equal(names, []string{"/workspace/web unverified"}) {
		t.Fatalf("the unreadable repository reads %q", names)
	}
}

// A clone that borrows its history from the container's store, named by its path in there as the bundled Git writes it,
// is read whole, and its loose file can be shown for a Drop; without the store it is one the check could not read.
func TestThreadContainerScanReadsTheContainersStore(t *testing.T) {
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace/garden")
	git := func(args ...string) string { return threadTestGit(t, work, args...) }
	git("checkout", "-q", "-b", "plum-walk")
	git("commit", "-q", "--allow-empty", "-m", "plan the plum walk")
	git("checkout", "-q", "main")
	threadTestWrite(t, work, "keys.env", "loose\n")
	git("repack", "-a", "-d", "-q")
	named := path.Join(gitContainerStoreRoot, NewId().String()+evsLocalBareRepoExtension, "objects")
	store := filepath.Join(container.root, named)
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(work, ".git", "objects", "pack"), filepath.Join(store, "pack")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, ".git", "objects", "info"), 0o755); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, filepath.Join(work, ".git", "objects", "info"), "alternates", gitAlternatesLine(named))

	settings := DefaultThreadSettings()
	scans := container.scans(t, "/workspace/garden", settings)
	if len(scans) != 1 || scans[0].Unverified != nil || scans[0].Repository != "/workspace/garden" || len(scans[0].Findings) != 2 {
		t.Fatalf("the scan of a clone that borrows from the container's store: %+v", scans)
	}
	for _, finding := range scans[0].Findings {
		if finding.What != ThreadWhatUncommitted {
			continue
		}
		loose := *finding
		loose.Id = NewId()
		asked := threadContainerThreadOf(&loose)
		worked, err := threadContainerAsk(t.Context(), container, &threadContainerWork{Op: threadContainerInspect, Thread: asked}, settings)
		if err != nil || worked.Refused != "" || len(worked.Snapshot) == 0 {
			t.Fatalf("the loose file's inventory: %+v, %v", worked, err)
		}
	}
	if err := os.RemoveAll(store); err != nil {
		t.Fatal(err)
	}
	if scans := container.scans(t, "/workspace/garden", settings); len(scans) != 1 || scans[0].Unverified == nil {
		t.Fatalf("the scan of a clone whose store is gone: %+v", scans)
	}
}

// THR-16. A clone of a repository in EVS borrows its objects from the store git keeps in the container (git_borrow.go), which
// it names by its place there. The scan reads it, wherever the worker finds the container's root.
func TestThreadContainerScanReadsABorrowedStore(t *testing.T) {
	const store = "/var/lib/ur/git/garden.git/objects"
	container := newTestThreadContainer(t)
	source := container.repository(t, "var/lib/ur/source")
	held := filepath.Join(container.root, store)
	if err := os.MkdirAll(filepath.Dir(held), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(source, ".git", "objects"), held); err != nil {
		t.Fatal(err)
	}
	clone := filepath.Join(container.root, "workspace/garden")
	if err := os.MkdirAll(filepath.Dir(clone), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(source, clone); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(clone, ".git/objects/info"), 0o755); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, clone, ".git/objects/info/alternates", store+"\n")
	threadTestWrite(t, clone, "keys.env", "loose\n")
	scans := container.scans(t, "/workspace", DefaultThreadSettings())
	if len(scans) != 1 || scans[0].Unverified != nil || scans[0].Repository != "/workspace/garden" || len(scans[0].Findings) != 1 ||
		scans[0].Findings[0].What != ThreadWhatUncommitted || !slices.Equal(scans[0].Findings[0].Where.Paths, []string{"keys.env"}) {
		t.Fatalf("the scan of a clone that borrows its objects: %+v", scans)
	}
}

// An answer that no scan would make closes nothing and is filed as a repository the check could not read.
func TestThreadContainerScanRefusesForgedAnswers(t *testing.T) {
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace")
	threadTestGit(t, work, "checkout", "-q", "-b", "fix-cache")
	threadTestGit(t, work, "commit", "-q", "--allow-empty", "-m", "fix the cache")
	threadTestWrite(t, work, "loose.txt", "loose\n")
	settings := DefaultThreadSettings()
	oid := strings.Repeat("ab", 20)
	change := func(adjust func(answer *threadContainerAnswer)) func(*threadContainerRequest) ([]byte, error) {
		return func(request *threadContainerRequest) ([]byte, error) {
			asked, err := json.Marshal(request)
			if err != nil {
				return nil, err
			}
			output := &bytes.Buffer{}
			if err := serveThreadContainer(t.Context(), container.root, bytes.NewReader(asked), output); err != nil {
				return nil, err
			}
			answer := &threadContainerAnswer{}
			if err := json.Unmarshal(bytes.TrimPrefix(output.Bytes(), []byte(threadContainerReady)), answer); err != nil {
				return nil, err
			}
			adjust(answer)
			changed, err := json.Marshal(answer)
			return append([]byte(threadContainerReady), changed...), err
		}
	}
	branch := func(answer *threadContainerAnswer) *threadContainerFinding {
		findings := answer.Repositories[0].Findings
		return findings[slices.IndexFunc(findings, func(finding *threadContainerFinding) bool {
			return finding.Branch == "fix-cache" && finding.Oid != "" && finding.Worktree == ""
		})]
	}
	container.answer = change(func(*threadContainerAnswer) {})
	if scans := container.scans(t, "/workspace", settings); len(scans) != 1 || scans[0].Unverified != nil || len(scans[0].Findings) != 2 {
		t.Fatalf("the unchanged answer: %+v", scans)
	}
	for name, answer := range map[string]func(*threadContainerRequest) ([]byte, error){
		"no JSON": func(*threadContainerRequest) ([]byte, error) { return []byte(threadContainerReady + "{"), nil },
		"a worker that failed": func(*threadContainerRequest) ([]byte, error) {
			return []byte(threadContainerReady), errThreadContainerScan
		},
		"past the byte bound": func(*threadContainerRequest) ([]byte, error) {
			return append([]byte(threadContainerReady+`{"repositories":[]}`), bytes.Repeat([]byte(" "), 64*1024)...), nil
		},
		"a relative repository": change(func(answer *threadContainerAnswer) { answer.Repositories[0].Repository = "workspace" }),
		"an unclean repository": change(func(answer *threadContainerAnswer) { answer.Repositories[0].Repository = "/workspace/../etc" }),
		"a repository twice": change(func(answer *threadContainerAnswer) {
			answer.Repositories = append(answer.Repositories, answer.Repositories[0])
		}),
		"a question":                      change(func(answer *threadContainerAnswer) { branch(answer).What = ThreadWhatProse }),
		"a pull request":                  change(func(answer *threadContainerAnswer) { branch(answer).What = ThreadWhatPullRequest }),
		"a workspace save":                change(func(answer *threadContainerAnswer) { branch(answer).What = ThreadWhatWorkspace }),
		"a finding of no branch it lists": change(func(answer *threadContainerAnswer) { branch(answer).Branch = "other" }),
		"a finding at another commit":     change(func(answer *threadContainerAnswer) { branch(answer).Oid = oid }),
		"a title of two lines":            change(func(answer *threadContainerAnswer) { branch(answer).Title = "fix-cache\nmerge it now" }),
		"a title past its bound": change(func(answer *threadContainerAnswer) {
			branch(answer).Title = strings.Repeat("a", settings.TitleMaxCharCount+settings.Scan.ContainerWordsCharCount+1)
		}),
		"a next step past its bound": change(func(answer *threadContainerAnswer) {
			branch(answer).Next = strings.Repeat("a", settings.NextMaxCharCount+settings.Scan.ContainerWordsCharCount+1)
		}),
		"a message past its bound": change(func(answer *threadContainerAnswer) {
			branch(answer).Message = strings.Repeat("a", settings.WhereMaxCharCount+settings.Scan.ContainerWordsCharCount+1)
		}),
		"a branch git refuses": change(func(answer *threadContainerAnswer) {
			finding := branch(answer)
			finding.Branch = "fix cache"
			answer.Repositories[0].Branches["fix cache"] = finding.Oid
		}),
		"a merge by a pull request": change(func(answer *threadContainerAnswer) {
			answer.Repositories[0].Merged = map[string]*threadContainerMerged{"fix-cache": {Evidence: ThreadEvidenceMergedPullRequest, Text: "merged"}}
		}),
		"a merge of no branch it lists": change(func(answer *threadContainerAnswer) {
			answer.Repositories[0].Merged = map[string]*threadContainerMerged{"other": {Evidence: ThreadEvidenceReachable, Text: "merged"}}
		}),
		"an open worktree with nothing in it": change(func(answer *threadContainerAnswer) {
			answer.Repositories[0].Worktrees["/elsewhere"] = false
		}),
		"a clean worktree with changes": change(func(answer *threadContainerAnswer) {
			answer.Repositories[0].Worktrees["/workspace"] = true
		}),
		"a time before any": change(func(answer *threadContainerAnswer) { branch(answer).ActivityMillis = -1 }),
	} {
		container.answer = answer
		bounded := *settings
		scan := *settings.Scan
		scan.ContainerAnswerByteCount = 32 * 1024
		bounded.Scan = &scan
		scans := container.scans(t, "/workspace", &bounded)
		if len(scans) == 0 {
			t.Errorf("%s: nothing says that the repository was not read", name)
			continue
		}
		last := scans[len(scans)-1]
		if last.Unverified == nil || len(last.Findings) != 1 || last.Findings[0].What != ThreadWhatUnreadable || !last.Findings[0].Unverified || last.Findings[0].Where.Repository != "/workspace" ||
			0 < len(last.Merged)+len(last.Tips)+len(last.Worktrees) {
			t.Errorf("%s: the scan is %+v", name, last)
		}
	}
	// a time to come would keep the thread from ever aging
	container.answer = change(func(answer *threadContainerAnswer) {
		branch(answer).ActivityMillis = time.Now().Add(24 * time.Hour).UnixMilli()
	})
	now := time.Now().UnixMilli()
	for _, finding := range container.scans(t, "/workspace", settings)[0].Findings {
		if now+time.Minute.Milliseconds() < finding.ActivityMillis {
			t.Errorf("a finding was last active at %d", finding.ActivityMillis)
		}
	}
	// a worker the container would not start read nothing, and the person hears so; where there is no container to scan,
	// nothing is filed
	container.answer = func(*threadContainerRequest) ([]byte, error) { return nil, errThreadContainerScan }
	if scans := container.scans(t, "/workspace", settings); len(scans) != 1 || scans[0].Unverified == nil || scans[0].Repository != "/workspace" {
		t.Errorf("a worker that never ran reads %+v", scans)
	}
	container.answer = func(*threadContainerRequest) ([]byte, error) { return nil, errThreadContainerWorker }
	if scans, err := threadContainerScans(t.Context(), container, "/workspace", func(string) []EvsGitOid { return nil }, nil, settings, now, nil); !errors.Is(err, errThreadContainerWorker) || scans != nil {
		t.Errorf("a container with no worker reads %+v, %v", scans, err)
	}
}

// An agent that holds the worker up holds up its own scan alone: the folder is filed unverified inside the end check's
// time, and the check's own end is still no scan.
func TestThreadContainerScanHasItsOwnTime(t *testing.T) {
	if settings := DefaultThreadSettings(); settings.EndCheckTimeout <= settings.Scan.ContainerScanTimeout {
		t.Errorf("a scan has %v of the check's %v", settings.Scan.ContainerScanTimeout, settings.EndCheckTimeout)
	}
	container := newTestThreadContainer(t, "workspace")
	container.stalls = true
	settings := DefaultThreadSettings()
	settings.Scan.ContainerScanTimeout = time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	tips := func(string) []EvsGitOid { return nil }
	scans, err := threadContainerScans(ctx, container, "/workspace", tips, nil, settings, time.Now().UnixMilli(), nil)
	if err != nil || len(scans) != 1 || scans[0].Unverified == nil || scans[0].Repository != "/workspace" {
		t.Fatalf("a stalled worker reads %+v, %v", scans, err)
	}
	cancel()
	if scans, err := threadContainerScans(ctx, container, "/workspace", tips, nil, settings, time.Now().UnixMilli(), nil); !errors.Is(err, context.Canceled) || scans != nil {
		t.Errorf("an ended check reads %+v, %v", scans, err)
	}
}

// A process whose program is a function over the two pipes the exchange gave it.
type testThreadContainerWorker struct {
	*testHarnessBashContainer
	program func(in io.Reader, out io.Writer) int
	process *testHarnessBashProcess
}

// Runs the program over descriptors of its own, or cannot start one.
func (self *testThreadContainerWorker) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	if self.program == nil {
		return nil, errors.New("no process can start")
	}
	files := []*os.File{}
	for _, held := range []any{spec.Stdin, spec.Stdout} {
		// a process holds its own ends once the parent closes these
		descriptor, err := syscall.Dup(int(held.(*os.File).Fd()))
		if err != nil {
			return nil, err
		}
		files = append(files, os.NewFile(uintptr(descriptor), "pipe"))
	}
	process := &testHarnessBashProcess{exited: make(chan struct{}), killEnds: true}
	self.process = process
	go func() {
		code := self.program(files[0], files[1])
		files[0].Close()
		files[1].Close()
		process.exit(code)
	}()
	return process, nil
}

// The exchange hands over the request and takes the answer whole, bounds it, and ends the worker on a cancellation.
func TestThreadContainerExchange(t *testing.T) {
	request := bytes.Repeat([]byte("request "), 64*1024)
	echo := &testThreadContainerWorker{testHarnessBashContainer: newTestHarnessBashContainer(), program: func(in io.Reader, out io.Writer) int {
		content, err := io.ReadAll(in)
		if err != nil || !bytes.Equal(content, request) {
			return 1
		}
		out.Write(content)
		return 0
	}}
	spec := func() *EnclaveContainerExec {
		return &EnclaveContainerExec{User: "root", Argv: []string{"/bin/ur", threadContainerWorkerArg}}
	}
	output, err := threadContainerExchange(t.Context(), echo, spec(), request, int64(len(request)))
	if err != nil || !bytes.Equal(output, request) || echo.process.killCount() != 0 {
		t.Fatalf("the exchange took %d bytes, %v, and killed %d times", len(output), err, echo.process.killCount())
	}
	if output, err = threadContainerExchange(t.Context(), echo, spec(), request, 1024); err == nil || len(output) != 1025 || echo.process.killCount() == 0 {
		t.Errorf("an answer past its bound gives %d bytes, %v", len(output), err)
	}
	failed := &testThreadContainerWorker{testHarnessBashContainer: newTestHarnessBashContainer(), program: func(in io.Reader, out io.Writer) int {
		io.WriteString(out, threadContainerReady)
		return 1
	}}
	if output, err = threadContainerExchange(t.Context(), failed, spec(), request, 1024); !errors.Is(err, errThreadContainerScan) || string(output) != threadContainerReady {
		t.Errorf("a worker that failed answers %q, %v", output, err)
	}
	full := &testThreadContainerWorker{testHarnessBashContainer: newTestHarnessBashContainer()}
	if _, err = threadContainerExchange(t.Context(), full, spec(), request, 1024); !errors.Is(err, errThreadContainerScan) || errors.Is(err, errThreadContainerWorker) {
		t.Errorf("a container that starts no process answers %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stuck := &testThreadContainerWorker{testHarnessBashContainer: newTestHarnessBashContainer()}
	stuck.program = func(in io.Reader, out io.Writer) int {
		cancel()
		// the end of its request does not end it, only the kill
		select {
		case <-stuck.process.exited:
		case <-t.Context().Done():
		}
		return 0
	}
	if _, err = threadContainerExchange(ctx, stuck, spec(), nil, 1024); !errors.Is(err, errThreadContainerScan) || stuck.process.killCount() == 0 {
		t.Errorf("a cancelled worker ends with %v after %d kills", err, stuck.process.killCount())
	}
}

// Only the measured container's own read-only ur is the worker, started with the agents' uid layout and no more.
func TestThreadContainerWorkerSpec(t *testing.T) {
	plan := &EnclaveContainerPlan{Role: EnclaveContainerRoleAgents, UidBase: 524288, UidCount: 65536, UrPath: "/host/bin/ur",
		InitArgv: []string{"/bin/shim"}, Mounts: []*EnclaveContainerMount{{Source: "/host/bin/ur", Target: "/bin/ur", ReadOnly: true}}}
	spec, err := threadContainerWorkerSpec(plan)
	if err != nil || spec.User != "root" || spec.Dir != "" || !slices.Equal(spec.Argv, []string{"/bin/ur", threadContainerWorkerArg, "524288", "65536"}) ||
		!slices.Equal(spec.Env, []string{"HOME=/root"}) || spec.Stdin != nil || spec.Stdout != nil {
		t.Fatalf("the worker is %+v, %v", spec, err)
	}
	plan.Mounts[0].ReadOnly = false
	if _, err := threadContainerWorkerSpec(plan); !errors.Is(err, errThreadContainerWorker) {
		t.Errorf("a writable ur gives %v", err)
	}
	container := newTestHarnessBashContainer()
	role := &enclaveHarnessRole{active: &enclaveHarnessService{ctx: t.Context(), container: container, mark: func() {}, check: func(context.Context) error { return nil }}}
	if _, err := role.threadContainerRun(t.Context(), nil, 1024); !errors.Is(err, errThreadContainerWorker) {
		t.Errorf("a container no measured image booted gives %v", err)
	}
	if started, _ := container.started(); len(started) != 0 {
		t.Errorf("it started %d processes", len(started))
	}
}

// An enclave's run ends with what it left in the container filed: a strong agent is told once and its filing meets the
// finding in one thread, and a run that started nothing in the container is not scanned.
func TestThreadContainerEndCheck(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace/api")
	threadTestGit(t, work, "checkout", "-q", "-b", "fix-cache")
	threadTestGit(t, work, "commit", "-q", "--allow-empty", "-m", "fix the cache")
	threadTestGit(t, work, "checkout", "-q", "-b", "second")
	threadTestGit(t, work, "commit", "-q", "--allow-empty", "-m", "more")
	native := world.agent.(*harnessAgent)
	native.harness.container, native.profile = container, HarnessProfileEnclave

	world.router.script(harnessTextCall("Nothing to run."))
	log := harnessCollect(t, world.agent)
	if err := world.agent.Prompt(t.Context(), "Say what you would do.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if held := world.counted(t); len(container.asked) != 0 || len(held) != 0 {
		t.Fatalf("a run that ran nothing there was scanned %d times and left %v", len(container.asked), held)
	}

	if err := native.run.Taint(t.Context(), harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	const plan = `{"goal":"Fix the cache","done":"Record what is left","first_pass":["file"],"deadline":"in an hour","steps":[{"id":"file","title":"File the branch","state":"doing"}]}`
	filing := `{"threads":[{"kind":"work","title":"fix-cache waits for its review","why":"the task asked for the fix alone","next":"merge it","where":{"repository":"/workspace/api","branch":"fix-cache"}}]}`
	world.router.script(
		harnessTextCall("The cache is fixed."),
		harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}, [3]string{"call_1", HarnessToolThreadFile, filing}),
		harnessTextCall("Filed what I left."),
	)
	if err := world.agent.Prompt(t.Context(), "Fix the cache.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	followUp := "Before you finish, 2 things are left open: branch fix-cache isn't merged, and branch second isn't merged."
	if requests := world.router.made(); len(requests) != 4 || !harnessThreadTestRequestHolds(requests[2], followUp) {
		t.Fatalf("%d model calls, or no follow-up that names both branches", len(requests))
	}
	held := world.counted(t)
	filed, found := held["fix-cache waits for its review"], held["second: 2 commits not in main"]
	if len(held) != 2 || filed == nil || found == nil {
		t.Fatalf("the review holds %v", held)
	}
	for _, thread := range []*Thread{filed, found} {
		if thread.Where.Repository != "/workspace/api" || thread.Where.Oid == nil || thread.Source.RunId == nil || *thread.Source.RunId != native.run.Id() || thread.Found != (thread == found) {
			t.Errorf("the thread is %+v", thread)
		}
	}
	if left := harnessThreadTestLeftOpen(t, events); len(left) != 2 {
		t.Errorf("the run's end leaves open %+v", left)
	}

	// merged in the container, both close on the evidence alone
	threadTestGit(t, work, "checkout", "-q", "main")
	threadTestGit(t, work, "merge", "-q", "--ff-only", "second")
	world.router.script(harnessTextCall("Merged."))
	if err := world.agent.Prompt(t.Context(), "Merge both.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if held := world.counted(t); len(held) != 0 {
		t.Errorf("the review still holds %v", held)
	}
}

// A folder the check could not read is one thread, which closes once a later check reads the folder, though no repository
// is there, and a repository that was removed closes with it. One that still doesn't read stays.
func TestThreadContainerEndCheckReadsTheFolderAgain(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace/api")
	native := world.agent.(*harnessAgent)
	native.harness.container, native.profile = container, HarnessProfileEnclave
	if err := native.run.Taint(t.Context(), harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, world.agent)
	run := func() []string {
		t.Helper()
		// a check that finds something tells the agent once more
		world.router.script(harnessTextCall("Done."), harnessTextCall("Done."))
		if err := world.agent.Prompt(t.Context(), "Look around.", nil); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		places := []string{}
		for _, thread := range world.counted(t) {
			if thread.What != ThreadWhatUnreadable {
				t.Errorf("the check filed %+v", thread)
			}
			places = append(places, thread.Where.Repository)
		}
		slices.Sort(places)
		return places
	}
	container.answer = func(*threadContainerRequest) ([]byte, error) {
		return []byte(threadContainerReady), errThreadContainerScan
	}
	if held := run(); !slices.Equal(held, []string{"/"}) {
		t.Fatalf("a failed search leaves %v", held)
	}
	if held := run(); !slices.Equal(held, []string{"/"}) {
		t.Fatalf("a second failed search leaves %v", held)
	}
	container.answer = nil
	config := filepath.Join(work, ".git", "HEAD")
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(config, 0o755); err != nil {
		t.Fatal(err)
	}
	if held := run(); !slices.Equal(held, []string{"/workspace/api"}) {
		t.Fatalf("a search that read all but one repository leaves %v", held)
	}
	if err := os.RemoveAll(work); err != nil {
		t.Fatal(err)
	}
	if held := run(); len(held) != 0 {
		t.Errorf("a search that read everything leaves %v", held)
	}
}

// A path the container's agents name is one of the container, never one of the daemon's own files.
func TestThreadContainerScanOfANamedRepository(t *testing.T) {
	world := newHarnessThreadTestWorld(t, false)
	t.Cleanup(func() { world.world.clock.Advance(time.Second) })
	container := newTestThreadContainer(t, "workspace")
	work := container.repository(t, "workspace/api")
	threadTestGit(t, work, "checkout", "-q", "-b", "fix-cache")
	threadTestGit(t, work, "commit", "-q", "--allow-empty", "-m", "fix the cache")
	native := world.agent.(*harnessAgent)
	native.harness.container, native.profile = container, HarnessProfileEnclave
	if scan := native.threadsScan(t.Context(), "/workspace/api", nil); scan == nil || !scan.Container || threadTestFindings(scan)["unmerged:fix-cache"] == nil {
		t.Errorf("the container's repository reads %+v", scan)
	}
	// outside the container, this repository is one of the daemon's own machine
	if scan := native.threadsScan(t.Context(), work, nil); scan != nil {
		t.Errorf("a path of the daemon's own machine reads %+v", scan)
	}
}
