//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1 && !ios && !android && !sdk_mobile_bind

// Exercises the situation note's Git facts with real native workspaces, repository objects and status readers.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Initializes a bundled Git fixture at a chosen location within this agent's workspace.
func harnessSituationGitTestRepository(t *testing.T, agent *harnessAgent, name string, branch string) (*GitRepository, string) {
	t.Helper()
	dir := filepath.Join(agent.workspace.HostPath(), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, closeFiles, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFiles() })
	repository, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: files, Branch: branch})
	if err != nil {
		t.Fatal(err)
	}
	return repository, dir
}

// A valid ignore file that fits the full byte budget cannot be skipped when other parts of the snapshot use it first.
func TestHarnessSituationWorktreeOmitsStatusWhenIgnoreExceedsRemainingBudget(t *testing.T) {
	ignore := strings.Repeat("# ignore file padding\n", 512) + ".gitignore\nignored.txt\n"
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{WorkspaceByteCount: int64(len(ignore))})
	agent := world.agent(t, nil).(*harnessAgent)
	repository, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
	harnessSituationGitTestWrite(t, dir, gitIgnoreFileName, ignore)
	harnessSituationGitTestWrite(t, dir, "ignored.txt", "covered by the ignore file")
	status, err := repository.Status(t.Context())
	if err != nil || len(status.Untracked) != 0 {
		t.Fatalf("the complete ignore rules did not cover the fixture: %+v, %v", status, err)
	}
	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	if snapshot == nil || snapshot.branch != "held" || snapshot.status != nil {
		t.Fatalf("a budget-truncated read reported status: %+v", snapshot)
	}
}

// The entries seen in finding a sole child worktree use the same budget as its status read.
func TestHarnessSituationWorktreeSharesDiscoveryBudget(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	harnessSituationGitTestRepository(t, agent, "checkout", "held")
	settings := DefaultGitSettings()
	settings.FileCount = 12
	snapshot := harnessSituationReadWorktree(t.Context(), agent.workspace, settings, nil, nil)
	if snapshot == nil || snapshot.branch != "held" || snapshot.status == nil {
		t.Fatalf("the worktree fit the budget before more discovery entries: %+v", snapshot)
	}
	for index := range 7 {
		harnessSituationGitTestWrite(t, agent.workspace.HostPath(), "unrelated-"+strconv.Itoa(index), "")
	}
	snapshot = harnessSituationReadWorktree(t.Context(), agent.workspace, settings, nil, nil)
	if snapshot != nil && snapshot.status != nil {
		t.Fatalf("the discovery and status reads exceeded their shared budget: %+v", snapshot.status)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if snapshot := harnessSituationReadWorktree(ctx, agent.workspace, DefaultGitSettings(), nil, nil); snapshot != nil {
		t.Fatalf("a canceled worktree read reported facts: %+v", snapshot)
	}
}

// Writes a file under a fixture worktree.
func harnessSituationGitTestWrite(t *testing.T, dir string, name string, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Reads the bounded native counts and the three first-parent commit ids, without rewriting the config.
func TestHarnessSituationWorktreeReadsNativeFacts(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	repository, dir := harnessSituationGitTestRepository(t, agent, "checkout", "topic/Current")
	other := world.agent(t, nil).(*harnessAgent)
	harnessSituationGitTestRepository(t, other, ".", "private-other-run")
	tree := gitTestTree(t, repository.Objects(), []gitTestFile{
		{path: "tracked.txt", mode: EvsGitModeFile, content: "tracked before"},
		{path: "staged.txt", mode: EvsGitModeFile, content: "staged before"},
	})
	first := gitTestCommit(t, repository.Objects(), tree, nil, "first private subject")
	second := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{first}, "second private subject")
	third := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{second}, "third private subject")
	otherParent := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{first}, "other parent")
	fourth := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{third, otherParent}, "fourth private subject")
	if err := repository.Refs().Set(GitBranchPrefix+"topic/Current", fourth); err != nil {
		t.Fatal(err)
	}
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: tree})
	harnessSituationGitTestWrite(t, dir, "staged.txt", "changed and staged")
	if err := repository.Add(t.Context(), &GitAddArgs{Paths: []string{"staged.txt"}}); err != nil {
		t.Fatal(err)
	}
	harnessSituationGitTestWrite(t, dir, "tracked.txt", "changed and unstaged")
	harnessSituationGitTestWrite(t, dir, "untracked-private-path", "private file")
	config := []byte("[core]\n\trepositoryformatversion = 0\n# fixture formatting to keep\n")
	harnessSituationGitTestWrite(t, dir, gitConfigName, string(config))
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(gitUrTempDirectory))); err != nil {
		t.Fatal(err)
	}

	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	if snapshot == nil || snapshot.branch != "topic/Current" || snapshot.detached ||
		!slices.Equal(snapshot.commitIds, []EvsGitOid{fourth, third, second}) {
		t.Fatalf("worktree snapshot = %+v", snapshot)
	}
	want := harnessSituationGitStatus{stagedPathCount: 1, unstagedPathCount: 1, untrackedEntryCount: 1}
	if snapshot.status == nil || *snapshot.status != want {
		t.Fatalf("worktree status = %+v, want %+v", snapshot.status, want)
	}
	if got := world.harness.situationWorktree(t.Context(), agent.Id(), other.Run().Id(), nil); got != nil {
		t.Fatalf("a different run selected a worktree: %+v", got)
	}
	var counted string
	note := world.harness.situationNote(t.Context(), agent.Id(), agent.Run().Id(), nil, func(text string) (int64, error) {
		counted = text
		return harnessSituationTestTokens(text)
	})
	if note != counted || !strings.HasPrefix(note, "Situation\nLocal time ") {
		t.Fatalf("note %q, counted text %q", note, counted)
	}
	lines := strings.Split(note, "\n")
	for _, want := range []string{
		"Worktree status 1 staged, 1 unstaged, 1 untracked, 0 conflicts",
		"Recent commits " + fourth.String() + " " + third.String() + " " + second.String(),
		`Worktree branch "topic/Current"`,
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("missing %q in %q", want, note)
		}
	}
	for _, withheld := range []string{"private-other-run", "private subject", "private file", "tracked.txt", "untracked-private-path"} {
		if strings.Contains(note, withheld) {
			t.Errorf("note exposed %q in %q", withheld, note)
		}
	}
	if content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(gitConfigName))); err != nil || !bytes.Equal(content, config) {
		t.Fatalf("read changed the config: %q, %v", content, err)
	}
	for _, name := range []string{gitUrTempDirectory, gitIndexLockName} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(name))); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("read materialized %q: %v", name, err)
		}
	}
}

// An overlong branch leaves room for counted status, history and the run facts.
func TestHarnessSituationNoteLeavesOutOversizeBranch(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	branch := strings.Repeat("a", 180) + "/" + strings.Repeat("b", 180)
	repository, _ := harnessSituationGitTestRepository(t, agent, ".", branch)
	headId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "head")
	if err := repository.Refs().Set(GitBranchPrefix+branch, headId); err != nil {
		t.Fatal(err)
	}
	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	if snapshot == nil || snapshot.branch != branch {
		t.Fatalf("fixture branch was not read: %+v", snapshot)
	}

	note := world.harness.situationNote(t.Context(), agent.Id(), agent.Run().Id(), nil, harnessSituationTestTokens)
	if len(note) > DefaultHarnessSituationSettings().ByteCount || strings.Contains(note, "Worktree branch") ||
		!strings.Contains(note, "\nLocal time ") || !strings.Contains(note, "\nWorktree status ") ||
		!strings.Contains(note, "\nRecent commits "+headId.String()) {
		t.Fatalf("the branch displaced other note facts: %q", note)
	}
}

// Counting a note that outlasts its prompt never returns the prior prompt's facts.
func TestHarnessSituationNoteDropsChangedPrompt(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.run.startPrompt()
	counted := false
	note := world.harness.situationNote(t.Context(), agent.Id(), agent.Run().Id(), nil, func(text string) (int64, error) {
		counted = true
		agent.run.startPrompt()
		return harnessSituationTestTokens(text)
	})
	if !counted || note != "" {
		t.Fatalf("the prior prompt's note rendered: %q (counted: %t)", note, counted)
	}
}

// Head, identity, installation and lease changes during counting withhold the counted note. A fresh capture includes
// the label only where the device still stands.
func TestHarnessSituationNoteRechecksDeviceAfterTokenCount(t *testing.T) {
	for _, change := range []string{"head", "client generation", "authority reinstall", "lease expiry"} {
		networkId, memberId, deviceId := NewId(), NewId(), NewId()
		var notAfter int64
		if change == "lease expiry" {
			notAfter = newHarnessTestClock().Now().Add(time.Second).UnixMilli()
		}
		names, err := proto.Marshal(&protocol.ConfigNameTable{Names: []*protocol.ConfigName{
			{SidecarId: deviceId.Bytes(), Name: "fixture-device"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		log := &ConfigLog{}
		client := &ConfigClient{}
		client.configLog.Store(log)
		installHead := func(version uint64, digest [32]byte) {
			head := &ConfigHead{files: map[string]*configHeadFile{ConfigHeadNamesPath: newConfigHeadFile(names)}}
			base := &configBase{header: &bridge.ProjectionHeader{ConfigVersion: version, ConfigHeadSha256: digest[:]}}
			log.state.Store(&ConfigState{
				networkId: networkId,
				base:      base,
				members:   map[Id]*bridge.MemberRow{memberId: {MemberId: memberId.Bytes()}},
				sidecars: map[Id]*bridge.SidecarRow{
					deviceId: {SidecarId: deviceId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 1, NotAfter: notAfter},
				},
			})
			client.localHead.Store(&configClientLocalHead{version: version, chain: digest, head: head})
		}
		installHead(1, [32]byte{1})
		host := &Sidecar{identity: &SidecarIdentity{NetworkId: networkId, SidecarId: deviceId, ClientId: NewId(), Generation: 1}}
		authority := &ConfigAuthority{client: client}
		host.authorities.authority = authority
		// the agent starts with no member network, since this bare host reads no standing instructions
		// (harness_instructions.go); the note then reads the host's verified config
		world := newHarnessTestWorld(t, nil, nil, nil)
		agent := world.agent(t, nil)
		agentId, runId := agent.Id(), agent.Run().Id()
		world.harness.network = &harnessSidecarNetwork{sidecar: host}
		const label = "\nDevice fixture-device\n" + harnessSituationNobody
		if note := world.harness.situationNote(t.Context(), agentId, runId, nil, harnessSituationTestTokens); !strings.HasSuffix(note, label) {
			t.Fatalf("%s: the current device label was absent", change)
		}
		counted := false
		note := world.harness.situationNote(t.Context(), agentId, runId, nil, func(text string) (int64, error) {
			counted = strings.HasSuffix(text, label)
			switch change {
			case "head":
				installHead(2, [32]byte{2})
			case "client generation":
				next := host.Identity()
				next.ClientId = NewId()
				next.Generation++
				host.stateLock.Lock()
				host.identity = next
				host.stateLock.Unlock()
			case "authority reinstall":
				// Mirror the installation writes without running the recovery and alarm observers.
				host.authorities.stateLock.Lock()
				host.authorities.authority = nil
				host.authorities.changes++
				host.authorities.stateLock.Unlock()
				host.authorities.stateLock.Lock()
				host.authorities.authority = authority
				host.authorities.changes++
				host.authorities.stateLock.Unlock()
			case "lease expiry":
				state, head, identity := client.State(), client.localHead.Load(), host.Identity()
				world.clock.Advance(time.UnixMilli(notAfter).Sub(world.clock.Now()))
				if world.clock.Now().UnixMilli() != notAfter || client.State() != state || client.localHead.Load() != head ||
					host.authority() != authority || host.Identity().ClientId != identity.ClientId {
					t.Fatal("the lease fixture must change only time, to the expiry instant")
				}
			}
			return harnessSituationTestTokens(text)
		})
		if !counted || note != "" {
			t.Errorf("%s: the counted note should be withheld after the change", change)
		}
		fresh := world.harness.situationNote(t.Context(), agentId, runId, nil, harnessSituationTestTokens)
		if fresh == "" || strings.HasSuffix(fresh, label) != (change != "lease expiry") {
			t.Errorf("%s: the fresh note did not reflect the device's standing", change)
		}
	}
}

// No worktree, the wrong run, ambiguous children and an untrusted native worktree yield no facts.
func TestHarnessSituationWorktreeOmitsUnavailableFacts(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	read := func() *harnessSituationWorktree {
		return world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	}
	if snapshot := read(); snapshot != nil {
		t.Fatalf("empty workspace reported facts: %+v", snapshot)
	}
	harnessSituationGitTestRepository(t, agent, "first", "first")
	harnessSituationGitTestRepository(t, agent, "second", "second")
	if snapshot := read(); snapshot != nil {
		t.Fatalf("ambiguous workspace reported facts: %+v", snapshot)
	}
	repository, _ := harnessSituationGitTestRepository(t, agent, ".", "untrusted")
	if err := gitMarkUntrusted(repository.fileSystem); err != nil {
		t.Fatal(err)
	}
	if snapshot := read(); snapshot != nil {
		t.Fatalf("untrusted worktree reported facts: %+v", snapshot)
	}
}

// A corrupt ancestor does not become a reported id and unsupported branch text is withheld.
func TestHarnessSituationWorktreeChecksBranchAndCommitBytes(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	byteCount := DefaultHarnessSituationSettings().ByteCount
	if harnessSituationSafeBranch(strings.Repeat("a", byteCount+1), byteCount) {
		t.Fatal("branch past the note byte limit was accepted")
	}
	branch := "branch\u202ewith-unsafe-text"
	repository, dir := harnessSituationGitTestRepository(t, agent, ".", branch)
	parentId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "parent")
	headId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, []EvsGitOid{parentId}, "head")
	if err := repository.Refs().Set(GitBranchPrefix+branch, headId); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(gitObjectName(headId))))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(gitObjectName(parentId))), content, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	if snapshot == nil || snapshot.branch != "" || snapshot.detached || !slices.Equal(snapshot.commitIds, []EvsGitOid{headId}) {
		t.Fatalf("unsafe branch or unverified ancestor in snapshot: %+v", snapshot)
	}
	if err := repository.Refs().SetHead(&GitHead{Oid: &headId}); err != nil {
		t.Fatal(err)
	}
	snapshot = world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	if snapshot == nil || snapshot.branch != "" || !snapshot.detached || !slices.Equal(snapshot.commitIds, []EvsGitOid{headId}) {
		t.Fatalf("detached facts do not match their held commit: %+v", snapshot)
	}
}

// Paths that replace fixed Git directories with links cannot redirect the facts to another root.
func TestHarnessSituationWorktreeRejectsLinkedGitBoundaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, name := range []string{".git", ".git/refs", ".git/objects", ".git/ur"} {
		agent := world.agent(t, nil).(*harnessAgent)
		_, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
		original := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.Rename(original, original+"-redirect"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Base(original)+"-redirect", original); err != nil {
			t.Fatal(err)
		}
		if snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil); snapshot != nil {
			t.Fatalf("%s link supplied facts: %+v", name, snapshot)
		}
	}

	agent := world.agent(t, nil).(*harnessAgent)
	other := world.agent(t, nil).(*harnessAgent)
	_, dir := harnessSituationGitTestRepository(t, other, ".", "other")
	if err := os.Symlink(dir, filepath.Join(agent.workspace.HostPath(), "other")); err != nil {
		t.Fatal(err)
	}
	if snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil); snapshot != nil {
		t.Fatalf("linked workspace exposed another run's worktree: %+v", snapshot)
	}
}

// A link below a refs or objects directory cannot reach a valid ref or object elsewhere in the same worktree.
func TestHarnessSituationWorktreeHonorsAnchoredRefAndObjectRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, metadataPart := range []string{"refs", "objects"} {
		agent := world.agent(t, nil).(*harnessAgent)
		repository, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
		headId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "held commit")
		if err := repository.Refs().Set(GitBranchPrefix+"held", headId); err != nil {
			t.Fatal(err)
		}
		read := func() *harnessSituationWorktree {
			return world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
		}
		if snapshot := read(); snapshot == nil || !slices.Equal(snapshot.commitIds, []EvsGitOid{headId}) {
			t.Fatalf("fixture did not expose the held commit: %+v", snapshot)
		}
		name := filepath.Join(dir, ".git", "refs", "heads")
		if metadataPart == "objects" {
			name = filepath.Dir(filepath.Join(dir, filepath.FromSlash(gitObjectName(headId))))
		}
		redirect := metadataPart + "-redirect"
		if err := os.Rename(name, filepath.Join(dir, ".git", redirect)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", redirect), name); err != nil {
			t.Fatal(err)
		}
		if snapshot := read(); snapshot != nil && (len(snapshot.commitIds) != 0 || snapshot.status != nil) {
			t.Fatalf("%s escape supplied history or status: %+v", metadataPart, snapshot)
		}
	}
}

// Repository-local ignore rules must come from the held plain info directory.
func TestHarnessSituationWorktreeAnchorsLocalIgnoreRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	_, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
	info := filepath.Join(dir, ".git", "info")
	if err := os.MkdirAll(info, 0o700); err != nil {
		t.Fatal(err)
	}
	harnessSituationGitTestWrite(t, dir, gitExcludeName, "ignored.txt\n")
	harnessSituationGitTestWrite(t, dir, "ignored.txt", "covered by the local exclude file")
	read := func() *harnessSituationWorktree {
		return world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	}
	if snapshot := read(); snapshot == nil || snapshot.status == nil || snapshot.status.untrackedEntryCount != 0 {
		t.Fatalf("status did not read the held local exclude rules: %+v", snapshot)
	}
	if err := os.Rename(info, filepath.Join(dir, ".git", "redirected-info")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("redirected-info", info); err != nil {
		t.Fatal(err)
	}
	if snapshot := read(); snapshot == nil || snapshot.branch != "held" || snapshot.status != nil {
		t.Fatalf("a linked info directory supplied status: %+v", snapshot)
	}
}

// A bounded link read requires a spare byte to prove the spelling fit, and charges only the bytes actually read.
func TestHarnessSituationWorktreeChargesLinkSpelling(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the bounded link reader is available on linux and darwin")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	const target = "fixture-target"
	if err := os.Symlink(target, filepath.Join(agent.workspace.HostPath(), "link")); err != nil {
		t.Fatal(err)
	}
	files := &harnessSituationGitFiles{ctx: t.Context(), worktree: agent.workspace.root,
		remainingEntryCount: 1, remainingByteCount: int64(len(target))}
	if got, err := files.Readlink("link"); got != "" || !errors.Is(err, errHarnessSituationWorktreeBudget) {
		t.Fatalf("read a link with no spare byte to prove it fit: %q, %v", got, err)
	}
	files.remainingByteCount += 1
	if got, err := files.Readlink("link"); got != target || err != nil || files.remainingEntryCount != 0 || files.remainingByteCount != 1 {
		t.Fatalf("link read did not use its available budget: %q, %v", got, err)
	}
	if got, err := files.Readlink("link"); got != "" || !errors.Is(err, errHarnessSituationWorktreeBudget) {
		t.Fatalf("read past the link entry budget: %q, %v", got, err)
	}
}

// A link replaced after sizing cannot make the actual read exceed the available bytes or supply a truncated spelling.
func TestHarnessSituationWorktreeBoundsReplacedLink(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the bounded link reader is available on linux and darwin")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	const shortTarget = "old"
	linkPath := filepath.Join(agent.workspace.HostPath(), "link")
	if err := os.Symlink(shortTarget, linkPath); err != nil {
		t.Fatal(err)
	}
	link, err := harnessSituationOpenLink(agent.workspace.root, "link")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	replacement := filepath.Join(agent.workspace.HostPath(), "replacement")
	if err := os.Symlink(strings.Repeat("x", 256), replacement); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, linkPath); err != nil {
		t.Fatal(err)
	}
	files := &harnessSituationGitFiles{ctx: t.Context(), worktree: agent.workspace.root,
		remainingEntryCount: 1, remainingByteCount: int64(len(shortTarget) + 1)}
	if got, err := files.readHeldLink(link); got != "" || !errors.Is(err, errHarnessSituationWorktreeBudget) {
		t.Fatalf("the replaced link supplied a spelling: %q, %v", got, err)
	}
	if files.remainingEntryCount != 0 || files.remainingByteCount != 0 {
		t.Fatalf("the bounded read did not consume exactly its budget: %d, %d", files.remainingEntryCount, files.remainingByteCount)
	}
}

// A replacement parent must remain a plain directory at the same path as the held link.
func TestHarnessSituationWorktreeRejectsReplacedLinkParent(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the bounded link reader is available on linux and darwin")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	dir := agent.workspace.HostPath()
	parent := filepath.Join(dir, "parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	const target = "target.txt"
	if err := os.Symlink(target, filepath.Join(parent, "link")); err != nil {
		t.Fatal(err)
	}
	link, err := harnessSituationOpenLink(agent.workspace.root, "parent/link")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := os.Rename(parent, filepath.Join(dir, "redirected-parent")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("redirected-parent", parent); err != nil {
		t.Fatal(err)
	}
	files := &harnessSituationGitFiles{ctx: t.Context(), worktree: agent.workspace.root,
		remainingEntryCount: 1, remainingByteCount: int64(len(target) + 1)}
	if got, err := files.readHeldLink(link); got != "" || err == nil {
		t.Fatalf("the redirected parent supplied an existing spelling: %q, %v", got, err)
	}
}

// The bounded native reader preserves Git's status of a changed tracked link.
func TestHarnessSituationWorktreeReadsTrackedLinkStatus(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the bounded link reader is available on linux and darwin")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	repository, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
	tree := gitTestTree(t, repository.Objects(), []gitTestFile{
		{path: "link", mode: EvsGitModeSymlink, content: "target.txt"},
		{path: "target.txt", mode: EvsGitModeFile, content: "target content"},
	})
	headId := gitTestCommit(t, repository.Objects(), tree, nil, "adds a link")
	if err := repository.Refs().Set(GitBranchPrefix+"held", headId); err != nil {
		t.Fatal(err)
	}
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: tree})
	linkPath := filepath.Join(dir, "link")
	if info, err := os.Lstat(linkPath); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("the worktree did not check out its tracked link: %v", err)
	}
	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("different-target.txt", linkPath); err != nil {
		t.Fatal(err)
	}
	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id(), nil)
	want := harnessSituationGitStatus{unstagedPathCount: 1}
	if snapshot == nil || snapshot.status == nil || *snapshot.status != want {
		t.Fatalf("the changed tracked link did not produce its status count: %+v", snapshot)
	}
}
