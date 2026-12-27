//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// EVS1-M2-38's root tests: `git clone ur://<net>/id:<repo>` with no prior mount (§11.20's added case), through this
// test binary standing as git-remote-ur on git's PATH and a real daemon whose git mode hands the session to
// EvsClient.ServeGit; a fetch and a push through the helper; the id forms <repo> takes; and the helper's protocol
// with git, capabilities answered with connect alone.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The environment variable that turns this test binary into git-remote-ur (the helper process below).
const evsTestGitRemoteSocketVariable = "UR_TEST_GIT_REMOTE_SOCKET"

// Not a test: git runs this binary as git-remote-ur <remote> <url> through the script a test puts on its PATH, and it
// speaks the helper's protocol to the daemon whose socket the variable names.
func TestEvsGitRemoteHelperProcess(t *testing.T) {
	socket := os.Getenv(evsTestGitRemoteSocketVariable)
	if socket == "" {
		return
	}
	code := EvsGitRemoteHelper(context.Background(), &EvsGitRemoteHelperArgs{
		Url: os.Args[len(os.Args)-1],
		Dial: func(ctx context.Context, repo string, service string) (io.ReadWriteCloser, error) {
			client, err := DialDaemon(ctx, socket, &DaemonHello{Mode: DaemonModeGit, Version: testDaemonVersion, Repo: repo, Service: service})
			if err != nil {
				return nil, err
			}
			return &evsTestHookStream{ReadWriter: client.Stream(), client: client}, nil
		},
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	})
	os.Exit(code)
}

// A daemon serving git's mode through the writer's client's ServeGit, its mounts' hooks installed, and a PATH holding
// git-remote-ur: the environment a client's git runs in.
func newEvsTestRemote(t *testing.T, publisher *evsTestPublisher) (*EvsMounts, []string) {
	t.Helper()
	return newEvsTestRemoteUnder(t, publisher, func(ctx context.Context) context.Context { return ctx })
}

// newEvsTestRemote whose git sessions run under the context that under makes of each one's.
func newEvsTestRemoteUnder(t *testing.T, publisher *evsTestPublisher, under func(ctx context.Context) context.Context) (*EvsMounts, []string) {
	t.Helper()
	return newEvsTestRemoteOn(t, publisher, evsTestGitRunner(t), under)
}

// newEvsTestRemoteUnder whose daemon runs git's side with runner.
func newEvsTestRemoteOn(t *testing.T, publisher *evsTestPublisher, runner *EvsGitRunner, under func(ctx context.Context) context.Context) (*EvsMounts, []string) {
	t.Helper()
	client := publisher.writer.test.client
	mounts, err := NewEvsMounts(client, t.TempDir(), runner)
	if err != nil {
		t.Fatal(err)
	}
	started := startTestDaemon(t, nil)
	if err := started.daemon.RegisterMode(DaemonModeGit, func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		_, repo, _ := strings.Cut(hello.Repo, "/")
		return client.ServeGit(under(ctx), &DaemonGitSession{Hello: hello, Repo: repo, Service: hello.Service, Stream: stream})
	}); err != nil {
		t.Fatal(err)
	}
	if err := started.daemon.RegisterMode(DaemonModeGitHook, func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		return mounts.ServeGitHook(ctx, hello.Service, stream)
	}); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := mounts.SetHookCommand([]string{binary, "-test.run=^TestEvsGitHookHelperProcess$", "--"},
		[]string{evsTestGitHookSocketVariable + "=" + started.socketPath}); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := "#!/bin/sh\nexec '" + binary + "' -test.run='^TestEvsGitRemoteHelperProcess$' -- \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git-remote-ur"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return mounts, []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), evsTestGitRemoteSocketVariable + "=" + started.socketPath}
}

// A device that has not yet learned that the network's store moved learns it from the answer to the first git command
// after, which is served all the same: she pushes once.
func TestEvsLocalServeGoesOnPastTheStoresMove(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	_, env := newEvsTestRemote(t, publisher)
	client := publisher.writer.test.client
	url := "ur://team.test/id:" + publisher.writer.world.repoId.String()
	dir := filepath.Join(t.TempDir(), "clone")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir); !ok {
		t.Fatalf("the clone: %s", out)
	}
	moved, err := proto.Marshal(&protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_NETWORK,
	})
	if err != nil {
		t.Fatal(err)
	}
	var answered atomic.Int32
	endpoint := *client.http.currentEndpoint()
	transport := endpoint.transport
	endpoint.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if strings.HasSuffix(request.URL.Path, "/read") && answered.Add(1) == 1 {
			return &http.Response{
				StatusCode: http.StatusConflict, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(moved)), Request: request,
			}, nil
		}
		return transport.RoundTrip(request)
	})
	client.http.endpoint.Store(&endpoint)
	if out, ok := evsTestGitWith(t, env, "-C", dir, "fetch", "origin"); !ok {
		t.Fatalf("the first fetch after the move: %s", out)
	}
	if answered.Load() < 2 {
		t.Fatalf("the store was read %d times", answered.Load())
	}
}

// §11.20's added case: a clone of ur://<net>/id:<repo> with no prior mount makes an implicit one, with no directory,
// replays main into it and serves it; a push through the helper goes through the hooks to evs, and a fetch brings it.
func TestEvsLocalServeCloneWithNoPriorMount(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	mounts, env := newEvsTestRemote(t, publisher)
	url := "ur://team.test/id:" + publisher.writer.world.repoId.String()
	dir := filepath.Join(t.TempDir(), "clone")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir); !ok {
		t.Fatalf("the clone: %s", out)
	}
	if head := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "HEAD")); head != c1.String() {
		t.Fatalf("the clone's HEAD %s", head)
	}
	mount, ok := mounts.Get(publisher.writer.world.repoId)
	if !ok || mount.Dir != "" {
		t.Fatalf("the implicit mount %+v %v", mount, ok)
	}
	evsTestGit(t, dir, "config", "user.name", "agent one")
	evsTestGit(t, dir, "config", "user.email", publisher.email)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("hello through the helper\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	publisher.writer.server.know("README")
	evsTestGit(t, dir, "commit", "-q", "-am", "through the helper")
	c2 := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "HEAD"))
	if out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	if local, _ := mount.localRef(context.Background(), "refs/heads/main"); local == nil || local.String() != c2 {
		t.Fatalf("the mount's main %v", local)
	}
	other := filepath.Join(t.TempDir(), "other")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", "--bare", url, other); !ok {
		t.Fatalf("a second clone: %s", out)
	}
	if out, ok := evsTestGitWith(t, env, "-C", other, "fetch", "-q", "origin"); !ok {
		t.Fatalf("a fetch: %s", out)
	}
	if head := strings.TrimSpace(evsTestGit(t, other, "rev-parse", "main")); head != c2 {
		t.Fatalf("the second clone's main %s", head)
	}
}

// A repo that keeps files has no commit for git: a clone is refused rather than left empty, and a push to its main says
// what to use instead of naming a race no pull ends. Neither writes anything.
func TestEvsLocalServeSaysAFileRepoKeepsNoCommits(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	publisher.writer.world.mode = protocol.EvsRefMode_EVS_REF_FILE
	if _, err := publisher.writer.write(t, "guide.md", []byte("the handout\n")); err != nil {
		t.Fatal(err)
	}
	_, env := newEvsTestRemote(t, publisher)
	repoId := publisher.writer.world.repoId.String()
	url := "ur://team.test/id:" + repoId
	dir := filepath.Join(t.TempDir(), "clone")
	out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir)
	if ok || !strings.Contains(out, "keeps files, not Git commits") || !strings.Contains(out, "evs_write") || !strings.Contains(out, "ur evs ls "+repoId) {
		t.Fatalf("a clone of a file repo: %v %s", ok, out)
	}
	source := t.TempDir()
	evsTestGit(t, source, "init", "-q", "-b", "main")
	evsTestGit(t, source, "config", "user.name", "agent one")
	evsTestGit(t, source, "config", "user.email", publisher.email)
	if err := os.WriteFile(filepath.Join(source, "guide.md"), []byte("the handout, by git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	evsTestGit(t, source, "add", "guide.md")
	evsTestGit(t, source, "commit", "-q", "-m", "by git")
	posted := publisher.posted()
	out, ok = evsTestGitWith(t, env, "-C", source, "push", url, "HEAD:refs/heads/main")
	if ok || !strings.Contains(out, "the ref keeps files, not commits") || !strings.Contains(out, "evs_write") || strings.Contains(out, "non-fast-forward") {
		t.Fatalf("a push to a file repo's main: %v %s", ok, out)
	}
	if publisher.posted() != posted {
		t.Error("the refused push sent a statement")
	}
	if content, _, err := publisher.writer.read(t, "guide.md"); err != nil || string(content) != "the handout\n" {
		t.Errorf("the file after the push: %q %v", content, err)
	}
}

// An evs that shows another history than the one the daemon read: git's fetch and clone are refused in words that say so,
// where one that cannot be read at all may be tried again.
func TestEvsLocalServeNamesAnotherHistory(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	commit := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &commit); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	_, env := newEvsTestRemote(t, publisher)
	url, dir := "ur://team.test/id:"+world.repoId.String(), filepath.Join(t.TempDir(), "clone")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir); !ok {
		t.Fatalf("the clone: %s", out)
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.headOverride = world.headSummaryWithLock()
		world.headOverride.Chain = evsTestBytes("another history", 32)
	}()
	const words = "ur: evs shows another history of the repo"
	if out, ok := evsTestGitWith(t, env, "-C", dir, "fetch", "origin"); ok || !strings.Contains(out, words) {
		t.Errorf("a fetch of another history: %s", out)
	}
	if out, ok := evsTestGitWith(t, env, "clone", url, filepath.Join(t.TempDir(), "other")); ok || !strings.Contains(out, words) {
		t.Errorf("a clone of another history: %s", out)
	}
}

// On Community, with the store's holder away: a fetch and a clone get what this device last read, a push is taken and
// waits for the holder, and it lands once the holder is back. A repo this device has read nothing of is refused, not
// shown as an empty one. A device that knows it is out of the network is served nothing meanwhile, and its push is not
// taken.
func TestEvsLocalServeWithTheHolderAway(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	commit := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &commit); err != nil {
		t.Fatal(err)
	}
	client := publisher.writer.test.client
	holder := &evsQueuedGitTestHolder{holderId: evsTestId("git store holder"), genesis: [32]byte{1}}
	var away, removed atomic.Bool
	client.args.Out = removed.Load
	holder.RoundTripper = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if away.Load() {
			if request.Body != nil {
				request.Body.Close()
			}
			return nil, &EvsHolderOfflineError{HolderId: holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}
		}
		return client.args.Transport.RoundTrip(request)
	})
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: holder, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	mounts, env := newEvsTestRemote(t, publisher)
	world := publisher.writer.world
	url, dir := "ur://team.test/id:"+world.repoId.String(), filepath.Join(t.TempDir(), "clone")

	away.Store(true)
	const words = "the device that keeps this repo is offline"
	if out, ok := evsTestGitWith(t, env, "clone", url, filepath.Join(t.TempDir(), "unread")); ok || !strings.Contains(out, words) {
		t.Errorf("a clone of a repo never read here: %s", out)
	}
	away.Store(false)
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir); !ok {
		t.Fatalf("the clone: %s", out)
	}

	away.Store(true)
	if out, ok := evsTestGitWith(t, env, "-C", dir, "fetch", "origin"); !ok {
		t.Errorf("a fetch while the holder is away: %s", out)
	}
	second := filepath.Join(t.TempDir(), "second")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, second); !ok {
		t.Errorf("a second clone while the holder is away: %s", out)
	} else if head := strings.TrimSpace(evsTestGit(t, second, "rev-parse", "HEAD")); head != commit.String() {
		t.Errorf("the second clone stands at %s, not %s", head, commit)
	}
	evsTestGit(t, dir, "config", "user.name", "agent one")
	evsTestGit(t, dir, "config", "user.email", publisher.email)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("written on a train\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	publisher.writer.server.know("README")
	evsTestGit(t, dir, "commit", "-q", "-am", "written on a train")
	tip := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "HEAD"))
	mount, ok := mounts.Get(world.repoId)
	if !ok {
		t.Fatal("the clone left no mount")
	}
	removed.Store(true)
	for _, args := range [][]string{
		{"-C", dir, "fetch", "origin"},
		{"clone", "-q", url, filepath.Join(t.TempDir(), "removed")},
		{"-C", dir, "push", "origin", "HEAD:refs/heads/main"},
	} {
		if out, ok := evsTestGitWith(t, env, args...); ok || !strings.Contains(out, "no longer one of the network's devices") {
			t.Errorf("git %v on a removed device: %s", args, out)
		}
	}
	if local, _ := mount.localRef(t.Context(), "refs/heads/main"); local == nil || local.String() != commit.String() {
		t.Errorf("a removed device's push left the mount's main at %v", local)
	}
	removed.Store(false)
	if out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("a push while the holder is away: %s", out)
	}
	if local, _ := mount.localRef(t.Context(), "refs/heads/main"); local == nil || local.String() != tip {
		t.Fatalf("the taken push left the mount's main at %v", local)
	}
	if publisher.posted() != 1 {
		t.Fatalf("%d pushes reached the store, not the first alone", publisher.posted())
	}

	away.Store(false)
	refId := publisher.ref("main").refId
	if err := mount.receiver.publishQueued(t.Context(), refId); err != nil {
		t.Fatal(err)
	}
	if ref, err := mount.sync.GitRef(t.Context(), refId); err != nil || ref.Version != 2 || ref.Tip == nil || ref.Tip.String() != tip {
		t.Fatalf("the push the holder got: %+v, %v", ref, err)
	}
}

// A computer whose own disk is full says so to git, whichever program could not write, and anything else may pass.
func TestEvsLocalServeNamesAFullDisk(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "git")
	var gitErr error
	// a quota as Linux and as macOS says it
	for _, words := range []string{"Disk quota exceeded", "Disc quota exceeded", "No space left on device"} {
		script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'git version 2.47.1'; exit 0; fi\n" +
			"echo 'fatal: write error: " + words + "' >&2\nexit 128\n"
		if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		runner, err := NewEvsGitRunner(context.Background(), fake, dir, DefaultEvsSettings(), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, gitErr = runner.Run(context.Background(), "", "index-pack", "--stdin")
		if code, ok := EvsGitExitCode(gitErr); !ok || code != 128 || !errors.Is(gitErr, ErrEvsGitFailed) || !storeDiskFull(gitErr) {
			t.Errorf("git's failure with %q is %v", words, gitErr)
		}
	}
	diskErr := &os.PathError{Op: "write", Path: "/home/dana/pins", Err: syscall.ENOSPC}
	storeErr := storeFault(diskErr)
	if !errors.Is(storeErr, ErrSidecarStoreFailed) || strings.Contains(storeErr.Error(), "dana") {
		t.Errorf("the store's failure on a full disk is %v", storeErr)
	}
	for _, err := range []error{fmt.Errorf("evs: the spool: %w", diskErr), storeErr, gitErr} {
		if words := evsGitReadRefusal(err); !strings.Contains(words, "disk is full") {
			t.Errorf("%v reads as %q", err, words)
		}
	}
	for _, err := range []error{context.DeadlineExceeded, storeFault(syscall.EIO)} {
		if words := evsGitReadRefusal(err); words != "the repo cannot be read from evs now" {
			t.Errorf("%v reads as %q", err, words)
		}
	}
	// a repo that has yet to leave its old holder is said to be moving, and that holder is offline only where it is
	for _, moving := range []bool{true, false} {
		err := fmt.Errorf("evs: %w", &EvsHolderOfflineError{HolderId: NewId(), Moving: moving})
		if words := evsGitReadRefusal(err); strings.Contains(words, "is offline") == moving || strings.Contains(words, "still moving") != moving {
			t.Errorf("%v reads as %q", err, words)
		}
	}
	// two histories shown, by whichever check found it and with whatever it is joined to, are no passing failure
	for _, found := range []error{ErrEvsPinLower, ErrEvsPinFork, ErrEvsChainBroken, ErrEvsHeadForked} {
		if words := evsGitReadRefusal(errors.Join(context.Canceled, fmt.Errorf("main: %w", found))); !strings.Contains(words, "another history of the repo") {
			t.Errorf("%v reads as %q", found, words)
		}
	}
	// what is missing stays a failure of the store, never a file that is not there
	if err := storeFault(syscall.ENOENT); errors.Is(err, os.ErrNotExist) {
		t.Errorf("a store's missing directory reads as an absent file: %v", err)
	}
}

// The helper's protocol with git: capabilities answered with connect alone, a connect answered with an empty line,
// then git's bytes the session's both ways; a url of another form refused.
func TestEvsGitRemoteHelperProtocol(t *testing.T) {
	daemonSide, helperSide := evsTestPipePair()
	gitInput := strings.NewReader("capabilities\nconnect git-upload-pack\nwants\n")
	out := &bytes.Buffer{}
	dialed := ""
	done := make(chan int, 1)
	go func() {
		done <- EvsGitRemoteHelper(context.Background(), &EvsGitRemoteHelperArgs{
			Url: "ur://team.test/id:" + evsTestId("repo").String(),
			Dial: func(ctx context.Context, repo string, service string) (io.ReadWriteCloser, error) {
				dialed = repo + " " + service
				return helperSide, nil
			},
			Stdin: gitInput, Stdout: out, Stderr: io.Discard,
		})
	}()
	got := make([]byte, len("wants\n"))
	if _, err := io.ReadFull(daemonSide, got); err != nil || string(got) != "wants\n" {
		t.Fatalf("the session got %q %v", got, err)
	}
	daemonSide.Write([]byte("refs\n"))
	daemonSide.Close()
	if code := <-done; code != 0 {
		t.Fatalf("the helper exited %d", code)
	}
	if out.String() != "connect\n\n\nrefs\n" || dialed != "team.test/id:"+evsTestId("repo").String()+" git-upload-pack" {
		t.Fatalf("git saw %q, the daemon was dialed for %q", out.String(), dialed)
	}
	if code := EvsGitRemoteHelper(context.Background(), &EvsGitRemoteHelperArgs{Url: "https://example.invalid/x", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}); code == 0 {
		t.Fatal("a url of another form was taken")
	}
}

// <repo>'s forms: id:<repo_id> dashed or as 32 hex digits, or a name the config gives one repo, percent-encoded or not.
// A name nobody gave and one that two repos have are refused, naming the id form and both ids.
func TestEvsGitRepoForms(t *testing.T) {
	repoId, notes, twin := evsTestId("repo"), evsTestId("notes"), evsTestId("twin")
	names := map[Id]string{repoId: "field notes", notes: "plans/50%25", twin: "plans"}
	for form, want := range map[string]Id{
		"id:" + repoId.String(): repoId, "id:" + evsUrlId(repoId): repoId,
		"field notes": repoId, "field%20notes": repoId, "plans/50%25": notes, "plans%2F50%2525": notes, "plans": twin,
	} {
		if got, err := EvsGitRepoNamed(form, names); err != nil || got != want {
			t.Errorf("%s: %v %v", form, got, err)
		}
	}
	for _, form := range []string{"id:" + evsUrlId(notes) + "0", "id:field notes", "Field notes", "field", "", "field%2"} {
		if got, err := EvsGitRepoNamed(form, names); !errors.Is(err, ErrEvsGitRepoName) || got != (Id{}) || !strings.Contains(err.Error(), "id:<repo_id>") {
			t.Errorf("%q: %v %v", form, got, err)
		}
	}
	names[twin] = "field notes"
	if _, err := EvsGitRepoNamed("field%20notes", names); !errors.Is(err, ErrEvsGitRepoName) ||
		!strings.Contains(err.Error(), "id:"+repoId.String()) || !strings.Contains(err.Error(), "id:"+twin.String()) {
		t.Errorf("a name two repos have: %v", err)
	}
	if got, err := EvsGitRepoOf("id:" + repoId.String()); err != nil || got != repoId {
		t.Errorf("the id form alone: %v %v", got, err)
	}
	if _, err := EvsGitRepoOf("field notes"); !errors.Is(err, ErrEvsGitRepoName) {
		t.Errorf("a name where only an id does: %v", err)
	}
}

// Two ends of an in-memory session: what one writes the other reads, and a close ends the other's reads.
func evsTestPipePair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	aReader, bWriter := io.Pipe()
	bReader, aWriter := io.Pipe()
	return &evsTestPipeEnd{reader: aReader, writer: aWriter}, &evsTestPipeEnd{reader: bReader, writer: bWriter}
}

// One end of evsTestPipePair.
type evsTestPipeEnd struct {
	reader *io.PipeReader
	writer *io.PipeWriter
}

func (self *evsTestPipeEnd) Read(p []byte) (int, error)  { return self.reader.Read(p) }
func (self *evsTestPipeEnd) Write(p []byte) (int, error) { return self.writer.Write(p) }
func (self *evsTestPipeEnd) Close() error {
	self.writer.Close()
	return nil
}

// A branch and a tag another device pushes after this one's mount stood, with no hint of them: the next git session's
// replay finds both in the store's listing, by their names, and one deleted elsewhere goes with the session after it.
func TestEvsLocalServeFindsARefAnotherDevicePushed(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	replay := func() {
		t.Helper()
		if err := device.engine.ReplayFollowed(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	replay()
	if local := device.local("refs/heads/draft"); local != nil {
		t.Fatalf("a branch nobody pushed stands at %v", local)
	}
	if _, err := publisher.publish("draft", &c1); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.publish("refs/tags/snapshot", &c1); err != nil {
		t.Fatal(err)
	}
	replay()
	for _, gitRef := range []string{"refs/heads/main", "refs/heads/draft", "refs/tags/snapshot"} {
		if local := device.local(gitRef); local == nil || *local != c1 {
			t.Errorf("%s is %v, not the pushed %v", gitRef, local, c1)
		}
	}
	if _, err := publisher.publish("draft", nil); err != nil {
		t.Fatal(err)
	}
	replay()
	if local := device.local("refs/heads/draft"); local != nil {
		t.Errorf("a branch deleted elsewhere still stands at %v", local)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

// A clock whose waits never end, and that says each time it is read.
type evsTestReadClock struct {
	evsTestStillClock
	reads chan struct{}
}

// Tells of the reading where somebody listens.
func (self *evsTestReadClock) Now() time.Time {
	select {
	case self.reads <- struct{}{}:
	default:
	}
	return self.evsTestStillClock.Now()
}

// A device that mounts a repo it was given a moment ago has no key of it until another device delivers one (START-6): the
// mount's first sync waits for that key and finishes by itself, an engine that runs meanwhile replays once it came, and
// past FirstKeyTimeout both the mount and git are told what is waited for. A device that may not read the repo waits for
// nothing.
func TestEvsLocalServeWaitsForTheRepoFirstKey(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	config := publisher.writer.world.config
	keyless := func(name string) (*evsTestDevice, *evsTestFirstKeyGkm) {
		func() {
			config.stateLock.Lock()
			defer config.stateLock.Unlock()
			config.readers = append(config.readers, evsTestId(name))
		}()
		device, gkm := newEvsTestDevice(t, publisher, name), newEvsTestFirstKeyGkm()
		device.test.client.args.Gkm = gkm
		return device, gkm
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	// the key comes while the mount waits
	quick, quickKeys := keyless("quick device")
	quick.engine.clock = evsTestStillClock{}
	ended := make(chan error, 1)
	go func() { ended <- quick.engine.ReplayFollowed(ctx) }()
	select {
	case <-quickKeys.asked:
	case err := <-ended:
		t.Fatalf("the first sync ended before the key came: %v", err)
	}
	quickKeys.take()
	if err := <-ended; err != nil {
		t.Fatalf("the first sync once the key came: %v", err)
	}
	if local := quick.local("refs/heads/main"); local == nil || *local != c1 {
		t.Errorf("main is %v after the wait, not %v", local, c1)
	}

	// no key comes: the bound, and what is waited for
	slow, _ := keyless("slow device")
	err := slow.engine.ReplayFollowed(ctx)
	if !errors.Is(err, ErrEvsFirstKeyWaits) || !errors.Is(err, ErrGkmUnavailable) {
		t.Errorf("a first sync with no key past its bound: %v", err)
	}
	if words := evsGitReadRefusal(err); !strings.Contains(words, "waits for another of the network's devices to give it one") {
		t.Errorf("git is told %q", words)
	}
	if waited := slow.test.clock.waited(); !slices.Equal(waited, []time.Duration{DefaultEvsSettings().FirstKeyTimeout}) {
		t.Errorf("the waits %v", waited)
	}

	// the engine of a mount made before the key came
	early, earlyKeys := keyless("early device")
	clock := &evsTestReadClock{reads: make(chan struct{}, 1)}
	early.engine.clock = clock
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { ended <- early.engine.run(runCtx) }()
	<-earlyKeys.asked
	earlyKeys.take()
	for local := early.local("refs/heads/main"); local == nil || *local != c1; local = early.local("refs/heads/main") {
		select {
		case <-clock.reads:
		case <-ctx.Done():
			t.Fatal("the engine did not replay once the key came")
		}
	}
	stop()
	<-ended

	// a device policy does not let read it
	stranger := newEvsTestDevice(t, publisher, "a stranger")
	stranger.test.client.args.Gkm = newEvsTestFirstKeyGkm()
	if err := stranger.engine.ReplayFollowed(ctx); err == nil || errors.Is(err, ErrEvsFirstKeyWaits) || len(stranger.test.clock.waited()) != 0 {
		t.Errorf("a device that may not read the repo waited %v: %v", stranger.test.clock.waited(), err)
	}
}
