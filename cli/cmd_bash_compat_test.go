//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/bash/compat"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/scriptevs"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The cases that ur bash is held to (package bash/compat), through the command itself: its daemon calls, a daemon that
// serves a script's files, and EVS of a network whose devices and stores are real. Each part has a network of its own while
// it runs, whose repositories plum and lamps hold the tree of the cases and whose keys no script opens.
//
//	cd cli
//	go test -run TestUrBashDoesAsTheRealOnesOverANetwork .
//	go test -run TestUrBashDoesAsTheRealOnesOverANetwork -compat-part search/2 .
//	go test -run TestUrBashDoesAsTheRealOnesOverANetwork -v -compat-script 'ls -l' .
//
// What a case does has to be what the real commands did, or what was recorded for ours where a case is marked. What a
// network can't keep of a disk is in one place, testCompatRules.

var (
	testCompatOut    = flag.String("compat-out", "", "write what differs over a network to this file, for a person to read")
	testCompatOnly   = flag.String("compat-part", "", "run this part of the cases alone over a network, such as search/2")
	testCompatScript = flag.String("compat-script", "", "run this over a network in place of the cases, and say what came out: a script, or several with a line of --- between them")
)

const (
	// How many cases a part has.
	testCompatPartCount = 400
	// How many parts run at a time.
	testCompatNetworkCount = 4
	// How long all parts may take together.
	testCompatTimeout = 40 * time.Minute
)

// A file of the tree.
type testCompatFile struct {
	content []byte
	mode    fs.FileMode
	changed time.Time
	link    string
}

// One network, where one case runs at a time.
type testCompatNetwork struct {
	t          *testing.T
	ctx        context.Context
	evs        *sidecar.EvsClient
	repoIds    map[string]sidecar.Id
	socketPath string
	clock      sidecar.Clock
	// The folder that is /tmp.
	temporary string
	tree      map[string]*testCompatFile
	// Every name of the tree, as compat.Snapshot has them.
	before map[string]string

	stateLock sync.Mutex
	// What a case saved, by its name.
	saved map[string]bool
	// The version at which the test put a file of the tree there.
	nameVersions map[string]uint64
	// The folders of the tree that something came into or went from.
	changedFolders map[string]bool
}

// The tree of the cases as one network and one folder have it.
func testCompatTree(ctx context.Context, t *testing.T) (tree map[string]*testCompatFile, before map[string]string) {
	t.Helper()
	files, err := compat.Tree(ctx, testCompatFolder)
	if err != nil {
		t.Fatal(err)
	}
	if before, err = compat.Snapshot(ctx, files, "/evs/plum", "/evs/lamps", "/tmp"); err != nil {
		t.Fatal(err)
	}
	tree = map[string]*testCompatFile{}
	for _, name := range slices.AppendSeq([]string{"/evs/plum", "/evs/lamps", "/tmp"}, maps.Keys(before)) {
		info, err := files.Lstat(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		one := &testCompatFile{mode: info.Mode(), changed: info.ModTime()}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			if one.link, err = files.Readlink(ctx, name); err != nil {
				t.Fatal(err)
			}
		case !info.IsDir():
			file, err := files.Open(ctx, name, os.O_RDONLY)
			if err != nil {
				t.Fatal(err)
			}
			if one.content, err = io.ReadAll(file); err != nil {
				t.Fatal(err)
			}
			_ = file.Close()
		}
		tree[name] = one
	}
	return tree, before
}

const testCompatFolder = "../bash/testdata/compat"

// compat.Interfaces as a daemon has it.
func testCompatTunnel() *sidecar.TunnelView {
	upSince := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	return &sidecar.TunnelView{Name: "ur-main", Mtu: 1280, Tunnel: sidecar.TunnelUp, UpSinceMs: upSince.UnixMilli(), State: "enforcing_doc", Network: "plum-home", NetworkId: "0193f1a2-0000-0000-0000-000000000001",
		Block: "100.72.0.0/16", Addresses: []string{"100.72.3.7"}, NameCount: 2, EgressMode: "exits", Default: &sidecar.TunnelDefaultChoice{IsEgress: true, IsLocal: true},
		Devices: []*sidecar.TunnelDevice{{SidecarId: sidecar.NewId().String(), Name: "lantern", Address: "100.72.1.9", IsExit: true, IsDirect: true, Link: sidecar.TunnelLinkUp, RoundTripMs: 24, SentMs: upSince.Add(12 * time.Minute).UnixMilli()}},
		Carried: &sidecar.TunnelCarried{Routes: []*sidecar.TunnelRoute{{Prefix: "100.72.0.0/16"}}, Resolver: "100.72.0.53", Zones: []string{"plum-home.example", "72.100.in-addr.arpa"}, DefaultTraffic: "egress", IsDefaultRoute: true,
			Received: sidecar.TunnelTraffic{PacketCount: 5120, ByteCount: 4193280}, Sent: sidecar.TunnelTraffic{PacketCount: 3001, ByteCount: 412009}}}
}

func TestCompatTunnelIsTheSameInBothRuns(t *testing.T) {
	want, err := compat.Interfaces(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := scriptevs.Interfaces(testCompatTunnel(), nil); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v\nwant %+v", got[0], want[0])
	}
}

// The repository of a name below /evs, and its path there.
func testCompatPlace(name string) (repo string, inner string) {
	repo, inner, _ = strings.Cut(strings.TrimPrefix(name, "/evs/"), "/")
	return repo, inner
}

// A network with one device, its owner's, which has the repositories, fills them and serves them to ur bash.
func newTestCompatNetwork(t *testing.T, ctx context.Context, net *sidecartest.Net, engines *enginenet.Engines, instance *sidecartest.TestInstance, tree map[string]*testCompatFile, before map[string]string) *testCompatNetwork {
	t.Helper()
	networkId, ownerId := sidecar.NewId(), sidecar.NewId()
	engines.OpenNetwork(networkId)
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	engines.Api().SetPersonalOwner(networkId, ownerId)
	if _, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: running, Gkm: keys, OwnerMemberId: ownerId}, nil); err != nil {
		t.Fatal(err)
	}
	startUrConfigFollower(running, sidecar.NewNoopLogger())
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	self := &testCompatNetwork{t: t, ctx: ctx, clock: net.Clock(), repoIds: map[string]sidecar.Id{}, tree: tree, before: before, saved: map[string]bool{}, nameVersions: map[string]uint64{}, changedFolders: map[string]bool{}, temporary: t.TempDir()}
	// a Mac gives a file its folder's group, and lets nobody set the group's bit where they aren't in it
	if err := os.Chown(self.temporary, -1, os.Getgid()); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if self.evs, err = urDaemonEvsClient(running); err != nil {
		t.Fatal(err)
	}
	repoNames := map[sidecar.Id]string{}
	for _, name := range []string{"plum", "lamps", "keys"} {
		args := &enginenet.CreateRepoArgs{Sidecar: running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL}
		if name == "keys" {
			args.Kind, args.OwnerMemberId = protocol.RepoKind_REPO_KIND_SECRET, &ownerId
		}
		repoId, err := engines.CreateRepo(self.ctx, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		self.repoIds[name], repoNames[repoId] = repoId, name
	}
	if err := running.SetRepoNames(self.ctx, repoNames, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	for name := range before {
		if strings.HasPrefix(name, "/evs/") {
			self.saved[name] = true
		}
	}
	self.restore()
	self.socketPath = startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		target := &urDaemonNetwork{daemon: daemon}
		// nobody has written to anybody here
		empty := func(name string, reply any) *sidecar.DaemonMethod {
			return &sidecar.DaemonMethod{Name: name, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) { return reply, nil }}
		}
		for _, method := range slices.Concat(sidecar.DaemonScriptMethods(sidecar.DefaultScriptSettings()), urBashMissingMethods(target), []*sidecar.DaemonMethod{sidecar.DaemonRgMethod(), empty(urMethodIdList, &urIdListReply{}), empty(urMethodBurnerList, &urBurnerListReply{}), empty(urMethodTunStatus, testCompatTunnel())}) {
			if err := daemon.RegisterMethod(self.watched(method)); err != nil {
				t.Fatal(err)
			}
		}
	}).socketPath
	return self
}

// Notes what a script saves, so that only that is read and put back after a case. The network's own settings are left out of
// its repositories, which the tree has none of. And what the test put there has the time that it has in the tree, since a
// file of EVS has the one at which it was saved.
func (self *testCompatNetwork) watched(method *sidecar.DaemonMethod) *sidecar.DaemonMethod {
	nameOf := func(repoId sidecar.Id, inner string) string {
		for name, id := range self.repoIds {
			if id == repoId {
				return path.Join("/evs", name, inner)
			}
		}
		return ""
	}
	timed := func(place sidecar.ScriptPlace, version *sidecar.ScriptVersion) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		name := nameOf(place.RepoId, place.Path)
		one := self.tree[name]
		if version != nil && one != nil && (one.mode.IsDir() && !self.changedFolders[name] || !one.mode.IsDir() && self.nameVersions[name] == version.Version) {
			version.TimeMillis = one.changed.UnixMilli()
		}
	}
	note := func(params *sidecar.ScriptSaveParams) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, change := range params.Changes {
			name := nameOf(params.RepoId, change.Path)
			self.saved[name] = true
			for folder := path.Dir(name); (change.Remove || change.BaseVersion == 0) && !self.changedFolders[folder]; folder = path.Dir(folder) {
				if self.changedFolders[folder] = true; self.tree[folder] != nil || folder == "/" {
					break
				}
			}
		}
	}
	made, serve := *method, method.Handler
	made.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
		if method.Name == sidecar.DaemonMethodScriptSave {
			params := &sidecar.ScriptSaveParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			note(params)
		}
		place := sidecar.ScriptPlace{}
		_ = json.Unmarshal(call.Params, &place)
		reply, err := serve(ctx, call)
		switch reply := reply.(type) {
		case *sidecar.ScriptReposReply:
			reply.Repos = slices.DeleteFunc(reply.Repos, func(repo *sidecar.ScriptRepo) bool { return nameOf(repo.RepoId, "") == "" })
		case *sidecar.ScriptStatReply:
			timed(place, reply.Version)
		case *sidecar.ScriptReadReply:
			timed(place, reply.Version)
		}
		return reply, err
	}
	return &made
}

// What a case saved, and every folder on the way to it, the deepest first.
func (self *testCompatNetwork) changed() (names []string, folders []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found := map[string]bool{}
	for name := range self.saved {
		if self.before[name] == "folder" {
			found[name] = true
		} else {
			names = append(names, name)
		}
		for folder := path.Dir(name); 2 < strings.Count(folder, "/"); folder = path.Dir(folder) {
			found[folder] = true
		}
	}
	slices.Sort(names)
	// a name that was a folder's on the way is one, whatever else it was
	names = slices.DeleteFunc(names, func(name string) bool { return found[name] })
	folders = slices.SortedFunc(maps.Keys(found), func(a string, b string) int { return strings.Compare(b, a) })
	return names, folders
}

// What EVS has at a file's name, nil for no file.
func (self *testCompatNetwork) content(name string) []byte {
	self.t.Helper()
	repo, inner := testCompatPlace(name)
	content := bytes.Buffer{}
	_, err := self.evs.Repo(self.repoIds[repo]).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: inner}, &content)
	if errors.Is(err, sidecar.ErrEvsPathAbsent) || err != nil && self.isFolder(name) {
		return nil
	}
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	return append([]byte{}, content.Bytes()...)
}

// Whether EVS has a folder of a name.
func (self *testCompatNetwork) isFolder(name string) bool {
	repo, inner := testCompatPlace(name)
	_, err := self.evs.Repo(self.repoIds[repo]).List(self.ctx, &sidecar.EvsReadArgs{Path: inner})
	return err == nil
}

// Puts the tree back: in EVS only what was saved since, and all of /tmp.
func (self *testCompatNetwork) restore() {
	self.t.Helper()
	repoWrites, repoFiles := map[string][]*sidecar.EvsPathWrite{}, map[string][]string{}
	add := func(name string, write *sidecar.EvsPathWrite) {
		repo, inner := testCompatPlace(name)
		write.Path = inner
		repoWrites[repo], repoFiles[repo] = append(repoWrites[repo], write), append(repoFiles[repo], name)
	}
	names, folders := self.changed()
	for _, name := range names {
		if one := self.tree[name]; one != nil {
			add(name, &sidecar.EvsPathWrite{Content: bytes.NewReader(one.content)})
		} else if self.content(name) != nil {
			add(name, &sidecar.EvsPathWrite{Remove: true})
		}
	}
	for _, name := range folders {
		if self.tree[name] == nil && self.isFolder(name) {
			add(name, &sidecar.EvsPathWrite{Remove: true})
		}
	}
	for repo, writes := range repoWrites {
		written, err := self.evs.Repo(self.repoIds[repo]).WritePaths(self.ctx, &sidecar.EvsWritePathsArgs{Writes: writes})
		if err != nil {
			self.t.Fatalf("put %s back, %q: %v", repo, repoFiles[repo], err)
		}
		self.stateLock.Lock()
		for i, name := range repoFiles[repo] {
			self.nameVersions[name] = written.PathVersions[i]
		}
		self.stateLock.Unlock()
	}
	self.restoreTemporary()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.saved)
	clear(self.changedFolders)
}

func (self *testCompatNetwork) restoreTemporary() {
	self.t.Helper()
	check := func(err error) {
		if err != nil {
			self.t.Helper()
			self.t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(self.temporary)
	check(err)
	for _, entry := range entries {
		check(os.RemoveAll(filepath.Join(self.temporary, entry.Name())))
	}
	root, folders := self.tree["/tmp"], []string{}
	check(os.Chmod(self.temporary, root.mode.Perm()))
	for _, name := range slices.Sorted(maps.Keys(self.tree)) {
		inner, ok := strings.CutPrefix(name, "/tmp/")
		if !ok {
			continue
		}
		place, one := filepath.Join(self.temporary, filepath.FromSlash(inner)), self.tree[name]
		switch {
		case one.link != "":
			check(os.Symlink(one.link, place))
			continue
		case one.mode.IsDir():
			check(os.Mkdir(place, one.mode.Perm()))
			folders = append(folders, name)
			continue
		}
		check(os.WriteFile(place, one.content, one.mode.Perm()))
		check(os.Chtimes(place, one.changed, one.changed))
	}
	for _, name := range slices.Backward(folders) {
		place, one := filepath.Join(self.temporary, filepath.FromSlash(strings.TrimPrefix(name, "/tmp/"))), self.tree[name]
		check(os.Chtimes(place, one.changed, one.changed))
	}
	check(os.Chtimes(self.temporary, root.changed, root.changed))
}

// Runs a case's script as ur bash -c does, and answers what came out and what it left.
func (self *testCompatNetwork) run(script string) *compat.Answer {
	self.t.Helper()
	cli, stdout, stderr := newTestUrCli(self.socketPath)
	cli.settings.ScriptTemporary, cli.settings.ScriptFolder = self.temporary, compat.StartFolder
	cli.settings.ScriptEnvironment, cli.settings.ScriptZone, cli.settings.ScriptClock = compat.Environment, time.UTC, self.clock
	cli.settings.ScriptTimeout = 2 * time.Minute
	// the person is there, and says yes to a removal of many files
	cli.openTty = func() (urTty, error) { return &testTty{lines: slices.Repeat([]string{"yes"}, 10)}, nil }
	status := cli.main(self.ctx, []string{"ur", "bash", "-c", script})
	answer := &compat.Answer{Stdout: compat.Text(stdout.Bytes()), Stderr: compat.Text(stderr.Bytes()), Status: status}
	after := maps.Clone(self.before)
	names, folders := self.changed()
	for _, name := range names {
		if delete(after, name); self.isFolder(name) {
			after[name] = "folder"
		} else if content := self.content(name); content != nil {
			after[name] = compat.FileText(content)
		}
	}
	for _, name := range folders {
		if delete(after, name); self.isFolder(name) {
			after[name] = "folder"
		} else if content := self.content(name); content != nil {
			after[name] = compat.FileText(content)
		}
	}
	maps.DeleteFunc(after, func(name string, _ string) bool { return strings.HasPrefix(name, "/tmp/") })
	local, err := bash.NewLocalFiles(self.temporary)
	if err != nil {
		self.t.Fatal(err)
	}
	defer local.Close()
	files := bash.NewTreeFiles(bash.DefaultSettings(), map[string]bash.Files{"tmp": local}, time.Now)
	if err := compat.Unlock(self.ctx, files, "/tmp"); err != nil {
		self.t.Fatalf("%s\nleft /tmp unreadable: %v", script, err)
	}
	found, err := compat.Snapshot(self.ctx, files, "/tmp")
	if err != nil {
		self.t.Fatalf("%s\nleft /tmp unreadable: %v", script, err)
	}
	maps.Copy(after, found)
	answer.Changes = compat.Changes(self.before, self.keepable(after))
	return answer
}

// The names of a tree that EVS can keep: a folder that is made comes with its first file.
func (self *testCompatNetwork) keepable(names map[string]string) map[string]string {
	filled := map[string]bool{}
	for name, kind := range names {
		for folder := path.Dir(name); kind != "folder" && folder != "/"; folder = path.Dir(folder) {
			filled[folder] = true
		}
	}
	kept := maps.Clone(names)
	maps.DeleteFunc(kept, func(name string, kind string) bool {
		return kind == "folder" && strings.HasPrefix(name, "/evs/") && !filled[name] && self.before[name] != "folder"
	})
	return kept
}

// What a network can't keep or say as a disk does. Each takes its own differences out of two answers to a script, the
// recorded one and ours. They are tried where the answers aren't the same, one alone and then all together, whatever the
// case.
var testCompatRules = []struct {
	why    string
	settle func(script string, want *compat.Answer, ours *compat.Answer)
}{
	{why: "a file of a repository has the time at which it was saved, which no script sets", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		if said := testCompatWithout(ours.Stderr, testCompatTimeRefusal()); said != ours.Stderr {
			ours.Stderr, ours.Status = said, want.Status
		}
		for _, answer := range []*compat.Answer{want, ours} {
			answer.Stdout, answer.Stderr = testCompatTimes().ReplaceAllString(answer.Stdout, "TIME"), testCompatTimes().ReplaceAllString(answer.Stderr, "TIME")
		}
	}},
	{why: "the script goes by a time that it couldn't set", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		if testCompatWithout(ours.Stderr, testCompatTimeRefusal()) != ours.Stderr {
			ours.Stdout, ours.Stderr, ours.Status = want.Stdout, want.Stderr, want.Status
		}
	}},
	{why: "a link in /tmp doesn't lead out of it, where the computer's other programs would follow it", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		if testCompatLinkRefusal().MatchString(ours.Stderr) && !testCompatLinkRefusal().MatchString(want.Stderr) {
			*ours = *want
			return
		}
		// one to a whole name in /tmp is kept as the way from where it is
		ours.Changes = slices.Clone(ours.Changes)
		for i, change := range ours.Changes {
			if target, name, ok := strings.Cut(strings.TrimPrefix(change, "link "), " /"); ok && i < len(want.Changes) && !path.IsAbs(target) &&
				want.Changes[i] == "link "+path.Join("/", path.Dir(name), target)+" /"+name {
				ours.Changes[i] = want.Changes[i]
			}
		}
	}},
	{why: "what a script makes in /tmp is the person's alone, since others may share that folder", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		private := strings.NewReplacer("-rw-------", "-rw-r--r--", "drwx------", "drwxr-xr-x", "600", "644", "700", "755")
		ours.Stdout = testCompatLines(want.Stdout, ours.Stdout, func(wanted string, line string) bool {
			return private.Replace(line) == wanted || testCompatSum().MatchString(line) && testCompatSum().MatchString(wanted)
		})
	}},
	{why: "a folder in /tmp that may not be listed isn't passed through either, since each folder on the way is opened", settle: func(script string, want *compat.Answer, ours *compat.Answer) {
		if testCompatPassedMode().MatchString(script) && strings.Contains(ours.Stderr, "Permission denied") {
			ours.Stdout, ours.Stderr, ours.Status = want.Stdout, want.Stderr, want.Status
		}
	}},
	{why: "a Mac's disk holds a and A as one name, and takes none that isn't UTF-8", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		if runtime.GOOS != "darwin" {
			return
		}
		if strings.Contains(strings.ToLower(ours.Stderr), "illegal byte sequence") {
			*ours = *want
			return
		}
		for _, answer := range []*compat.Answer{want, ours} {
			lines := strings.SplitAfter(strings.ToLower(answer.Stdout), "\n")
			slices.Sort(lines)
			answer.Stdout = strings.Join(slices.Compact(lines), "")
			answer.Changes = slices.Clone(answer.Changes)
			for i, change := range answer.Changes {
				answer.Changes[i] = strings.ToLower(change)
			}
			slices.Sort(answer.Changes)
			answer.Changes = slices.Compact(answer.Changes)
		}
	}},
	{why: "git works in a repository's folder, by the .git there", settle: func(script string, want *compat.Answer, ours *compat.Answer) {
		if strings.Contains(script, ".git") {
			ours.Stdout, ours.Stderr, ours.Status = want.Stdout, want.Stderr, want.Status
			want.Changes = slices.DeleteFunc(slices.Clone(want.Changes), testCompatGit().MatchString)
			return
		}
		ours.Stdout = testCompatLines(want.Stdout, strings.ReplaceAll(strings.ReplaceAll(ours.Stdout, ".git\n", ""), ".git ", ""), testCompatOneMore)
	}},
	{why: "the mailbox is there beside the repositories", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		ours.Stdout = testCompatLines(want.Stdout, strings.ReplaceAll(testCompatWithout(ours.Stdout, testCompatMail()), "/evs/mail ", ""), testCompatOneMore)
		ours.Changes = slices.DeleteFunc(slices.Clone(ours.Changes), testCompatMail().MatchString)
	}},
	{why: "it says who makes and removes a repository", settle: func(_ string, want *compat.Answer, ours *compat.Answer) {
		same := func(wanted string, line string) bool {
			command, _, _ := strings.Cut(line, ": ")
			return testCompatRepository().MatchString(line) && (strings.HasPrefix(wanted, command+": ") || testCompatRepository().ReplaceAllString(line, "Permission denied") == wanted)
		}
		// the line beside the output says which command makes one
		stdout, stderr := testCompatWithout(ours.Stdout, testCompatMakes()), testCompatWithout(ours.Stderr, testCompatMakes())
		ours.Stdout, ours.Stderr = testCompatLines(want.Stdout, stdout, same), testCompatLines(want.Stderr, stderr, same)
	}},
	{why: "the shell says what is missing, emptied or still empty, after the command's own words", settle: func(_ string, _ *compat.Answer, ours *compat.Answer) {
		ours.Stderr = testCompatWithout(ours.Stderr, testCompatBeside())
	}},
	{why: "it offers to report a command that is missing", settle: func(_ string, _ *compat.Answer, ours *compat.Answer) {
		ours.Stderr = strings.ReplaceAll(ours.Stderr, "Tell URnetwork which commands were missing? Only their names: ur bash --missing=on\n", "")
	}},
}

var (
	testCompatTimeRefusal = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?:setting times of|preserving times for|cannot touch) .*: Operation not supported`)
	})
	testCompatTimes = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:19|20)\d\d-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?: ?[-+]\d{4})?)?` +
			`|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ \d]\d (?:\d\d:\d\d| \d{4})\b` +
			`|\b\d\d:\d\d:\d\d\b|-?\b\d{9,10}(?:\.\d+)?\b`)
	})
	testCompatLinkRefusal = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`symbolic link '[^\n]*Operation not supported|symlink[^\n]*Operation not supported`)
	})
	testCompatPassedMode = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`chmod [13][0-7]{2} `) })
	testCompatGit        = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`/\.git(?:/|$)`) })
	testCompatSum        = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[0-9a-f]{64}  -\n$`) })
	testCompatMail       = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?:^|[\s/])mail/?$`) })
	testCompatNumber     = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\d+`) })
	testCompatBeside     = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^bash: (?:the folders? .*/evs/.* (?:is empty: it is|are empty: they are) there for this script, .*|.*/.* isn't there|ur repo create .* makes the repository .*|.*/.* was emptied before .* read it, since .*|sed: .*(?:\. The form is s.*|write \\\[))$`)
	})
	testCompatRepository = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?:there is no repository|a repository is removed by the person) [^\n]*`)
	})
	testCompatMakes = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`ur repo create .* makes it$`) })
)

// A text without the lines that a pattern finds.
func testCompatWithout(text string, pattern *regexp.Regexp) string {
	return strings.Join(slices.DeleteFunc(strings.SplitAfter(text, "\n"), func(line string) bool {
		return line != "" && pattern.MatchString(strings.TrimSuffix(line, "\n"))
	}), "")
}

// Our text, with a line as it is wanted where the two say the same.
func testCompatLines(want string, ours string, same func(wanted string, line string) bool) string {
	wanted, lines := strings.SplitAfter(want, "\n"), strings.SplitAfter(ours, "\n")
	for i := range min(len(wanted), len(lines)) {
		if wanted[i] != lines[i] && same(wanted[i], lines[i]) {
			lines[i] = wanted[i]
		}
	}
	return strings.Join(lines, "")
}

// Whether a line counts one more than another, or the blocks of one more folder, and is the same but for that.
func testCompatOneMore(wanted string, line string) bool {
	numbers := testCompatNumber().FindAllString(wanted, -1)
	next := 0
	return wanted == testCompatNumber().ReplaceAllStringFunc(line, func(text string) string {
		if next += 1; len(numbers) < next || text == numbers[next-1] {
			return text
		}
		if count, err := strconv.Atoi(text); err == nil && (strconv.Itoa(count-1) == numbers[next-1] || strconv.Itoa(count-4) == numbers[next-1]) {
			return numbers[next-1]
		}
		return text
	})
}

// Holds what came out over a network against the recorded answer: "" for the same, why it can't be, or how it differs.
func (self *testCompatNetwork) judge(script string, want *compat.Answer, ours *compat.Answer) (why string, difference string) {
	want = self.kept(want)
	if difference = compat.Difference(want, ours); difference == "" {
		return "", ""
	}
	allWant, allOurs := *want, *ours
	for _, rule := range testCompatRules {
		oneWant, oneOurs := *want, *ours
		if rule.settle(script, &oneWant, &oneOurs); compat.Difference(&oneWant, &oneOurs) == "" {
			return rule.why, ""
		}
		rule.settle(script, &allWant, &allOurs)
	}
	if compat.Difference(&allWant, &allOurs) == "" {
		return "several of these at once", ""
	}
	return "", difference
}

// A recorded answer without the folders that EVS doesn't keep.
func (self *testCompatNetwork) kept(answer *compat.Answer) *compat.Answer {
	after := maps.Clone(self.before)
	for _, change := range answer.Changes {
		at := strings.LastIndex(change, " /")
		if kind, name := change[:at], change[at+1:]; kind == "gone" {
			delete(after, name)
		} else {
			after[name] = kind
		}
	}
	made := *answer
	made.Changes = compat.Changes(self.before, self.keepable(after))
	return &made
}

// Some cases of one family, which one network runs one after the other.
type testCompatPart struct {
	// Such as search/2.
	name          string
	cases         []*compat.Case
	scriptEntries map[string]*compat.Entry
}

// Runs a part's cases, and says how many differ for each reason, and how many for none.
func (self *testCompatNetwork) runPart(part *testCompatPart, out *os.File) (whyCounts map[string]int, differs int) {
	started := time.Now()
	whyCounts = map[string]int{}
	for _, one := range part.cases {
		entry := part.scriptEntries[one.Script]
		began := time.Now()
		why, difference := self.judge(one.Script, cmp.Or(entry.Ours, entry.Real), self.run(one.Script))
		took := time.Since(began)
		for tried := 1; difference != "" && tried < compat.TryCount(one.Script); tried += 1 {
			self.t.Logf("again, since it goes by moments: %s\n%s", one.Script, difference)
			self.restore()
			why, difference = self.judge(one.Script, cmp.Or(entry.Ours, entry.Real), self.run(one.Script))
		}
		if why != "" {
			whyCounts[why] += 1
		}
		if difference != "" {
			differs += 1
			if out != nil {
				fmt.Fprintf(out, "%s, %s\n%s\n=> %s\n\n", one.Command, one.Class, one.Script, difference)
			}
			self.t.Errorf("%s, %s\n%s\n%s", one.Command, one.Class, one.Script, difference)
		}
		if 3*time.Second < took {
			self.t.Logf("%s\ntook %s", one.Script, took)
		}
		self.restore()
	}
	self.t.Logf("%s: %d cases in %s, %d differ", part.name, len(part.cases), time.Since(started).Round(time.Millisecond), differs)
	return whyCounts, differs
}

func TestUrBashDoesAsTheRealOnesOverANetwork(t *testing.T) {
	families, err := compat.ReadFamilies(testCompatFolder)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testCompatTimeout)
	defer cancel()
	netSettings := sidecartest.DefaultNetSettings()
	netSettings.ClockStart = compat.RunTime
	net := sidecartest.NewNet(ctx, netSettings)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, testUrHostedEnginesSettings())
	instance, err := net.StartInstance("member", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	tree, before := testCompatTree(ctx, t)
	networks := make(chan *testCompatNetwork, testCompatNetworkCount)
	started := time.Now()
	for range testCompatNetworkCount {
		networks <- newTestCompatNetwork(t, ctx, net, engines, instance, tree, before)
	}
	t.Logf("the networks stand after %s", time.Since(started).Round(time.Millisecond))
	defer passTestTime(ctx, net)()
	if *testCompatScript != "" {
		network := <-networks
		for script := range strings.SplitSeq(*testCompatScript, "\n---\n") {
			answer := network.run(script)
			t.Logf("%s\nprinted\n%s\nsaid\n%s\nended with %d, and left %q", script, answer.Stdout, answer.Stderr, answer.Status, answer.Changes)
			network.restore()
		}
		return
	}
	var out *os.File
	if *testCompatOut != "" {
		if out, err = os.Create(*testCompatOut); err != nil {
			t.Fatal(err)
		}
		defer out.Close()
	}
	parts := make(chan *testCompatPart, 1024)
	for _, family := range families {
		scriptEntries, err := family.Entries()
		if err != nil {
			t.Fatal(err)
		}
		at := 0
		for cases := range slices.Chunk(family.Cases, testCompatPartCount) {
			at += 1
			part := &testCompatPart{name: fmt.Sprintf("%s/%d", strings.TrimSuffix(filepath.Base(family.Path), ".txt"), at), cases: cases, scriptEntries: scriptEntries}
			if *testCompatOnly == "" || *testCompatOnly == part.name {
				parts <- part
			}
		}
	}
	close(parts)
	countLock, allCounts, caseCount, failCount := sync.Mutex{}, map[string]int{}, 0, 0
	group := sync.WaitGroup{}
	for range testCompatNetworkCount {
		group.Go(func() {
			// what a network can't go on after fails the test, and ends its share of the parts
			network := <-networks
			for part := range parts {
				whyCounts, differs := network.runPart(part, out)
				countLock.Lock()
				caseCount, failCount = caseCount+len(part.cases), failCount+differs
				for why, count := range whyCounts {
					allCounts[why] += count
				}
				countLock.Unlock()
			}
		})
	}
	group.Wait()
	reasonCount := 0
	for _, why := range slices.Sorted(maps.Keys(allCounts)) {
		reasonCount += allCounts[why]
		t.Logf("%d differ: %s", allCounts[why], why)
	}
	t.Logf("%d cases, %d the same, %d different for these reasons, %d for none", caseCount, caseCount-reasonCount-failCount, reasonCount, failCount)
}
