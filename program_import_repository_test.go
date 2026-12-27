//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// An import's branch from its person's store to their git host (DESIGN-COMPUTE §43.12, §25.4, §25.8, QD-2096; IMP-9,
// IMP-10, IMP-14, IMP-20), on evsgit's store and a git host with real git behind it, over a signed-in connection.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

const (
	testImportHostRepository = "acme/api"
	testImportTrailer        = "\n\nCo-Authored-By: Claude <bot@example.org>"
)

// A person's store and git host holding one repository, their connection to the host, and an import's enclave.
type testImportRepositoryWorld struct {
	t        *testing.T
	world    *evsgit.World
	person   *evsgit.Device
	enclave  *evsgit.Device
	host     *computetest.FakeGitHost
	services *sidecar.ServiceComponent
	log      *sidecar.ServiceLogForTest
	imported *sidecar.ImportRepositoryForTest
	agentId  sidecar.Id
	// their connection to the host
	connection sidecar.Id
	// the person's own clone, whose remote named github is the host's repository
	folder string
	// the enclave's
	work *sidecar.GitRepository
}

// What a test changes of it.
type testImportRepositoryArgs struct {
	// The service's rules, edited before the policy signs them.
	rules func(rules []any) []any
	// The person's device is no admin of the repository.
	notAdmin bool
	// The policy lists the mark that makes a draft ready.
	ready bool
	// The host's default branch, empty for main. It holds what main does.
	defaultBranch string
	// The network reads and writes format 2, as one with a search index does.
	format2 bool
}

// That world with one repository pushed and connected as args say.
func newTestImportRepositoryWorld(t *testing.T, args *testImportRepositoryArgs) *testImportRepositoryWorld {
	t.Helper()
	ctx := testConnectContext(t)
	definitions := &testConnectDefinitions{}
	connected := sidecar.NewConnectWorldForTest(t, definitions)
	issuer, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerStrict, Clock: connected.Clock(), Seed: "import"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Close)
	if err := issuer.AddUser(&computetest.FakeOauthUserArgs{Name: "dana"}); err != nil {
		t.Fatal(err)
	}
	const clientId = "git-host-desktop"
	if err := issuer.AddClient(&computetest.FakeOauthClientArgs{Id: clientId, Platform: computetest.FakeOauthPlatformDesktop, RedirectUris: []string{"http://127.0.0.1/cb/git-host"}}); err != nil {
		t.Fatal(err)
	}
	host, err := computetest.NewFakeGitHost(&computetest.FakeGitHostArgs{Clock: connected.Clock(), Seed: "import", TokenCheck: issuer.CheckAccessToken, Sites: computetest.DefaultFakeGitSites()[1:]})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	if err := host.ServeIssuer(issuer); err != nil {
		t.Fatal(err)
	}
	for _, account := range []*computetest.FakeGitAccountArgs{{Login: "dana"}, {Login: "marc"}, {Login: "acme", Organization: true, Owners: []string{"dana", "marc"}}} {
		if err := host.AddAccount(account); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.AddRepository(ctx, &computetest.FakeGitRepositoryArgs{Owner: "acme", Name: "api", Private: true, DefaultBranch: args.defaultBranch}); err != nil {
		t.Fatal(err)
	}
	definition, err := host.ServiceDefinition(&computetest.FakeGitServiceArgs{Issuer: issuer, ClientId: clientId, Ready: args.ready})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := definition.Json()
	if err != nil {
		t.Fatal(err)
	}
	line := map[string]any{}
	if err := json.Unmarshal(raw, &line); err != nil {
		t.Fatal(err)
	}
	if args.rules != nil {
		line["rules"] = args.rules(line["rules"].([]any))
	}
	definitions.set(t, line)
	egress, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Dialer: host.Egress(), RootCAs: host.RootCAs(), Clock: connected.Clock()})
	if err != nil {
		t.Fatal(err)
	}
	connected.SetEgress(egress)
	desktop := connected.Device(nil)
	signIn := &testConnect{t: t, world: connected, definitions: definitions, egress: egress}
	signedIn, err := signIn.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "git-host", Features: []string{"read", "write"}, Label: "work"},
		issuer, &computetest.FakeOauthConsent{User: "dana"})
	if err != nil {
		t.Fatal(err)
	}
	self := &testImportRepositoryWorld{t: t, host: host, log: &sidecar.ServiceLogForTest{}, agentId: sidecar.NewId(), connection: signedIn.Entry.RepoId}
	self.services = sidecar.NewServiceWorldForTest(t, desktop, &sidecar.ServiceWorldArgsForTest{Log: self.log}).Component

	settings := gitTestWorldSettings(t)
	settings.Format2 = args.format2
	self.world = evsgit.NewWorld(t, settings)
	self.person, self.enclave = self.world.Device("person", &evsgit.DeviceSettings{Admin: !args.notAdmin}), self.world.Device("enclave", nil)
	self.folder = self.person.Clone()
	self.person.Commit(self.folder, "Start", map[string]*string{"rates.go": evsgit.Text("package api\n"), "docs/plan.md": evsgit.Text("plan\n")})
	if out, ok := self.person.Push(self.folder, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	token, err := host.AddToken(&computetest.FakeGitTokenArgs{Login: "dana"})
	if err != nil {
		t.Fatal(err)
	}
	self.person.MustGit(self.folder, "remote", "add", "github", host.CloneUrl(testImportHostRepository))
	if out, ok := self.person.GitIn(self.folder, host.ClientEnv(token), "push", "-q", "github", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	if args.defaultBranch != "" {
		if out, ok := self.person.GitIn(self.folder, host.ClientEnv(token), "push", "-q", "github", "HEAD:refs/heads/"+args.defaultBranch); !ok {
			t.Fatal(out)
		}
	}
	self.person.MustGit(self.folder, "update-ref", "refs/remotes/github/main", "HEAD")
	self.imported = self.device(self.folder, "")
	self.work, _, _, _ = gitWorldClone(t, self.world, self.enclave, "main", "")
	return self
}

// The person's device's own reading of the import's repository.
func (self *testImportRepositoryWorld) device(folder string, got string) *sidecar.ImportRepositoryForTest {
	return sidecar.NewImportRepositoryForTest(self.t, &sidecar.ImportRepositoryArgsForTest{Client: self.person.Client, Services: self.services,
		RepoId: self.world.RepoId(), EnclaveDeviceId: self.enclave.SidecarId, AgentId: self.agentId, Folder: folder, Got: got})
}

// A branch of the import's: one commit a message, pushed as the import's run pushes.
func (self *testImportRepositoryWorld) push(name string, messages ...string) (string, sidecar.EvsGitOid) {
	self.t.Helper()
	return self.pushAs(name, &sidecar.GitPushArgs{RunTainted: true, AgentId: &self.agentId}, messages...)
}

// Pushes messages as commits on the import's branch name, and answers the branch and its tip.
func (self *testImportRepositoryWorld) pushAs(name string, args *sidecar.GitPushArgs, messages ...string) (string, sidecar.EvsGitOid) {
	self.t.Helper()
	branch := "ur/" + self.imported.Name() + "/" + name
	refs := self.work.Refs()
	main, err := refs.Read(sidecar.GitBranchPrefix + "main")
	if err != nil {
		self.t.Fatal(err)
	}
	if err := refs.Update(sidecar.GitBranchPrefix+branch, *main, nil); err != nil {
		self.t.Fatal(err)
	}
	var tip sidecar.EvsGitOid
	for i, message := range messages {
		tip = gitTestCommit(self.t, self.work, branch, message, "aide", self.enclave.Email(), map[string]*string{
			"rates.go": evsgit.Text("package api\n\nconst rate = " + string(rune('1'+i)) + "\n"), "limits/note.txt": evsgit.Text(message)})
	}
	args.Branch, args.RemoteBranch = branch, branch
	if _, err := self.work.Push(self.t.Context(), args); err != nil {
		self.t.Fatal(err)
	}
	return branch, tip
}

// The host's branches and its whole count of pushes from the connection.
func (self *testImportRepositoryWorld) hostHeads() map[string]string {
	self.t.Helper()
	heads, err := self.host.Branches(self.t.Context(), testImportHostRepository)
	if err != nil {
		self.t.Fatal(err)
	}
	return heads
}

// The pushes the host took of branch.
func (self *testImportRepositoryWorld) hostPushes(branch string) []*computetest.FakeGitPush {
	return slices.DeleteFunc(self.host.Pushes(), func(push *computetest.FakeGitPush) bool { return push.Ref != sidecar.GitBranchPrefix+branch })
}

// The pull requests at the host.
func (self *testImportRepositoryWorld) hostPulls() []*computetest.FakeGitPull {
	self.t.Helper()
	pulls, err := self.host.Pulls(testImportHostRepository)
	if err != nil {
		self.t.Fatal(err)
	}
	return pulls
}

// A run's branch of two commits becomes one draft pull request after one tap: the commits lose their AI attribution
// and nothing else in the store and at the host, and nothing leaves before the tap.
func TestProgramImportRepositoryOpensDraft(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
	ctx := t.Context()
	branch, tip := world.push("rate-limits", "Add rate limits\n\nOne caller cannot starve another."+testImportTrailer, "Note the limits"+testImportTrailer+"\nCo-Authored-By: Claude Jones <cj@example.org>")
	read, err := world.imported.Branch(ctx, branch, tip)
	if err != nil {
		t.Fatal(err)
	}
	store := world.world.NetworkId().String() + "/id:" + world.world.RepoId().String()
	if read.Host != testImportHostRepository || read.Target != "main" || read.Connection == (sidecar.Id{}) || len(read.Commits) != 2 || read.Commits[1] != tip ||
		read.Title != "Add rate limits" || read.Body != "- Add rate limits\n- Note the limits" || read.Repository != store ||
		read.Fetch != "git fetch ur://"+store+" refs/heads/"+branch {
		t.Fatalf("%+v", read)
	}
	head, messages, err := world.imported.Review(ctx, branch, tip)
	if err != nil {
		t.Fatal(err)
	}
	if head == tip.String() || len(messages) != 2 || strings.Contains(strings.Join(messages, ""), "bot@example.org") || !strings.Contains(messages[1], "Claude Jones") {
		t.Fatalf("%s %q", head, messages)
	}
	if len(world.hostHeads()) != 1 || len(world.hostPulls()) != 0 || world.imported.Deliver(ctx) == nil || len(world.hostHeads()) != 1 {
		t.Fatal("something reached the host before the person's tap")
	}
	world.imported.Approve()
	if err := world.imported.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
	if err := world.imported.Deliver(ctx); err != nil {
		t.Fatalf("read back again: %v", err)
	}
	pulls, pushes := world.hostPulls(), world.hostPushes(branch)
	if len(pulls) != 1 || !pulls[0].Draft || pulls[0].Title != read.Title || pulls[0].Body != read.Body || pulls[0].Head != branch || pulls[0].Base != "main" || pulls[0].Author != "dana" {
		t.Fatalf("%+v", pulls)
	}
	if len(pushes) != 1 || pushes[0].Old != "" || pushes[0].New != head || pushes[0].Forced || pushes[0].Refused != "" || world.hostHeads()[branch] != head {
		t.Fatalf("%+v %v", pushes, world.hostHeads())
	}
	files, err := world.host.Files(ctx, testImportHostRepository, branch)
	if err != nil || files["rates.go"] != "package api\n\nconst rate = 2\n" || files["docs/plan.md"] != "plan\n" || len(files) != 3 {
		t.Fatalf("%v %v", files, err)
	}
	// the store's branch is the reviewed one, the person's to fetch and to read
	if err := world.person.Replay(branch); err != nil {
		t.Fatal(err)
	}
	world.person.MustGit(world.folder, "fetch", "-q", "origin", "refs/heads/"+branch)
	if log := world.person.MustGit(world.folder, "log", "--format=%H %an <%ce>", "main..FETCH_HEAD"); !strings.HasPrefix(log, head+" ") ||
		strings.Count(log, " aide <"+world.person.Email()+">") != 2 {
		t.Fatal(log)
	}
	if err := world.host.Err(); err != nil {
		t.Fatal(err)
	}
}

// Commits with no AI attribution reach the host as the import made them, from the person's repository named at Get
// where this device holds no checkout, and one commit's own text is the pull request's.
func TestProgramImportRepositoryKeepsCommits(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{notAdmin: true})
	world.imported = world.device("", testImportHostRepository)
	branch, tip := world.push("limits", "Add rate limits\n\nOne caller cannot starve another.")
	read, err := world.imported.Branch(t.Context(), branch, tip)
	if err != nil || read.Title != "Add rate limits" || read.Body != "One caller cannot starve another." || read.Host != testImportHostRepository {
		t.Fatalf("%+v %v", read, err)
	}
	head, _, err := world.imported.Review(t.Context(), branch, tip)
	if err != nil || head != tip.String() {
		t.Fatal(head, err)
	}
	world.imported.Approve()
	if err := world.imported.Deliver(t.Context()); err != nil || world.hostHeads()[branch] != tip.String() || len(world.hostPulls()) != 1 {
		t.Fatal(err, world.hostHeads())
	}
}

// Without the git push in the service's signed rules, or with it under a feature that is off, no pull request is
// proposed and the host sees no push: the person gets the fetch.
func TestProgramImportRepositoryUnlistedPush(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{rules: func(rules []any) []any {
		return slices.DeleteFunc(rules, func(rule any) bool { return rule.(map[string]any)["path"] == "/*/*/git-receive-pack" })
	}})
	branch, tip := world.push("limits", "Add rate limits")
	before := maps.Clone(world.hostHeads())
	read, err := world.imported.Branch(t.Context(), branch, tip)
	if err != nil || read.Host != "" || read.Connection != (sidecar.Id{}) || !strings.HasSuffix(read.Fetch, " refs/heads/"+branch) || len(read.Commits) != 1 {
		t.Fatalf("%+v %v", read, err)
	}
	if !maps.Equal(before, world.hostHeads()) || len(world.hostPushes(branch)) != 0 {
		t.Fatal("a push the rules don't list")
	}
}

// A host whose default branch has a name that means another one in the host's paths, as "m%61in" is main there, gives only
// the fetch: what was read of one branch would be taken for the other's.
func TestProgramImportRepositoryDefaultBranchName(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{defaultBranch: "m%61in"})
	branch, tip := world.push("limits", "Add rate limits")
	read, err := world.imported.Branch(t.Context(), branch, tip)
	if err != nil || read.Host != "" || read.Connection != (sidecar.Id{}) || !strings.HasSuffix(read.Fetch, " refs/heads/"+branch) {
		t.Fatalf("%+v %v", read, err)
	}
}

// A push somebody else made on a branch of the import's name proves no work of its: another agent's, one no agent made,
// and one of a device the import never ran as.
func TestProgramImportRepositoryOwnBranchAlone(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
	ctx := t.Context()
	other := sidecar.NewId()
	for name, args := range map[string]*sidecar.GitPushArgs{
		"another-agent": {RunTainted: true, AgentId: &other},
		"no-agent":      {},
		"untainted":     {AgentId: &world.agentId},
	} {
		branch, tip := world.pushAs(name, args, "Add rate limits")
		if read, err := world.imported.Branch(ctx, branch, tip); err == nil {
			t.Fatalf("%s: %+v", name, read)
		}
	}
	branch, tip := world.push("limits", "Add rate limits")
	stranger := sidecar.NewImportRepositoryForTest(t, &sidecar.ImportRepositoryArgsForTest{Client: world.person.Client, Services: world.services,
		RepoId: world.world.RepoId(), EnclaveDeviceId: sidecar.NewId(), AgentId: world.agentId, Folder: world.folder})
	if read, err := stranger.Branch(ctx, branch, tip); err == nil {
		t.Fatalf("another enclave's device: %+v", read)
	}
	if _, err := world.imported.Branch(ctx, branch, sidecar.EvsGitOid{1}); err == nil || !strings.Contains(err.Error(), tip.String()) {
		t.Fatal("a tip the store does not hold, with nothing said of the one it has", err)
	}
	for _, name := range []string{"main", "ur/index", "ur/lfs", "erasure", "ur/another/limits", "ur/" + sidecar.NewId().String() + "/limits"} {
		if !world.imported.Protected(ctx, name) {
			t.Fatalf("%s is open to an import", name)
		}
	}
	if world.imported.Protected(ctx, branch) {
		t.Fatal("the import's own branch is closed to it")
	}
}

// An import works on past its own push: its room's Git opens the repository as long as every tainted push in it left that
// room, before a new start of its enclave too, or is its person's device's of the same work, cleaned for the pull request.
// One of anybody else's holds the repository from it, as from an agents' enclave.
func TestProgramImportRepositoryOpensPastItsOwnPush(t *testing.T) {
	ctx := t.Context()
	other := sidecar.NewId()
	for name, args := range map[string]*sidecar.GitPushArgs{
		"another-agent": {RunTainted: true, AgentId: &other},
		"no-agent":      {RunTainted: true},
	} {
		world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
		device, owner := world.enclave.SidecarId, world.person.SidecarId
		branch, tip := world.push("limits", "Add rate limits\n\nCo-Authored-By: Claude <noreply@claude.example>\n")
		if err := world.imported.OpensInRoom(ctx, owner, device); err != nil {
			t.Fatalf("after its own push: %v", err)
		}
		if err := world.imported.OpensInRoom(ctx, owner, device, sidecar.NewId()); err != nil {
			t.Fatalf("after its enclave's new start: %v", err)
		}
		if err := world.imported.OpensInRoom(ctx, owner, sidecar.NewId()); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
			t.Fatalf("another enclave opened a held branch: %v", err)
		}
		if head, _, err := world.imported.Review(ctx, branch, tip); err != nil || head == tip.String() {
			t.Fatalf("the reviewed branch is %s, %v", head, err)
		}
		if err := world.imported.OpensInRoom(ctx, owner, device); err != nil {
			t.Fatalf("after its person's device cleaned the branch: %v", err)
		}
		next := branch + "-next"
		if err := world.imported.PushesInRoom(ctx, world.work, next, nil, owner, device); err != nil {
			t.Fatalf("a new branch past the cleaned one: %v", err)
		}
		if err := world.imported.PushesInRoom(ctx, world.work, branch, nil, owner, device); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
			t.Fatalf("a push onto the branch as it was before: %v", err)
		}
		forged := func(name string, state *sidecar.EvsGitReplayState) {
			if name == branch {
				state.Chain[0] ^= 1
			}
		}
		if err := world.imported.PushesInRoom(ctx, world.work, next, forged, owner, device); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
			t.Fatalf("a push from a state the branch never had: %v", err)
		}
		if err := world.imported.OpensInRoom(ctx, sidecar.NewId(), device); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
			t.Fatalf("a device that is not the person's opened a held branch: %v", err)
		}
		world.pushAs(name, args, "Add rate limits")
		if err := world.imported.OpensInRoom(ctx, owner, device); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
			t.Fatalf("%s: the room opened a held branch: %v", name, err)
		}
		if !world.imported.RoomLogged("push 1 of a branch is held", branch) || !world.imported.RoomLogged("a branch moved since the clone fetched it", branch) {
			t.Fatal("the room's own log does not say what held")
		}
	}
}

// A repository keeps its search index and its LFS objects on refs of their own beside its branches, and any device of
// it writes them at any time, the room's own too: they close no Git to the room and hold nothing of its history, and
// its Git still can't push onto one. A ref of files that is neither stays unproved, and the room's log says so.
func TestProgramImportRepositoryOpensBesideTheIndex(t *testing.T) {
	ctx := t.Context()
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{format2: true})
	device, owner := world.enclave.SidecarId, world.person.SidecarId
	branch, _ := world.push("limits", "Add rate limits")
	repo := world.enclave.Client.Repo(world.world.RepoId())
	if _, err := repo.WritePaths(ctx, &sidecar.EvsWritePathsArgs{RefName: sidecar.EvsIndexRefName, Writes: []*sidecar.EvsPathWrite{{
		Path: "i1/b/20340/w/aa/" + strings.Repeat("aa", 16) + "/0", Content: strings.NewReader("index"),
		Options: &sidecar.EvsWriteOptions{Reserved: sidecar.EvsReservedIndex},
	}}}); err != nil {
		t.Fatal(err)
	}
	if err := world.imported.OpensInRoom(ctx, owner, device); err != nil {
		t.Fatalf("beside the search index: %v", err)
	}
	object := []byte("a large file")
	if _, err := sidecar.NewEvsLfsStore(repo).Put(ctx, sha256.Sum256(object), int64(len(object)), bytes.NewReader(object)); err != nil {
		t.Fatal(err)
	}
	if err := world.imported.PushesInRoom(ctx, world.work, branch+"-next", nil, owner, device); err != nil {
		t.Fatalf("a new branch beside the search index and an LFS object: %v", err)
	}
	for _, name := range [][]byte{sidecar.EvsIndexRefName, sidecar.EvsLfsRefName} {
		if err := world.imported.PushesInRoom(ctx, world.work, string(name), nil, owner, device); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
			t.Fatalf("a push onto %s: %v", name, err)
		}
	}
	if _, err := repo.Write(ctx, &sidecar.EvsWriteArgs{RefName: []byte("cards"), Path: "a.md", Content: strings.NewReader("a card"), Size: 6}); err != nil {
		t.Fatal(err)
	}
	if err := world.imported.OpensInRoom(ctx, owner, device); !errors.Is(err, sidecar.ErrHarnessHoldUnavailable) {
		t.Fatalf("beside a ref of files: %v", err)
	}
	if !world.imported.RoomLogged("a ref that is no Git branch", branch) {
		t.Fatal("the room's own log does not say what held")
	}
}

// What moved at the host or in the store since the review stops the delivery with nothing sent: a branch of that name,
// a later push of the import's, and a host that protects the name.
func TestProgramImportRepositoryStopsWhenMoved(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
	ctx := t.Context()
	taken, tip := world.push("taken", "Add rate limits")
	if _, _, err := world.imported.Review(ctx, taken, tip); err != nil {
		t.Fatal(err)
	}
	world.imported.Approve()
	if _, err := world.host.Commit(ctx, &computetest.FakeGitCommitArgs{Repository: testImportHostRepository, Branch: taken, Author: "marc", Message: "Mine", Files: map[string]string{"mine": "mine\n"}}); err != nil {
		t.Fatal(err)
	}
	theirs := world.hostHeads()[taken]
	if err := world.imported.Deliver(ctx); err == nil || world.hostHeads()[taken] != theirs || len(world.hostPulls()) != 0 {
		t.Fatal("a branch somebody else made was taken over", err)
	}

	later, tip := world.push("later", "Add rate limits")
	if _, _, err := world.imported.Review(ctx, later, tip); err != nil {
		t.Fatal(err)
	}
	world.imported.Approve()
	gitTestCommit(t, world.work, later, "More", "aide", world.enclave.Email(), map[string]*string{"more": evsgit.Text("more\n")})
	if _, err := world.work.Push(ctx, &sidecar.GitPushArgs{Branch: later, RemoteBranch: later, RunTainted: true, AgentId: &world.agentId}); err != nil {
		t.Fatal(err)
	}
	if err := world.imported.Deliver(ctx); err == nil || world.hostHeads()[later] != "" || len(world.hostPulls()) != 0 {
		t.Fatal("commits nobody reviewed were sent", err)
	}
}

// A push whose answer is lost is never sent again: the branch read back decides, and one draft comes of it.
func TestProgramImportRepositoryLostPushAnswer(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
	ctx := t.Context()
	branch, tip := world.push("limits", "Add rate limits")
	if _, _, err := world.imported.Review(ctx, branch, tip); err != nil {
		t.Fatal(err)
	}
	world.imported.Approve()
	if _, err := world.host.AddFault(&computetest.FakeGitFault{Kind: computetest.FakeGitFaultDropAfter, PathContains: "/git-receive-pack", Count: -1}); err != nil {
		t.Fatal(err)
	}
	if err := world.imported.Deliver(ctx); !errors.Is(err, sidecar.ErrServiceGitUncertain) || len(world.hostPulls()) != 0 {
		t.Fatal(err)
	}
	if err := world.imported.Deliver(ctx); err != nil {
		t.Fatal(err)
	}
	if pushes, pulls := world.hostPushes(branch), world.hostPulls(); len(pushes) != 1 || len(pulls) != 1 || world.hostHeads()[branch] != tip.String() {
		t.Fatalf("%+v %+v", pushes, pulls)
	}
}

// A repository the host does not hold the branch's start in, a stranger's of the same name, gets nothing.
func TestProgramImportRepositoryAnotherHistory(t *testing.T) {
	world := newTestImportRepositoryWorld(t, &testImportRepositoryArgs{})
	if err := world.host.AddRepository(t.Context(), &computetest.FakeGitRepositoryArgs{Owner: "acme", Name: "other", Files: map[string]string{"a": "a\n"}}); err != nil {
		t.Fatal(err)
	}
	branch, tip := world.push("limits", "Add rate limits")
	read, err := world.device("", "acme/other").Branch(t.Context(), branch, tip)
	if err != nil || read.Host != "" || read.Connection != (sidecar.Id{}) || read.Fetch == "" {
		t.Fatalf("%+v %v", read, err)
	}
}
