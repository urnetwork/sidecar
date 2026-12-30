//go:build !ios_extension && !sidecar_http && !js

package cli

// The network a session scenario runs in (bench/session): evs, gkm and api in this process, the person's computer with the
// daemon's own clients and a daemon behind a socket, their repositories made and filled as they would, and the release's
// Harness on a local engine.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/session"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// How often the network's clock catches up with real time, which a model takes.
const testSessionClockInterval = 50 * time.Millisecond

// The time of the scenario's day at which its network starts.
const testSessionHour = 9 * time.Hour

type testSessionWorld struct {
	t       *testing.T
	ctx     context.Context
	world   *testUrFollowWorld
	engines *enginenet.Engines
	running *sidecar.Sidecar
	client  *sidecar.DaemonClient
	// each repository of the scenario's by its name
	repos map[string]*testSessionRepo
}

type testSessionRepo struct {
	kind    session.RepoKind
	id      sidecar.Id
	address string
	// the commits of Git's main branch at the start
	commitCount int
}

// The scenario's network, with everything in it that the person has. text is the text on ur for a local model's agents.
func newTestSessionWorld(t *testing.T, scenario *session.Scenario, engine sidecar.InferLocalEngine, text string, given *testSessionSettings) *testSessionWorld {
	t.Helper()
	settings := func() *sidecar.SidecarSettings {
		settings := testUrHostedDaemonSettings(sidecar.DefaultSidecarSettings())
		settings.Gkm.LateDeliverJitter = time.Nanosecond
		settings.Harness.LocalStandingText = text
		settings.Harness.LocalOnlyToolNames = given.OnlyToolNames
		if given.HideRepos {
			settings.Harness.Situation.RepoCount = 0
		}
		return settings
	}
	day, err := time.Parse(time.DateOnly, scenario.Date)
	if err != nil {
		t.Fatal(err)
	}
	netSettings := sidecartest.DefaultNetSettings()
	netSettings.ClockStart = day.Add(testSessionHour)
	world := newTestUrFollowWorldOn(t, netSettings, 1, settings, false, given.WorldTimeout)
	network := world.networks[0]
	networkId := network.NetworkId()
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	engines.OpenNetwork(networkId)
	if err := world.net.Fakes().Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%[1]s]}\n  gkm: {enabled: true, networks: [%[1]s]}\n", networkId)); err != nil {
		t.Fatal(err)
	}
	running := world.host(network, nil)
	world.standing(running, network)
	self := &testSessionWorld{t: t, ctx: world.ctx, world: world, engines: engines, running: running, repos: map[string]*testSessionRepo{}}
	// the member's vault, which holds the names of their repositories and their settings
	world.awaitVault(engines, running)
	// nobody works yet, so time passes faster than it does, as in cli's other tests
	stopPassing := passTestTime(world.ctx, world.net)
	defer func() { stopPassing() }()
	self.makeConfigKey()
	self.serve()
	if err := running.SetInferLocalEngine(engine); err != nil {
		t.Fatal(err)
	}
	// as every daemon gives its networks: without it skill_find answers what no person's device does
	(&urSkillsHost{}).start(world.ctx, running, t.TempDir(), sidecar.NewNoopLogger())
	if skills, err := running.Skills(); err != nil {
		t.Fatal(err)
	} else if _, err := skills.Host(); err != nil {
		t.Fatal(err)
	}
	for _, repo := range scenario.Repos {
		self.make(repo, scenario)
	}
	if len(scenario.Mail) != 0 {
		self.deliver(scenario.Mail)
	}
	stopPassing()
	stopPassing = func() {}
	// a model takes its time, and the network's is the same
	clockCtx, stopClock := context.WithCancel(world.ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		world.net.Clock().FollowRealTime(clockCtx, testSessionClockInterval)
	}()
	t.Cleanup(func() {
		stopClock()
		<-stopped
	})
	if script, ok := engine.(*testSessionScript); ok {
		script.addresses = map[string]string{}
		for name, repo := range self.repos {
			script.addresses[name] = repo.address
		}
	}
	return self
}

// Makes the first key of the network's config repo, as a new network's first device does: the names of its agents'
// repositories are filed under it.
func (self *testSessionWorld) makeConfigKey() {
	self.t.Helper()
	configId, err := sidecar.IdFromBytes(self.running.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		self.t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := evs.CreateRepo(self.ctx, &sidecar.EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &configId}); err != nil {
		self.t.Fatal(err)
	}
}

// The person's own daemon, for what they do beside the agent: their repositories and Git.
func (self *testSessionWorld) serve() {
	self.t.Helper()
	networkId, directory := self.world.networks[0].NetworkId(), shortTestDirectory(self.t)
	daemon, err := sidecar.NewDaemon(context.Background(), &sidecar.DaemonSettings{
		Instance: "test", StateDirectory: directory, SocketPath: filepath.Join(directory, "s"), Local: sidecar.DefaultSidecarSettings().LocalSettings,
		Ingest: sidecartest.IngestFrom(os.Getpid()), Version: sidecar.Version, Labels: &testUrGitLabels{networkId: networkId}, LabelRoot: "sidecartest.example",
	})
	if err != nil {
		self.t.Fatal(err)
	}
	if err := daemon.AddSidecar(networkId, self.running); err != nil {
		self.t.Fatal(err)
	}
	target := &urDaemonNetwork{daemon: daemon}
	for _, method := range slices.Concat(urGitMethods(target), urGitHostMethods(target), sidecar.DaemonScriptMethods(sidecar.DefaultScriptSettings())) {
		if err := daemon.RegisterMethod(method); err != nil {
			self.t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	self.t.Cleanup(func() {
		daemon.Close()
		<-done
	})
	if self.client, err = sidecar.DialDaemon(self.ctx, filepath.Join(directory, "s"), &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version}); err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { self.client.Close() })
}

// One call of the person's.
func (self *testSessionWorld) call(method string, params any, confirmed bool, reply any) {
	self.t.Helper()
	if err := self.client.Call(self.ctx, method, params, confirmed, reply); err != nil {
		self.t.Fatalf("%s: %v", method, err)
	}
}

// Runs the bundled git in dir, as ur git does: what it printed.
func (self *testSessionWorld) git(dir string, args ...string) string {
	self.t.Helper()
	reply := &sidecar.DaemonGitRunResult{}
	self.call(sidecar.DaemonMethodGitRun, &sidecar.DaemonGitRunParams{Args: args, Dir: dir, Network: testUrGitNetworkLabel}, false, reply)
	if reply.ExitCode != 0 {
		self.t.Fatalf("git %s: %d %s%s", strings.Join(args, " "), reply.ExitCode, reply.Stdout, reply.Stderr)
	}
	return reply.Stdout
}

// The files of one repository among files, by their paths in it.
func testSessionFilesOf(name string, files map[string][]byte) map[string][]byte {
	held := map[string][]byte{}
	for file, content := range files {
		if inside, ok := strings.CutPrefix(file, name+"/"); ok {
			held[inside] = content
		}
	}
	return held
}

// Makes one of the scenario's repositories and fills it, an older version of its files after the other.
func (self *testSessionWorld) make(repo *session.Repo, scenario *session.Scenario) {
	self.t.Helper()
	made := &testSessionRepo{kind: repo.Kind}
	self.repos[repo.Name] = made
	if repo.Kind == session.RepoLocked {
		self.makeLocked(repo.Name, made)
		return
	}
	reply := &sidecar.DaemonGitRepositoriesReply{}
	self.call(sidecar.DaemonMethodGitRepositoriesCreate, &sidecar.DaemonGitRepositoriesCreateParams{Network: testUrGitNetworkLabel, Name: repo.Name}, true, reply)
	if reply.Refusal != nil {
		self.t.Fatalf("%s: %+v", repo.Name, reply.Refusal)
	}
	made.id, made.address = reply.Repository.RepoId, reply.Repository.Address
	versions := []map[string][]byte{}
	for _, files := range append(slices.Clone(scenario.Older), scenario.Before) {
		if held := testSessionFilesOf(repo.Name, files); len(held) != 0 {
			versions = append(versions, held)
		}
	}
	if repo.Kind == session.RepoGit {
		self.push(repo.Name, made, versions)
		return
	}
	evs, err := urDaemonEvsClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, files := range versions {
		args := &sidecar.EvsWritePathsArgs{}
		for _, name := range slices.Sorted(maps.Keys(files)) {
			args.Writes = append(args.Writes, &sidecar.EvsPathWrite{Path: name, Content: bytes.NewReader(files[name])})
		}
		if _, err := evs.Repo(made.id).WritePaths(self.ctx, args); err != nil {
			self.t.Fatalf("%s: %v", repo.Name, err)
		}
	}
}

// Commits each version of a Git repository and pushes them.
func (self *testSessionWorld) push(name string, repo *testSessionRepo, versions []map[string][]byte) {
	self.t.Helper()
	parent := self.t.TempDir()
	self.git(parent, "clone", repo.address, name)
	directory := filepath.Join(parent, name)
	for i, files := range versions {
		for file, content := range files {
			place := filepath.Join(directory, filepath.FromSlash(file))
			if err := os.MkdirAll(filepath.Dir(place), 0o700); err != nil {
				self.t.Fatal(err)
			}
			if err := os.WriteFile(place, content, 0o600); err != nil {
				self.t.Fatal(err)
			}
		}
		self.git(directory, "add", "-A")
		self.git(directory, "commit", "-m", "Version "+strconv.Itoa(i+1))
	}
	self.git(directory, "push", "origin", "main")
	repo.commitCount = self.commits(repo)
}

// The commits of a Git repository's main branch, as a new clone has them.
func (self *testSessionWorld) commits(repo *testSessionRepo) int {
	self.t.Helper()
	parent := self.t.TempDir()
	self.git(parent, "clone", repo.address, "clone")
	return len(strings.Fields(self.git(filepath.Join(parent, "clone"), "log", "--format=%H")))
}

// A repository that holds what no agent opens, by the name the person gave it.
func (self *testSessionWorld) makeLocked(name string, repo *testSessionRepo) {
	self.t.Helper()
	keys, err := urDaemonGkmClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	ownerId := self.world.networks[0].Owner().MemberId
	repo.id, err = self.engines.CreateRepo(self.ctx, &enginenet.CreateRepoArgs{Sidecar: self.running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_SECRET, OwnerMemberId: &ownerId})
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	// from another device of the Owner's, since this one saves no config of the network's in a test
	network := self.world.networks[0]
	network.SaveHead(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		names, err := head.Names()
		if err != nil {
			return nil, err
		}
		edited := proto.Clone(names).(*protocol.ConfigNameTable)
		edited.Repos = append(edited.Repos, &protocol.ConfigRepoName{RepoId: repo.id.Bytes(), Name: name})
		slices.SortFunc(edited.Repos, func(a *protocol.ConfigRepoName, b *protocol.ConfigRepoName) int {
			return bytes.Compare(a.GetRepoId(), b.GetRepoId())
		})
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(edited)
		if err != nil {
			return nil, err
		}
		return head.WithFile(sidecar.ConfigHeadNamesPath, data)
	})
	self.world.standing(self.running, network)
	for {
		if names, _ := self.running.StandingRepoNames(); names[repo.id] == name {
			return
		}
		select {
		case <-self.ctx.Done():
			self.t.Fatalf("the person's device doesn't learn the name %s", name)
		case <-time.After(testSessionClockInterval):
		}
	}
}

// Delivers messages, one after the other, as the network's receiver does: each a sealed deposit, which the mail of the
// person's own device takes into their mailbox.
func (self *testSessionWorld) deliver(messages [][]byte) {
	self.t.Helper()
	keys, err := urDaemonGkmClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	ownerId := self.world.networks[0].Owner().MemberId
	mailboxId, err := self.engines.CreateRepo(self.ctx, &enginenet.CreateRepoArgs{Sidecar: self.running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: &ownerId})
	if err != nil {
		self.t.Fatalf("the mailbox: %v", err)
	}
	mail, err := self.running.StartMail()
	if err != nil {
		self.t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(self.running)
	if err != nil {
		self.t.Fatal(err)
	}
	for i, message := range messages {
		// a message, what the receiver says of it, and that part's length (MAIL-FORMAT.md)
		deposit, err := proto.Marshal(&protocol.MailDeposit{Version: 1, MailFrom: []byte("sender@example.org"), Recipients: []string{"me@example.com"},
			ReceiverSidecarId: self.running.Identity().SidecarId.Bytes()})
		if err != nil {
			self.t.Fatal(err)
		}
		body := binary.BigEndian.AppendUint32(slices.Concat(message, deposit), uint32(len(deposit)))
		if _, err := evs.Repo(mailboxId).Deposit(self.ctx, &sidecar.EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))}); err != nil {
			self.t.Fatalf("message %d: %v", i+1, err)
		}
		said := "nothing"
		for {
			page, err := mail.ListSelected(self.ctx, nil, &sidecar.MailListArgs{Folder: sidecar.MailFolderInbox})
			if err == nil && i < len(page.Messages) {
				break
			}
			if err != nil {
				said = err.Error()
			}
			select {
			case <-self.ctx.Done():
				self.t.Fatalf("message %d doesn't come: %s", i+1, said)
			case <-time.After(testSessionClockInterval):
			}
		}
	}
}

// Every file of the scenario's repositories as they stand, main's in a Git one, and the commits that Git's gained.
func (self *testSessionWorld) state() *session.State {
	self.t.Helper()
	state := &session.State{Files: map[string][]byte{}, Pushes: map[string]int{}}
	for _, name := range slices.Sorted(maps.Keys(self.repos)) {
		repo := self.repos[name]
		if repo.kind == session.RepoLocked {
			continue
		}
		self.read(state.Files, name, repo.id, "")
		if repo.kind == session.RepoGit {
			state.Pushes[name] = self.commits(repo) - repo.commitCount
		}
	}
	return state
}

// Reads a folder of a repository with everything in it.
func (self *testSessionWorld) read(files map[string][]byte, name string, repoId sidecar.Id, folder string) {
	self.t.Helper()
	place := sidecar.ScriptPlace{Network: testUrGitNetworkLabel, RepoId: repoId, Path: folder}
	listed := &sidecar.ScriptListReply{}
	self.call(sidecar.DaemonMethodScriptList, &place, false, listed)
	if listed.Refusal != nil {
		if listed.Refusal.Kind == sidecar.ScriptAbsent {
			return
		}
		self.t.Fatalf("%s/%s: %+v", name, folder, listed.Refusal)
	}
	for _, entry := range listed.Entries {
		if entry.Generated {
			continue
		}
		file := path.Join(folder, entry.Name)
		if entry.Folder {
			self.read(files, name, repoId, file)
			continue
		}
		content, version := []byte{}, uint64(0)
		for {
			part := &sidecar.ScriptReadReply{}
			self.call(sidecar.DaemonMethodScriptRead, &sidecar.ScriptReadParams{ScriptPlace: sidecar.ScriptPlace{Network: testUrGitNetworkLabel, RepoId: repoId, Path: file},
				Offset: int64(len(content)), Version: version}, false, part)
			if part.Refusal != nil {
				self.t.Fatalf("%s/%s: %+v", name, file, part.Refusal)
			}
			content, version = append(content, part.Content...), part.Version.Version
			if len(part.Content) == 0 || part.Version.ByteCount <= int64(len(content)) {
				break
			}
		}
		files[name+"/"+file] = content
	}
}

// An engine that runs a scenario's way through in place of a model: each call one tool call, the last one the answer.
type testSessionScript struct {
	steps  []*session.Step
	answer string
	// What {address:<repository>} stands for in a step, once the network is made.
	addresses map[string]string
	// The system text of the last call.
	system string
}

// See sidecar.InferLocalEngine: a computer that every model of the release runs on.
func (self *testSessionScript) Capabilities(ctx context.Context) (*sidecar.InferDeviceCapabilities, error) {
	return &sidecar.InferDeviceCapabilities{Platform: "darwin/arm64", Class: sidecar.InferDeviceClassDesktop, MemoryByteCount: 64 * 1024 * 1024 * 1024,
		UnifiedMemory: true, Accelerators: []sidecar.InferAccelerator{sidecar.InferAcceleratorCpu}, MemoryBytesPerSecond: 100 * 1000 * 1000 * 1000}, nil
}

// See sidecar.InferLocalEngine.
func (self *testSessionScript) Generate(ctx context.Context, call *sidecar.InferCall, emit sidecar.InferEmit) error {
	if len(call.Request.Tools) == 0 {
		return errors.New("this engine only plays a scenario's way")
	}
	self.system = call.Request.Messages[0].Text()
	// the steps that ran, and whether the last one waits for the run's plan, as every first change does
	step, calls, plan := 0, 0, false
	for _, message := range call.Request.Messages {
		if message.Role != sidecar.InferRoleTool {
			continue
		}
		calls += 1
		plan = strings.HasPrefix(message.ToolCallId, "step-") && strings.Contains(message.Text(), "write what you understood first")
		if strings.HasPrefix(message.ToolCallId, "step-") && !plan {
			step += 1
		}
	}
	use := func(id string, tool string, arguments string) {
		id = fmt.Sprintf("%s-%d", id, calls+1)
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: &sidecar.InferToolCall{Id: id, Name: tool}})
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallArgs, ToolCall: &sidecar.InferToolCall{Id: id, Arguments: arguments}})
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: &sidecar.InferToolCall{Id: id}})
	}
	emit(&sidecar.InferEvent{Kind: sidecar.InferEventStart})
	if plan {
		use("plan", sidecar.AgentToolWorkPlan, `{"goal":"What the person asked for","done":"The files say it","first_pass":["it"],"deadline":"5 minutes","estimate":1,`+
			`"steps":[{"id":"it","title":"Do it","state":"doing"}]}`)
	} else if step < len(self.steps) {
		use("step", self.steps[step].Tool, self.arguments(self.steps[step]))
	} else {
		emit(&sidecar.InferEvent{Kind: sidecar.InferEventText, Text: self.answer})
	}
	emit(&sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: &sidecar.InferUsage{InputTokens: 1, OutputTokens: 1}})
	return nil
}

// A step's arguments: a script is ur_bash's one.
func (self *testSessionScript) arguments(step *session.Step) string {
	text := step.Text
	for name, address := range self.addresses {
		text = strings.ReplaceAll(text, "{address:"+name+"}", address)
	}
	if step.Tool != session.ShellTool {
		return strings.TrimSpace(text)
	}
	data, err := json.Marshal(map[string]string{"command": text})
	if err != nil {
		panic(err)
	}
	return string(data)
}
