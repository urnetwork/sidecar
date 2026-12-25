//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An import's pull request, from its card to the host (program_import_pull_wait.go).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One import's branch in its person's store and at its host, and this device's process between the two, which a test ends
// and begins again over the same approval ledger.
type testImportPullWorld struct {
	t         *testing.T
	approvals *testApprovalWorld
	settings  *ProgramSettings
	version   *ProgramVersion
	execution ProgramImportExecution
	repoId    Id
	keeper    *ProgramImportKeeperSettings

	member *Sidecar
	owner  *programImportOwner

	stateLock sync.Mutex
	// why the version that pushed the branch is not the one installed, nil where it is
	moved   error
	held    *programImportBranch
	objects importFixtureGit
	// the host's branch, the head its open pull request is of, and what was asked of it
	hostHead string
	opened   string
	pushes   int
	sends    int
	keys     map[string]bool
	// the host goes out of reach as it takes the branch, or as it opens the pull request
	loses string
	away  bool
	// what was asked since the person's yes, in order: look, read, push and draft. The import moves once it is movesAfter
	did        []string
	movesAfter []string
	// what each look read the person's record through
	looks []*recordSyncOnce
}

// Notes one thing asked, which stateLock covers.
func (self *testImportPullWorld) does(what string) {
	self.did = append(self.did, what)
	if self.movesAfter != nil && slices.Equal(self.did, self.movesAfter) {
		self.moved = errors.New("the import was stopped")
	}
}

// That branch with this device's process started, nothing asked for yet.
func newTestImportPullWorld(t *testing.T) *testImportPullWorld {
	t.Helper()
	branch := testImportBranch(t)
	branch.Title, branch.Body = "Add rate limits", "One a second."
	world := &testImportPullWorld{t: t, approvals: newTestApprovalWorld(t), settings: DefaultProgramSettings(), version: branch.Version, repoId: NewId(),
		keeper: DefaultProgramImportKeeperSettings(), held: branch, objects: branch.Objects.(importFixtureGit), keys: map[string]bool{}}
	world.settings.importStore = &importControlStore{current: branch.Version}
	world.approvals.lookups[SidecarActionServiceWrite] = world.approvals.effect.lookup
	world.execution = ProgramImportExecution{NetworkId: NewId(), MemberId: world.approvals.spend.member, ProgramId: branch.Version.Program.Id,
		EntryId: branch.Version.EntryId, EnclaveId: NewId(), AgentId: world.approvals.agentId, Incarnation: 1, RunId: world.approvals.runId, Tainted: true}
	world.start()
	t.Cleanup(func() { world.member.cancel() })
	return world
}

// This device's process begins, where one ran before that one is over.
func (self *testImportPullWorld) start() {
	self.t.Helper()
	if self.member != nil {
		self.member.cancel()
	}
	self.approvals.open()
	self.member, _, _ = newIdentityTestSidecar(self.t)
	self.member.clock = self.approvals.clock
	self.member.ctx, self.member.cancel = context.WithCancel(self.t.Context())
	self.member.InstallGate(self.approvals.gate)
	self.owner = &programImportOwner{member: self.member, deviceId: self.approvals.spend.laptop, networkId: self.execution.NetworkId,
		live: &programImportLiveRegistry{}, settings: self.settings}
}

// The import's runtime on this device's process.
func (self *testImportPullWorld) runtime() *programImportRuntime {
	return &programImportRuntime{owner: self.owner, ref: self.version.Program.Import.clone(),
		binding: programImportBinding{MemberId: self.execution.MemberId, ProgramId: self.execution.ProgramId, EntryId: self.execution.EntryId},
		stands: func(ctx context.Context) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			moved := self.moved
			self.looks = append(self.looks, recordSyncOnceOf(ctx))
			self.does("look")
			return moved
		},
		sends: func(_ context.Context, call ServiceCall) (SidecarEffect, error) {
			return &testImportPullSend{world: self}, nil
		},
	}
}

// What the import's push of its branch as it stands comes to.
func (self *testImportPullWorld) push() string {
	return self.runtime().propose(self.t.Context(), &testImportPullRepository{testImportPullWorld: self}, &programImportPushed{execution: self.execution, repoId: self.repoId, branch: self.held.Branch, tip: self.tip()})
}

// The import commits once more on its branch, as its clone has it after a fetch.
func (self *testImportPullWorld) commits(text string) {
	self.t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	blob := self.objects.put(evsGitBlobKind, []byte(text))
	tree, err := (&EvsGitTree{Entries: []EvsGitTreeEntry{{Mode: EvsGitModeFile, Name: []byte("rates.go"), Oid: blob}}}).Encode()
	if err != nil {
		self.t.Fatal(err)
	}
	author := []byte("A developer <dev@example.org> 123456789 +0000")
	raw, err := (&EvsGitCommit{Author: author, Committer: author, TreeOid: self.objects.put(evsGitTreeKind, tree), ParentOids: []EvsGitOid{self.held.Tip}, Message: []byte(text + "\n")}).Encode()
	if err != nil {
		self.t.Fatal(err)
	}
	self.held.Tip = self.objects.put(evsGitCommitKind, raw)
	self.held.Commits = append(self.held.Commits, self.held.Tip)
}

// The branch's tip as the person's store holds it.
func (self *testImportPullWorld) tip() EvsGitOid {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held.Tip
}

// The keeper's pass, a while after the last.
func (self *testImportPullWorld) pass() error {
	self.approvals.clock.advance(self.keeper.PullRetryMaxWait)
	items := []*ProgramImportProgress{{programId: self.execution.ProgramId, installedEntryId: self.version.EntryId, Reference: self.version.Program.Import.clone()}}
	return self.owner.resumePulls(self.t.Context(), items, self.keeper, func(ctx context.Context, _ *ProgramImportProgress, request *StoredApprovalRequest, proposal *programPullProposal) error {
		head, err := evsGitOidDecodeHex([]byte(proposal.NewHead))
		if err != nil {
			return err
		}
		return self.runtime().resume(ctx, &testImportPullRepository{testImportPullWorld: self}, &programImportPushed{execution: self.execution, repoId: self.repoId, branch: proposal.Branch, tip: head}, request)
	})
}

// The person's cards, newest first.
func (self *testImportPullWorld) cards() []*StoredApprovalRequest {
	return self.approvals.inbox.requestsOf(SidecarActionServiceWrite)
}

// Has the person's phone answer request with verdict.
func (self *testImportPullWorld) decides(request *StoredApprovalRequest, verdict protocol.ApprovalVerdict) {
	self.t.Helper()
	signed := self.approvals.decision(request, self.approvals.spend.phone, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, 1)
	if _, err := self.approvals.inbox.Receive(self.t.Context(), signed); err != nil {
		self.t.Fatal(err)
	}
}

// Has the person's phone approve request.
func (self *testImportPullWorld) approves(request *StoredApprovalRequest) {
	self.t.Helper()
	self.decides(request, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
}

// Waits until done, or fails naming what.
func (self *testImportPullWorld) until(what string, done func() bool) {
	self.t.Helper()
	awaitTestState(self.t, what, done)
}

// Whether a proposal has the import's one place in this process.
func (self *testImportPullWorld) waits() bool {
	return self.owner.live.pullTaken(&ProgramImportProgress{programId: self.execution.ProgramId, installedEntryId: self.version.EntryId})
}

// Fails unless the host took the branch pushes times and was asked to open sends pull requests, the last of head.
func (self *testImportPullWorld) host(pushes int, sends int, head string) {
	self.t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pushes != pushes || self.sends != sends || self.opened != head {
		self.t.Fatalf("the host took %d pushes and %d requests, and has one open of %q: want %d, %d and %q", self.pushes, self.sends, self.opened, pushes, sends, head)
	}
}

// Makes change under the world's lock.
func (self *testImportPullWorld) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

// The store and the host as the device reads them.
type testImportPullRepository struct{ *testImportPullWorld }

// See programImportRepository.
func (self *testImportPullRepository) protection(_ context.Context, ref string) (*programImportProtection, error) {
	return &programImportProtection{NetworkId: self.execution.NetworkId, RepoId: self.repoId, Ref: ref, Default: "main"}, nil
}

// See programImportRepository.
func (self *testImportPullRepository) branch(_ context.Context, run ProgramImportExecution, ref string, tip EvsGitOid) (*programImportBranch, Id, []string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ref != self.held.Branch {
		return nil, Id{}, nil, errProgramPullParked
	}
	if tip != self.held.Tip {
		return nil, Id{}, nil, &programImportBranchMovedError{tip: self.held.Tip}
	}
	branch := *self.held
	branch.Run, branch.Version, branch.Commits = run.RunId, nil, slices.Clone(branch.Commits)
	return &branch, self.repoId, nil, nil
}

// See programImportRepository.
func (self *testImportPullRepository) stage(_ context.Context, _ ProgramImportExecution, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if oldTip != self.held.Tip {
		return errProgramPullParked
	}
	self.held.Commits = nil
	for _, raw := range commits {
		self.held.Tip = self.objects.put(evsGitCommitKind, raw)
		self.held.Commits = append(self.held.Commits, self.held.Tip)
	}
	return nil
}

// See programImportRepository.
func (self *testImportPullRepository) read(_ context.Context, p programPullProposal) (*programPullView, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.away {
		return nil, errors.New("the host is out of reach")
	}
	self.does("read")
	body, err := programCanonicalJson(map[string]any{"title": p.Title, "body": p.Body, "head": p.Branch, "base": p.Target, "draft": true})
	if err != nil {
		return nil, err
	}
	view := &programPullView{ImportCurrent: true, ImportEntry: p.ImportEntry, ImportName: p.ImportName, Prefix: "ur/" + p.ImportName + "/", Target: "main", Base: p.Base,
		Program: p.Program, BranchGranted: true, PolicyAllowsGit: true, FastForward: self.hostHead == "", Head: self.hostHead, Pushed: self.hostHead == p.NewHead,
		Draft: ServiceCall{RepoId: p.Connection, Label: "work", Service: "git", Account: "person", Method: "POST", Host: "git.example", Path: "/" + p.Repository + "/pulls",
			Body: string(body), HasBody: true, Class: ServiceRuleSend, Feature: "pulls", Ruled: true}}
	if self.opened == p.NewHead {
		view.OpenPull, view.Sent = "7", true
	}
	return view, nil
}

// See programImportRepository.
func (self *testImportPullRepository) push(_ context.Context, p programPullProposal, _ programPullPermit) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.away || self.hostHead != "" || p.NewHead != self.held.Tip.String() {
		return errProgramPullParked
	}
	self.does("push")
	self.pushes += 1
	self.hostHead = p.NewHead
	self.away = self.loses == "branch"
	return nil
}

// The one request that opens the draft.
type testImportPullSend struct{ world *testImportPullWorld }

// Opens the draft once for its key; a repeat, or a host out of reach, may have sent it before.
func (self *testImportPullSend) Run(_ context.Context, key []byte) ([]byte, error) {
	world := self.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	if world.away || world.keys[string(key)] {
		return nil, errors.New("it may have been sent before")
	}
	world.keys[string(key)] = true
	world.does("draft")
	world.sends += 1
	world.opened = world.hostHead
	if world.loses == "answer" {
		world.away = true
		return nil, errors.New("the host's answer was lost")
	}
	return []byte(`{"status":201}`), nil
}

// One yes opens the draft, whatever became of this device's process between the card and the yes, and between the two
// things a delivery does. Nothing is done twice.
func TestProgramImportPullDelivers(t *testing.T) {
	for _, name := range []string{"at once", "ended before the yes", "approved while it was off", "host gone after the branch", "host's answer lost"} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestImportPullWorld(t)
			if said := world.push(); said != "" || len(world.cards()) != 1 || !world.waits() {
				t.Fatalf("the import's push put %d cards to its person and said %q", len(world.cards()), said)
			}
			card, head := world.cards()[0], world.tip().String()
			world.host(0, 0, "")
			switch name {
			case "at once":
				world.approves(card)
			case "ended before the yes":
				world.start()
				if err := world.pass(); err != nil || !world.waits() || len(world.cards()) != 1 {
					t.Fatalf("the card of the process before is not waited for: %v", err)
				}
				world.approves(world.cards()[0])
			case "approved while it was off":
				world.start()
				world.approves(card)
				world.host(0, 0, "")
				if err := world.pass(); err != nil {
					t.Fatal(err)
				}
			case "host gone after the branch", "host's answer lost":
				sends, opened := 0, ""
				world.loses = "branch"
				if name == "host's answer lost" {
					sends, opened, world.loses = 1, head, "answer"
				}
				world.approves(card)
				world.until("over", func() bool { return !world.waits() })
				world.host(1, sends, opened)
				if err := world.pass(); err == nil || world.waits() {
					t.Fatalf("it was taken up with its host still away: %v", err)
				}
				world.set(func() { world.loses, world.away = "", false })
				if err := world.pass(); err != nil {
					t.Fatal(err)
				}
			}
			world.until("delivered", func() bool {
				status, err := world.approvals.inbox.Status(card.ApprovalId())
				return err == nil && status.State == ApprovalStatusSpent && !world.waits()
			})
			world.host(1, 1, head)
			// it is over: no later pass takes it up, and the same head is not asked about again
			if err := world.pass(); err != nil || world.waits() {
				t.Errorf("a delivered pull request is taken up again: %v", err)
			}
			if said := world.push(); !strings.HasPrefix(said, "git fetch ") || len(world.cards()) != 1 {
				t.Errorf("a push that moved nothing asked again, and said %q", said)
			}
			world.host(1, 1, head)
		}()
	}
}

// A delivery proves its import by the person's record, which it reads from the store, so it looks once as it takes the
// approved work up and once right before each thing it does: the yes it spends, the push, the draft and the branch's row.
// Each look reads each log once, and none reads through another's. An import that moves under a delivery stops it at its
// next act.
func TestProgramImportPullLooksBeforeEachAct(t *testing.T) {
	whole := []string{"look", "read", "look", "read", "look", "push", "read", "look", "draft", "read", "look"}
	for name, each := range map[string]struct {
		moves  int
		pushes int
		sends  int
	}{
		"delivered":                     {pushes: 1, sends: 1},
		"moved before the yes is spent": {moves: 2},
		"moved before the push":         {moves: 4},
		"moved before the draft":        {moves: 7, pushes: 1},
	} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestImportPullWorld(t)
			if said := world.push(); said != "" || len(world.cards()) != 1 {
				t.Fatalf("the import's push put %d cards to its person and said %q", len(world.cards()), said)
			}
			card, head, did := world.cards()[0], "", whole
			if each.sends != 0 {
				head = world.tip().String()
			}
			world.set(func() {
				world.did, world.looks = nil, nil
				if each.moves != 0 {
					world.movesAfter = whole[:each.moves]
					// the look that finds it moved is the last thing asked
					did = whole[:each.moves+1]
				}
			})
			world.approves(card)
			world.until("over", func() bool { return !world.waits() })
			world.host(each.pushes, each.sends, head)
			world.set(func() {
				if !slices.Equal(world.did, did) {
					t.Errorf("the delivery asked for %v, not %v", world.did, did)
				}
				for i, once := range world.looks {
					if once == nil || slices.Contains(world.looks[:i], once) || !once.ended {
						t.Errorf("look %d does not read the person's record once and for itself", i+1)
					}
				}
			})
		}()
	}
}

// A look the import only moved under is taken again, and reads the record again.
func TestProgramImportLooksAgainWhereItMoved(t *testing.T) {
	world := newTestImportPullWorld(t)
	world.settings.ImportReadRetryWait = 0
	looks := []*recordSyncOnce{}
	if err := world.runtime().lookOnce(t.Context(), func(ctx context.Context) error {
		once := recordSyncOnceOf(ctx)
		for _, before := range looks {
			if before == once || !before.ended {
				t.Error("a second look reads through the first's")
			}
		}
		if looks = append(looks, once); len(looks) < 2 {
			return &programImportMovedError{}
		}
		return nil
	}); err != nil || len(looks) != 2 || slices.Contains(looks, nil) {
		t.Fatalf("%d looks, %v", len(looks), err)
	}
}

// A card opens nothing once its version of the import is gone, its person said no or its limit passed, and no pass brings
// it back.
func TestProgramImportPullOpensNothing(t *testing.T) {
	for _, name := range []string{"another version", "refused", "lapsed"} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestImportPullWorld(t)
			if said := world.push(); said != "" {
				t.Fatalf("the push said %q", said)
			}
			card := world.cards()[0]
			switch name {
			case "another version":
				world.set(func() { world.moved = ErrProgramImportChanged })
				world.approves(card)
				world.until("over", func() bool { return !world.waits() })
				if err := world.pass(); err == nil || world.waits() {
					t.Errorf("the card of a version that is gone is waited for: %v", err)
				}
				// nor is it looked at once the list of imports has another
				world.version = &ProgramVersion{Source: world.version.Source, EntryId: NewId(), Program: world.version.Program}
			case "refused":
				world.decides(card, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
				world.until("over", func() bool { return !world.waits() })
			case "lapsed":
				world.start()
				world.approvals.clock.advance(time.UnixMilli(card.Request.GetNotAfterMillis()).Sub(world.approvals.clock.Now()))
			}
			if err := world.pass(); err != nil || world.waits() {
				t.Errorf("it is waited for: %v", err)
			}
			world.host(0, 0, "")
		}()
	}
}

// Work the import pushes to the branch while its card waits is not on the card. A yes to the card opens nothing then, and
// the branch as it stands is put to the person, one card at a time.
func TestProgramImportPullOfNewerWork(t *testing.T) {
	world := newTestImportPullWorld(t)
	if said := world.push(); said != "" {
		t.Fatalf("the push said %q", said)
	}
	// a push that moves nothing leaves the card as it is
	if said := world.push(); !strings.HasPrefix(said, "git fetch ") {
		t.Errorf("a push that moved nothing said %q", said)
	}
	older := world.tip().String()
	world.commits("third")
	if said := world.push(); !strings.HasPrefix(said, "git fetch ") || len(world.cards()) != 1 {
		t.Fatalf("a push beside a waiting card said %q and left %d cards", said, len(world.cards()))
	}
	world.approves(world.cards()[0])
	world.until("asked about the newer work", func() bool { return len(world.cards()) == 2 })
	world.host(0, 0, "")
	card, head := world.cards()[0], world.tip().String()
	if asked := importPullAsked(card); asked == nil || asked.NewHead != head || head == older || len(asked.Commits) != 3 {
		t.Fatalf("the second card asks for %+v", asked)
	}
	world.until("waiting", func() bool { return world.waits() })
	world.approves(card)
	world.until("opened", func() bool { return !world.waits() })
	world.host(1, 1, head)
}

// A process that begins between a push beside a waiting card and the yes to that card knows of neither. The yes still
// opens nothing and puts the branch as it stands to the person, once, whether they gave it before the process began or
// after. What they answer to the newer card is the last word: the older yes asks them nothing more.
func TestProgramImportPullOfNewerWorkAfterARestart(t *testing.T) {
	for _, name := range []string{"ended before the yes", "approved while it was off", "refused", "newer refused", "pushed once more"} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestImportPullWorld(t)
			if said := world.push(); said != "" {
				t.Fatalf("the push said %q", said)
			}
			older := world.cards()[0]
			world.commits("third")
			if said := world.push(); !strings.HasPrefix(said, "git fetch ") {
				t.Fatalf("a push beside a waiting card said %q", said)
			}
			world.start()
			commits := 3
			if name == "approved while it was off" {
				world.approves(older)
			}
			if err := world.pass(); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "approved while it was off":
			case "refused":
				if !world.waits() {
					t.Fatal("the card of the process before is not waited for")
				}
				world.decides(older, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
				world.until("over", func() bool { return !world.waits() })
				if err := world.pass(); err != nil || world.waits() || len(world.cards()) != 1 {
					t.Errorf("a refused card left %d cards: %v", len(world.cards()), err)
				}
				world.host(0, 0, "")
				return
			case "pushed once more":
				world.commits("fourth")
				if said := world.push(); !strings.HasPrefix(said, "git fetch ") {
					t.Fatalf("a push beside the older card said %q", said)
				}
				commits = 4
				world.approves(older)
			default:
				if !world.waits() || len(world.cards()) != 1 {
					t.Fatalf("the card of the process before is not waited for beside %d cards", len(world.cards()))
				}
				world.approves(older)
			}
			world.until("asked about the newer work", func() bool { return len(world.cards()) == 2 && world.waits() })
			world.host(0, 0, "")
			card, head := world.cards()[0], world.tip().String()
			if asked := importPullAsked(card); asked == nil || asked.NewHead != head || len(asked.Commits) != commits {
				t.Fatalf("the second card asks for %+v", asked)
			}
			pushes := 1
			if name == "newer refused" {
				world.decides(card, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
				head, pushes = "", 0
			} else {
				world.approves(card)
			}
			world.until("over", func() bool { return !world.waits() })
			world.host(pushes, pushes, head)
			if err := world.pass(); err != nil || world.waits() || len(world.cards()) != 2 {
				t.Errorf("a later pass left %d cards: %v", len(world.cards()), err)
			}
			world.host(pushes, pushes, head)
		}()
	}
}

// The pause between two tries at a request doubles up to its longest, and a request that is over is forgotten.
func TestProgramImportPullTries(t *testing.T) {
	registry, settings := &programImportLiveRegistry{}, &ProgramImportKeeperSettings{CheckInterval: time.Minute, PullRetryMaxWait: 5 * time.Minute}
	approvalId, now := NewId(), time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	tries := []int{}
	for minute := range 20 {
		if registry.tryPull(approvalId, now.Add(time.Duration(minute)*time.Minute), settings) {
			tries = append(tries, minute)
		}
	}
	if !slices.Equal(tries, []int{0, 1, 3, 7, 12, 17}) {
		t.Errorf("tried at minutes %v", tries)
	}
	registry.keepPullTries([]Id{approvalId})
	if registry.tryPull(approvalId, now, settings) {
		t.Error("an open request's pause was forgotten")
	}
	registry.keepPullTries(nil)
	if !registry.tryPull(approvalId, now, settings) {
		t.Error("a request that is over still pauses")
	}
}
