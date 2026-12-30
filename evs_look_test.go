//go:build !ios_extension && !sidecar_http

package sidecar

// A person's looks at their settings and agents, which ask evs only for what moved (evs_look.go).

import (
	"context"
	"errors"
	"io"
	"path"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A person's look at their settings asks evs once and then nothing, with no settings yet as with some, until another of
// their devices changes them: the change is read as it is hinted, by a repeated look, so the next one asks nothing for it
// either. A read that is no look asks each time, as does a look once this device has pushed past what it holds.
func TestEvsLookAsksOnlyForWhatMoved(t *testing.T) {
	world := newEvsTestWorld(t)
	test := newEvsSubscribeTest(t, world, newEvsTestLeases(world), newEvsTestStore(t))
	// the hourly resync half an hour on, out of this test's way: the rounds' wait for it stands, and a hint wakes them. A
	// wait that ended at once would have the rounds run on and on, and where one thread runs all of it, nothing else
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	test.client.clock = &evsSubscribeLoopClock{evsTestClock: test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := test.client.StartSubscriptions(); err != nil {
		t.Fatal(err)
	}
	defer test.client.Close()

	device, member := evsTestId("subscriber"), testConfigId("look member")
	repo := test.client.Repo(world.repoId)
	store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self: func() (Id, error) { return device, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) {
			return &testMemberConfigAuthority{
				members:   map[Id]Id{device: member, world.signer.sidecarId: member},
				consented: map[Id]bool{device: true, world.signer.sidecarId: true},
				vaults:    map[Id]Id{member: world.repoId},
			}, nil
		},
		Vault: func(Id) MemberHarnessConfigVault { return repo },
	})
	if err != nil {
		t.Fatal(err)
	}
	defaultModel := func(ctx context.Context) string {
		read, err := store.Read(ctx)
		if err != nil {
			t.Errorf("read the settings: %v", err)
			return ""
		}
		value, _ := read.Key("models", "default")
		return string(value)
	}
	repeated := make(chan string, 8)
	look := withEvsLook(ctx, func(ctx context.Context) { repeated <- defaultModel(ctx) })
	// Looks until the answers are held, then again: how often that asked.
	held := func(want string) int {
		t.Helper()
		for range 2 {
			if got := defaultModel(look); got != want {
				t.Fatalf("a look shows %q, want %q", got, want)
			}
		}
		before := world.readCount()
		for range 5 {
			if got := defaultModel(look); got != want {
				t.Fatalf("a look shows %q, want %q", got, want)
			}
		}
		return world.readCount() - before
	}

	defaultModel(look)
	testEvsLookFollows(ctx, t, world, test)
	if asked := held(""); asked != 0 {
		t.Errorf("five looks at settings that do not stand yet asked evs %d times", asked)
	}

	for sequence, model := range []string{`"first"`, `"second"`} {
		world.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"default":` + model + `}}`)})
		world.hint(test, uint64(100+sequence))
		select {
		case got := <-repeated:
			if got != model {
				t.Errorf("the look repeated at the change shows %q, want %q", got, model)
			}
		case <-ctx.Done():
			t.Fatalf("the change to %s repeated no look", model)
		}
		if asked := held(model); asked != 0 {
			t.Errorf("five looks at %s asked evs %d times", model, asked)
		}
	}

	files := evsLooked[evsHeadReader](look, repo)
	for range 2 {
		if _, err := files.ReadHead(look, &EvsReadArgs{Path: "harness/none.json"}, io.Discard); !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("a file that is not there: %v", err)
		}
	}
	before := world.readCount()
	if _, err := files.ReadHead(look, &EvsReadArgs{Path: "harness/none.json"}, io.Discard); !errors.Is(err, ErrEvsPathAbsent) || world.readCount() != before {
		t.Errorf("a look at a file that is not there asked evs %d times: %v", world.readCount()-before, err)
	}

	if defaultModel(ctx); world.readCount() == before {
		t.Error("a read that is no look did not ask evs")
	}
	held(`"second"`)
	version, _ := world.head()
	test.client.epochs.noteCommitted(world.repoId, world.refId, version+1)
	before = world.readCount()
	if defaultModel(look); world.readCount() == before {
		t.Error("a look after this device's own push did not ask evs")
	}
}

// Waits for the lease that the first look at the world's repo takes, on a goroutine of its own.
func testEvsLookFollows(ctx context.Context, t *testing.T, world *evsTestWorld, test *evsTestClient) {
	t.Helper()
	for {
		_, roundDone := test.client.subscriber.roundCount.Get()
		if test.client.subscriber.followsWhole(world.repoId, world.refId) {
			return
		}
		select {
		case <-roundDone:
		case <-ctx.Done():
			t.Fatal("a look at the repo leased nothing")
		}
	}
}

// A person's view of the programs reads every agent's card, status and summary. While nothing moves in the agents repo a
// view asks evs for none of them again; a status another device pushes is read by the next view, and no change reads for
// a view nobody has opened. A read for a call asks each time, and so does a view past what the client may hold.
func TestEvsLookAtAgentsAsksOnlyForWhatMoved(t *testing.T) {
	world := newEvsTestWorld(t)
	test := newEvsSubscribeTest(t, world, newEvsTestLeases(world), newEvsTestStore(t))
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	test.client.clock = &evsSubscribeLoopClock{evsTestClock: test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := test.client.StartSubscriptions(); err != nil {
		t.Fatal(err)
	}
	defer test.client.Close()

	device, member, driver := evsTestId("subscriber"), testConfigId("look member"), world.signer.sidecarId
	network := &testAgentCardsWorld{members: map[Id]Id{device: member, driver: member}, consented: map[Id]bool{device: true, driver: true},
		agentsRepos: map[Id]Id{member: world.repoId}, featureOn: true}
	at := time.Now()
	client, err := NewAgentsClient(&AgentsClientArgs{
		Self:      func() (Id, error) { return device, nil },
		Authority: func() (AgentsAuthority, error) { return &testAgentsAuthority{world: network}, nil },
		Repo:      func(repoId Id) AgentsRepoAccess { return test.client.Repo(repoId) },
	})
	if err != nil {
		t.Fatal(err)
	}
	status := func(name AgentName, activity string) *evsTestChange {
		data, err := EncodeAgentStatus(&AgentStatus{State: AgentStateWorking, Activity: activity, Task: "the limiter", Updated: at, RunId: testConfigId("run")}, DefaultSkillSettings())
		if err != nil {
			t.Fatal(err)
		}
		return &evsTestChange{path: agentStatusPath(name), content: data}
	}
	// a commit whose sealed provenance opens, which a card's read asks for
	push := func(changes ...*evsTestChange) {
		t.Helper()
		sealed, err := EvsSealMetadata(evsTestKeys(t, world.repoId, world.generation).manifest, &protocol.EvsSealedMetadata{Provenance: &protocol.EvsProvenance{}})
		if err != nil {
			t.Fatal(err)
		}
		world.stateLock.Lock()
		world.nextMetadata = sealed
		world.stateLock.Unlock()
		world.push(changes...)
	}
	names := []AgentName{"docs", "fix"}
	fileNames := []string{}
	for _, name := range names {
		fileNames = append(fileNames, path.Base(AgentCardPath(name)))
	}
	push(&evsTestChange{path: "", children: []string{agentCardDirectory, path.Dir(agentStatusPath(names[0]))}},
		&evsTestChange{path: agentCardDirectory, children: fileNames}, &evsTestChange{path: path.Dir(agentStatusPath(names[0])), children: fileNames})
	for _, name := range names {
		data, err := EncodeAgentCard(&AgentCard{
			Name: name, AgentId: testConfigId(string(name)), SidecarId: driver, Harness: "ur-harness 1.0", Model: "local-gemma", Started: at,
		}, DefaultSkillSettings())
		if err != nil {
			t.Fatal(err)
		}
		push(&evsTestChange{path: AgentCardPath(name), content: data})
		push(status(name, "tests"))
	}
	moved := make(chan struct{}, 8)
	test.client.AddRepoChangeListener(&world.repoId, func(*EvsRepoChange) { moved <- struct{}{} })

	look := withEvsSurfaceLook(ctx, "programs", nil)
	// What the agents do, and how many reads the view of it asked evs for.
	view := func(ctx context.Context) ([]string, int) {
		t.Helper()
		before := world.readCount()
		read, err := client.ReadAgents(ctx, &AgentsReadArgs{IncludeRetired: true})
		if err != nil {
			t.Fatal(err)
		}
		activities := []string{}
		for _, agent := range read.Agents {
			if agent.Status == nil || agent.Status.Status == nil {
				t.Fatalf("the view shows no status of %s", agent.Card.Name)
			}
			activities = append(activities, agent.Status.Status.Activity)
		}
		return activities, world.readCount() - before
	}
	want := []string{"tests", "tests"}
	shows := func(ctx context.Context, asks bool) {
		t.Helper()
		if got, asked := view(ctx); !slices.Equal(got, want) || (0 < asked) != asks {
			t.Fatalf("the view shows %q for %d reads, want %q, reads %t", got, asked, want, asks)
		}
	}

	shows(look, true)
	testEvsLookFollows(ctx, t, world, test)
	view(look)
	for range 5 {
		shows(look, false)
	}
	shows(ctx, true)

	push(status("fix", "the last file"))
	world.hint(test, 100)
	select {
	case <-moved:
	case <-ctx.Done():
		t.Fatal("the pushed status raised no change")
	}
	want = []string{"tests", "the last file"}
	shows(look, true)
	shows(look, false)

	looks := test.client.looks
	func() {
		looks.stateLock.Lock()
		defer looks.stateLock.Unlock()
		if looks.repeating || len(looks.surfaceLooks) != 0 || looks.heldByteCount <= 0 || test.client.settings.LookHeldByteCount < looks.heldByteCount {
			t.Errorf("the views hold %d bytes and %d looks to repeat", looks.heldByteCount, len(looks.surfaceLooks))
		}
		clear(looks.repoIdLooks[world.repoId].questionAnswers)
		looks.heldByteCount = test.client.settings.LookHeldByteCount
	}()
	shows(look, true)
	shows(look, true)
}

// A change repeats the last look of each surface: a look for support's settings, which reads the same file as the
// picker does, leaves the picker's to be repeated, whose next look would else ask evs.
func TestEvsLookRepeatsEachSurface(t *testing.T) {
	looks := newEvsLooks(nil)
	defer looks.end()
	repeated := make(chan string, 8)
	repo, other := &evsRepoLooks{surfaces: map[string]bool{}}, &evsRepoLooks{surfaces: map[string]bool{}}
	take := func(ctx context.Context) {
		look, _ := ctx.Value(evsLookKey{}).(*evsLook)
		looks.stateLock.Lock()
		defer looks.stateLock.Unlock()
		looks.surfaceLooks[look.surface] = look
		repo.surfaces[look.surface] = true
	}
	take(withEvsLook(t.Context(), func(context.Context) { repeated <- "an older pick" }))
	take(withEvsLook(t.Context(), func(context.Context) { repeated <- "picker" }))
	take(withEvsSurfaceLook(t.Context(), "support", func(context.Context) { repeated <- "support" }))
	// a repo that neither read repeats neither
	looks.moved(other)
	looks.stateLock.Lock()
	if looks.repeating {
		t.Error("a change of another repo repeated a look")
	}
	looks.stateLock.Unlock()
	looks.moved(repo)
	got := []string{}
	for range 2 {
		select {
		case surface := <-repeated:
			got = append(got, surface)
		case <-time.After(20 * time.Second):
			t.Fatalf("the change repeated %q alone", got)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"picker", "support"}) {
		t.Fatalf("the change repeated %q", got)
	}
}
