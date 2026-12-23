//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"
)

// A person's look at their settings asks evs once and then nothing, with no settings yet as with some, until another of
// their devices changes them: the change is read as it is hinted, by a repeated look, so the next one asks nothing for it
// either. A read that is no look asks each time, as does a look once this device has pushed past what it holds.
func TestEvsLookAsksOnlyForWhatMoved(t *testing.T) {
	world := newEvsTestWorld(t)
	test := newEvsSubscribeTest(t, world, newEvsTestLeases(world), newEvsTestStore(t))
	// the hourly resync half an hour on, out of this test's way
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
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

	// the first look leases the repo, on a goroutine of its own
	defaultModel(look)
	for {
		_, roundDone := test.client.subscriber.roundCount.Get()
		if test.client.subscriber.followsWhole(world.repoId, world.refId) {
			break
		}
		select {
		case <-roundDone:
		case <-ctx.Done():
			t.Fatal("a look at the repo leased nothing")
		}
	}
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

// A change repeats the last look of each surface: a look for support's settings, which reads the same file as the
// picker does, leaves the picker's to be repeated, whose next look would else ask evs.
func TestEvsLookRepeatsEachSurface(t *testing.T) {
	looks := newEvsLooks(nil)
	defer looks.end()
	repeated := make(chan string, 8)
	take := func(ctx context.Context) {
		look, _ := ctx.Value(evsLookKey{}).(*evsLook)
		looks.stateLock.Lock()
		defer looks.stateLock.Unlock()
		looks.surfaceLooks[look.surface] = look
	}
	take(withEvsLook(t.Context(), func(context.Context) { repeated <- "an older pick" }))
	take(withEvsLook(t.Context(), func(context.Context) { repeated <- "picker" }))
	take(withEvsSurfaceLook(t.Context(), "support", func(context.Context) { repeated <- "support" }))
	looks.moved()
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
