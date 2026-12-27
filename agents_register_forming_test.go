//go:build !ios_extension && !sidecar_http

package sidecar

// A program's registration while its member's agents repo is being made.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/urnetwork/sidecar/protocol"
)

// The member's agents repo while its group forms, which no one can read yet.
type testAgentsFormingRepo struct {
	AgentsRepoAccess
	forming *atomic.Bool
}

// Unreadable while the group forms.
func (self *testAgentsFormingRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.forming.Load() {
		return nil, fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, errGkmGroupUnformed)
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// Two programs of a member with no agent yet come due at one moment. The first to register makes the member's agents
// repo, which the state names before its group forms, and the second waits for that and registers beside it: on the same
// device until the repo stands, on another for as long as its settings say, where the repo may never get a group.
func TestRegisterWaitsForAnAgentsRepoInTheMaking(t *testing.T) {
	for _, c := range []struct {
		name       string
		sameDevice bool
		never      bool
	}{{name: "this device's", sameDevice: true}, {name: "another device's"}, {name: "one that never forms", never: true}} {
		func() {
			defer nameTestCase(t, c.name)()
			synctest.Test(t, func(t *testing.T) {
				world := newTestAgentCardsWorld(t)
				world.timers = newHarnessTestClock()
				forming := &atomic.Bool{}
				formed := make(chan struct{})
				client := func(sidecarId Id) *AgentsClient {
					client := world.client(sidecarId)
					repo, create := client.args.Repo, client.args.CreateRepo
					client.args.Repo = func(repoId Id) AgentsRepoAccess {
						return &testAgentsFormingRepo{AgentsRepoAccess: repo(repoId), forming: forming}
					}
					client.args.CreateRepo = func(ctx context.Context, args *EvsCreateRepoArgs) (Id, error) {
						if args.Kind != protocol.RepoKind_REPO_KIND_AGENTS {
							return create(ctx, args)
						}
						forming.Store(true)
						repoId, err := create(ctx, args)
						<-formed
						forming.Store(false)
						return repoId, err
					}
					return client
				}
				type result struct {
					registration *AgentRegistration
					err          error
				}
				register := func(client *AgentsClient, name string) chan *result {
					results := make(chan *result, 1)
					go func() {
						registration, err := client.Register(t.Context(), &AgentRegisterArgs{Name: name, Program: NewId(), Scheduled: true, Harness: "native", Model: "example"})
						results <- &result{registration: registration, err: err}
					}()
					synctest.Wait()
					return results
				}
				first := client(world.laptop)
				second := first
				if !c.sameDevice {
					second = client(world.phone)
				}
				digest := register(first, "digest")
				mailer := register(second, "mailer")
				select {
				case ended := <-mailer:
					t.Fatalf("the second registration did not wait for the repo: %v", ended.err)
				default:
				}
				if c.never {
					for range second.settings.AgentsRepoWaitCount {
						world.timers.Advance(second.settings.AgentsRepoWait)
						synctest.Wait()
					}
					if ended := <-mailer; !errors.Is(ended.err, errGkmGroupUnformed) {
						t.Fatalf("a registration in a repo that never forms ended with %v", ended.err)
					}
				}
				close(formed)
				synctest.Wait()
				if c.sameDevice {
					// it waits for the first registration itself, and goes on as the repo forms, with no wait of its own
					select {
					case ended := <-mailer:
						mailer <- ended
					default:
						t.Fatal("the second registration waits on after the first one's repo formed")
					}
				}
				world.timers.Advance(second.settings.AgentsRepoWait)
				synctest.Wait()
				if ended := <-digest; ended.err != nil {
					t.Fatal(ended.err)
				}
				if c.never {
					return
				}
				ended := <-mailer
				if ended.err != nil {
					t.Fatal(ended.err)
				}
				agentsRepoCount := 0
				for _, kind := range world.created {
					if kind == protocol.RepoKind_REPO_KIND_AGENTS {
						agentsRepoCount += 1
					}
				}
				if agentsRepoCount != 1 || ended.registration.AgentsRepoId != world.agentsRepos[world.member] || ended.registration.Name != "mailer" {
					t.Fatalf("%d agents repos made, and the second registration is %+v", agentsRepoCount, ended.registration)
				}
			})
		}()
	}
}
