//go:build !ios_extension && !sidecar_http && !js

// A first set-up begun by one release and finished by the next, which implements one authorization feature more: the
// kept push seals a head without it, so base 1 is compiled from that head, or every device stops at "the head compiles
// to other rows" and the network's storage is lost. It holds for a base 1 that never reached api and for one api took,
// for a draft that keeps the head's settings and for one from before it did, and for any feature a later release adds.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A writer world on the real acl compile, as a device runs it.
func newTestAclWriterWorld(t *testing.T) *testWriterWorld {
	t.Helper()
	world := newTestWriterWorld(t)
	t.Cleanup(sidecar.RegisterConfigAclCompiler(func(head *sidecar.ConfigHead, rows *sidecar.ConfigCompileRows) (*protocol.AclRows, error) {
		input, err := sidecar.NewAclCompileInput(head, rows)
		if err != nil {
			return nil, err
		}
		return sidecar.CompileAcl(input)
	}))
	return world
}

// A device's secrets in memory.
type testFirstDraftSecrets map[string][]byte

func (self testFirstDraftSecrets) Get(name string) ([]byte, error) {
	value, found := self[name]
	if !found {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return bytes.Clone(value), nil
}

func (self testFirstDraftSecrets) Put(name string, value []byte) error {
	self[name] = bytes.Clone(value)
	return nil
}

func (self testFirstDraftSecrets) Delete(name string) error {
	delete(self, name)
	return nil
}

func (self testFirstDraftSecrets) List(prefix string) ([]string, error) {
	names := []string{}
	for name := range self {
		if len(prefix) <= len(name) && name[:len(prefix)] == prefix {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// Takes the head's settings out of the draft, as a build from before it kept them wrote it.
func (self testFirstDraftSecrets) dropSettings(t *testing.T) {
	t.Helper()
	for name, record := range self {
		draft := map[string]json.RawMessage{}
		if err := json.Unmarshal(record, &draft); err != nil {
			t.Fatal(err)
		}
		delete(draft, "ServiceSettings")
		record, err := json.Marshal(draft)
		if err != nil {
			t.Fatal(err)
		}
		self[name] = record
	}
}

// A publisher whose every answer is lost, api having taken the base.
type testBootstrapDeafPublisher struct {
	sidecar.ConfigBasePublisher
}

func (self testBootstrapDeafPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	if _, err := self.ConfigBasePublisher.PublishConfigBase(ctx, base); err != nil {
		return nil, err
	}
	return nil, errors.New("api's answer was lost")
}

// A device's first set-up, run by run on the draft it keeps.
type testFirstSetUp struct {
	world   *testWriterWorld
	seams   *testBootstrapSeams
	secrets testFirstDraftSecrets
	team    bool
	// the push the first run sealed, with the head in it, which evs serves whatever a later run holds beside it
	sealed *sidecar.ConfigHeadPush
}

func (self *testFirstSetUp) run(publisher sidecar.ConfigBasePublisher) (*sidecar.ConfigBootstrapResult, error) {
	args := self.seams.args(self.world.owner, publisher)
	prepare, commit := args.First.Prepare, args.First.Commit
	args.First.Prepare = func(ctx context.Context, key *sidecar.EvsRepoKey, genesis *sidecar.ConfigState, head *sidecar.ConfigHead) (*sidecar.ConfigHeadPush, error) {
		push, err := prepare(ctx, key, genesis, head)
		self.sealed = push
		return push, err
	}
	args.First.Commit = func(ctx context.Context, push *sidecar.ConfigHeadPush) error {
		if !bytes.Equal(push.SignedPush, self.sealed.SignedPush) {
			return errors.New("another push than the first run sealed")
		}
		return commit(ctx, self.sealed)
	}
	return sidecar.BootstrapOnFirstConfigDraftForTest(self.world.ctx, args, self.secrets, self.team)
}

func TestFirstSetUpGoesOnAfterAnUpdate(t *testing.T) {
	asBuilt := func(run func()) { run() }
	for _, update := range []struct {
		name          string
		before, after func(run func())
	}{
		{"mail_rules", func(run func()) { sidecar.WithoutAuthFeatureForTest(sidecar.AuthFeatureMailRules, run) }, asBuilt},
		{"a later release's feature", asBuilt, sidecar.WithLaterAuthFeatureForTest},
		{"the first feature", sidecar.WithoutAuthFeaturesForTest, asBuilt},
	} {
		for index := range 8 {
			landed, keepsSettings, team := index&1 != 0, index&2 != 0, index&4 != 0
			t.Run(fmt.Sprintf("%s/base 1 landed %t/draft keeps settings %t/team %t", update.name, landed, keepsSettings, team), func(t *testing.T) {
				world := newTestAclWriterWorld(t)
				setUp := &testFirstSetUp{world: world, seams: &testBootstrapSeams{t: t, world: world}, secrets: testFirstDraftSecrets{}, team: team}
				cut := sidecar.ConfigBasePublisher(testBootstrapLostPublisher{})
				if landed {
					cut = testBootstrapDeafPublisher{world.publisher()}
				}
				var features sidecar.AuthFeature
				update.before(func() {
					features = sidecar.AuthFeaturesImplemented() &^ sidecar.AuthFeatureImplicitTagOwners
					if _, err := setUp.run(cut); err == nil {
						t.Fatal("a set-up whose base 1 got no answer ended")
					}
				})
				if tip, err := world.api.Tip(world.ctx, world.networkId); err != nil || (tip.GetVersion() == 1) != landed {
					t.Fatalf("api stands at %v: %v", tip, err)
				}
				if !keepsSettings {
					setUp.secrets.dropSettings(t)
				}
				sealed := setUp.sealed

				update.after(func() {
					if sidecar.AuthFeaturesImplemented()&^sidecar.AuthFeatureImplicitTagOwners == features {
						t.Fatal("the update adds no feature")
					}
					// a run that is cut short again keeps what the next one needs
					if _, err := setUp.run(cut); err == nil {
						t.Fatal("a second set-up whose base 1 got no answer ended")
					}
					result, err := setUp.run(world.publisher())
					if err != nil || !result.Won {
						t.Fatalf("after the update: %v", err)
					}
					if setUp.sealed != sealed || !bytes.Equal(result.Push.SignedPush, sealed.SignedPush) {
						t.Error("the update sealed another push")
					}
					if on := result.State.AuthFeatures(); on != features {
						t.Errorf("this device holds %s on, the sealed head turns on %s", on, features)
					}
					// any device reads base 1 over the head evs serves
					world.genesis = result
					client := world.client()
					if err := client.CatchUp(world.ctx); err != nil || client.Pin().GetVersion() != 1 {
						t.Fatalf("a reader stops at base 1: %v", err)
					}
					if on := client.State().AuthFeatures(); on != features {
						t.Errorf("a reader holds %s on, the sealed head turns on %s", on, features)
					}
				})
			})
		}
	}
}
