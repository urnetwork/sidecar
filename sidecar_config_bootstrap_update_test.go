//go:build !ios_extension && !sidecar_http && !js

// A first set-up begun by one release and finished by the next, which implements one authorization feature more: the
// kept push seals a head without it, so base 1 is compiled from that head, or every device stops at "the head compiles
// to other rows" and the network's storage is lost. It holds for a base 1 that never reached api and for one api took,
// for a draft that keeps the head's settings and for one from before it did, for any feature a later release adds, and
// for a head that the next release signed again before the older base 1 landed after all.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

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

// A publisher whose base is still on its way when the bootstrap gives up on it.
type testBootstrapSlowPublisher struct {
	base *sidecar.ConfigBasePublish
}

func (self *testBootstrapSlowPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	self.base = base
	return nil, errors.New("the base is on its way")
}

// A device's first set-up, run by run on the draft it keeps.
type testFirstSetUp struct {
	world   *testWriterWorld
	seams   *testBootstrapSeams
	secrets testFirstDraftSecrets
	team    bool
	// the pushes the runs sealed, each once and with the head in it, which evs serves whatever a later run holds beside it
	sealed []*sidecar.ConfigHeadPush
}

// The world's ref signs a push with no time, group or generation: push with the whole statement a device signs, which a
// draft reads its age from.
func (self *testFirstSetUp) whole(push *sidecar.ConfigHeadPush, genesis *sidecar.ConfigState) (*sidecar.ConfigHeadPush, error) {
	signed, statement := &bridge.Signed{}, &protocol.EvsPush{}
	if err := proto.Unmarshal(push.SignedPush, signed); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(signed.GetBody(), statement); err != nil {
		return nil, err
	}
	statement.ClientId = testWriterId("client").Bytes()
	statement.GroupId = testWriterId("config group").Bytes()
	statement.GenerationCommitment = make([]byte, 32)
	statement.Generation, statement.PathEpoch = 1, 1
	statement.Auth = genesis.Pin()
	statement.RefKind, statement.RefMode = uint32(protocol.EvsRefKind_EVS_REF_SHARED), uint32(protocol.EvsRefMode_EVS_REF_FILE)
	statement.TimeMs = self.world.clock.Now().UnixMilli()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		return nil, err
	}
	if signed, err = self.world.owner.sign()("evs-push", bridge.SignedType_SIGNED_EVS_PUSH, body); err != nil {
		return nil, err
	}
	signedPush, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	pushId, err := sidecar.IdFromBytes(statement.GetPushId())
	if err != nil {
		return nil, err
	}
	baseChain := [sha256.Size]byte(statement.GetBaseChain())
	return &sidecar.ConfigHeadPush{Head: push.Head, Version: push.Version, SignedPush: signedPush,
		Chain: sidecar.EvsChainNext(baseChain, pushId, sidecar.EvsStatementSha256(signedPush))}, nil
}

func (self *testFirstSetUp) run(publisher sidecar.ConfigBasePublisher) (*sidecar.ConfigBootstrapResult, error) {
	args := self.seams.args(self.world.owner, publisher)
	prepare, commit := args.First.Prepare, args.First.Commit
	args.First.Prepare = func(ctx context.Context, key *sidecar.EvsRepoKey, genesis *sidecar.ConfigState, head *sidecar.ConfigHead) (*sidecar.ConfigHeadPush, error) {
		push, err := prepare(ctx, key, genesis, head)
		if err != nil {
			return nil, err
		}
		if push, err = self.whole(push, genesis); err != nil {
			return nil, err
		}
		self.sealed = append(self.sealed, push)
		return push, nil
	}
	args.First.Commit = func(ctx context.Context, push *sidecar.ConfigHeadPush) error {
		index := slices.IndexFunc(self.sealed, func(sealed *sidecar.ConfigHeadPush) bool {
			return bytes.Equal(push.SignedPush, sealed.SignedPush)
		})
		if index < 0 {
			return errors.New("a push that no run sealed")
		}
		return commit(ctx, self.sealed[index])
	}
	return sidecar.BootstrapOnFirstConfigDraftForTest(self.world.ctx, args, self.secrets, self.team)
}

// Ends the set-up that result finished: features are on at this device and at any other, which reads base 1 over the head
// evs serves.
func (self *testFirstSetUp) stands(t *testing.T, result *sidecar.ConfigBootstrapResult, features sidecar.AuthFeature) {
	t.Helper()
	if on := result.State.AuthFeatures(); on != features {
		t.Errorf("this device holds %s on, the sealed head turns on %s", on, features)
	}
	self.world.genesis = result
	client := self.world.client()
	if err := client.CatchUp(self.world.ctx); err != nil || client.Pin().GetVersion() != 1 {
		t.Fatalf("a reader stops at base 1: %v", err)
	}
	if on := client.State().AuthFeatures(); on != features {
		t.Errorf("a reader holds %s on, the sealed head turns on %s", on, features)
	}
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
					if len(setUp.sealed) != 1 || !bytes.Equal(result.Push.SignedPush, setUp.sealed[0].SignedPush) {
						t.Errorf("%d pushes sealed: the update sealed another", len(setUp.sealed))
					}
					setUp.stands(t, result, features)
				})
			})
		}
	}
}

// The app is updated and opened again after the first push grew too old, so the update signs the same head again. Then
// the older base 1 lands after all, or it never does: either way the head is the one the older release sealed.
func TestFirstSetUpSignedAgainAfterAnUpdateKeepsItsHead(t *testing.T) {
	for index := range 8 {
		olderLands, keepsSettings, team := index&1 != 0, index&2 != 0, index&4 != 0
		t.Run(fmt.Sprintf("the older base lands %t/draft keeps settings %t/team %t", olderLands, keepsSettings, team), func(t *testing.T) {
			world := newTestAclWriterWorld(t)
			setUp := &testFirstSetUp{world: world, seams: &testBootstrapSeams{t: t, world: world}, secrets: testFirstDraftSecrets{}, team: team}
			slow := &testBootstrapSlowPublisher{}
			var features sidecar.AuthFeature
			sidecar.WithoutAuthFeatureForTest(sidecar.AuthFeatureMailRules, func() {
				features = sidecar.AuthFeaturesImplemented() &^ sidecar.AuthFeatureImplicitTagOwners
				if _, err := setUp.run(slow); err == nil {
					t.Fatal("a set-up whose base 1 is on its way ended")
				}
			})
			if !keepsSettings {
				setUp.secrets.dropSettings(t)
			}

			// the update signs the head again and is cut short too
			world.clock.Advance(6 * time.Minute)
			if _, err := setUp.run(testBootstrapLostPublisher{}); err == nil {
				t.Fatal("a second set-up whose base 1 never reached api ended")
			}
			if len(setUp.sealed) != 2 || bytes.Equal(setUp.sealed[0].SignedPush, setUp.sealed[1].SignedPush) {
				t.Fatalf("%d pushes sealed after six minutes", len(setUp.sealed))
			}
			want := setUp.sealed[1]
			if olderLands {
				if _, err := world.publisher().PublishConfigBase(world.ctx, slow.base); err != nil {
					t.Fatalf("the older base: %v", err)
				}
				want = setUp.sealed[0]
			}
			result, err := setUp.run(world.publisher())
			if err != nil || !result.Won {
				t.Fatalf("the third run: %v", err)
			}
			if len(setUp.sealed) != 2 || !bytes.Equal(result.Push.SignedPush, want.SignedPush) {
				t.Errorf("%d pushes sealed, and the network stands on another than the log names", len(setUp.sealed))
			}
			setUp.stands(t, result, features)
		})
	}
}
