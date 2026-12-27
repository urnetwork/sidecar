//go:build !sidecar_http && !js

// A config writer folds a base where the network's mail waits for its tag:mail indexers' rules (configMailIndexersWait):
// the real writer and compile against the in-process ref and sequencer, synthetic authority only.

package sidecar_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// tag:mail stands in the head before the network has any mail. The first head saved once a mailbox stands folds past
// it, so the base's rules name the mail indexers, whom api and every reader then know; the saves after it keep that
// fold, a second mailbox included, since the rules stand; and a network that names no tag:mail keeps its fold past a
// mailbox, as any head's save does.
func TestAWriterFoldsForTheMailIndexersOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		tag  string
		fold bool
	}{
		{name: "a network with tag:mail", tag: "mail", fold: true},
		{name: "a network without", tag: "build"},
	} {
		world := newTestWriterWorld(t)
		restore := sidecar.RegisterConfigAclCompiler(func(head *sidecar.ConfigHead, rows *sidecar.ConfigCompileRows) (*protocol.AclRows, error) {
			input, err := sidecar.NewAclCompileInput(head, rows)
			if err != nil {
				return nil, err
			}
			return sidecar.CompileAcl(input)
		})
		t.Cleanup(restore)
		world.started()
		client := world.client()
		world.caughtUp(client)
		writer := world.writer(world.owner, client, nil, 0, nil)

		tagId := testWriterId("tag " + c.tag)
		atoms := []*protocol.ConfigAtomName{{Name: c.tag, AtomId: tagId.Bytes()}}
		// saves the head with one more tag beside c.tag, and answers the state its base gives
		save := func(added string) *sidecar.ConfigState {
			t.Helper()
			atoms = append(atoms, &protocol.ConfigAtomName{Name: added, AtomId: testWriterId("tag " + added).Bytes()})
			slices.SortFunc(atoms, func(a *protocol.ConfigAtomName, b *protocol.ConfigAtomName) int {
				return bytes.Compare([]byte(a.Name), []byte(b.Name))
			})
			tags, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ConfigAtomTable{Atoms: atoms})
			if err != nil {
				t.Fatal(err)
			}
			world.clock.Advance(time.Second)
			if _, err := writer.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
				return head.WithFile(sidecar.ConfigHeadTagsPath, tags)
			}); err != nil {
				t.Fatalf("%s, saving tag:%s: %v", c.name, added, err)
			}
			return world.caughtUp(client)
		}
		mailbox := func(label string) uint64 {
			t.Helper()
			pin, err := world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
				Header: world.header(), RepoId: testWriterId(label).Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
			}))
			if err != nil {
				t.Fatal(err)
			}
			world.caughtUp(client)
			return pin.GetVersion()
		}
		named := func(state *sidecar.ConfigState) bool {
			t.Helper()
			acl, err := state.Acl()
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(acl.Rows().GetRules(), func(rule *protocol.AclRule) bool {
				return slices.ContainsFunc(rule.GetSrcAtoms(), func(atom []byte) bool { return bytes.Equal(atom, tagId.Bytes()) })
			})
		}

		before := save("one")
		if named(before) {
			t.Fatalf("%s: a rule names tag:%s before any mail repo stands", c.name, c.tag)
		}
		foldedThrough := before.Base().GetFoldedThrough()
		if pin, err := writer.FoldForMailIndexers(world.ctx); pin != nil || err != nil {
			t.Errorf("%s: a base folded for mail indexers before any mail repo stands: %v, %v", c.name, pin, err)
		}
		first := mailbox("first mailbox")
		after := save("two")
		if c.fold && (after.Base().GetFoldedThrough() < first || !named(after)) {
			t.Errorf("%s: the mailbox at %d, a base folding through %d, its indexers named %t", c.name, first, after.Base().GetFoldedThrough(), named(after))
		}
		if !c.fold && after.Base().GetFoldedThrough() != foldedThrough {
			t.Errorf("%s: folded through %d, want %d kept", c.name, after.Base().GetFoldedThrough(), foldedThrough)
		}
		foldedThrough = after.Base().GetFoldedThrough()
		mailbox("second mailbox")
		if later := save("three"); later.Base().GetFoldedThrough() != foldedThrough {
			t.Errorf("%s: the save after it folded through %d, want %d kept", c.name, later.Base().GetFoldedThrough(), foldedThrough)
		}
	}
}

// Turning the network's mail on after the head named tag:mail publishes the base that names the indexers itself, with no
// other head saved, once: a second call finds nothing that waits, and a network that names no tag:mail publishes none.
func TestAWriterFoldsForTheMailIndexersAsMailIsTurnedOn(t *testing.T) {
	for _, c := range []struct {
		name string
		tag  string
		fold bool
		// by the device's mail client as it turns the network's mail on, and not by the writer alone
		enable bool
	}{
		{name: "a network with tag:mail", tag: "mail", fold: true},
		{name: "a network without", tag: "build"},
		{name: "a network with tag:mail whose device turns mail on", tag: "mail", fold: true, enable: true},
		{name: "a network without whose device turns mail on", tag: "build", enable: true},
	} {
		world := newTestWriterWorld(t)
		restore := sidecar.RegisterConfigAclCompiler(func(head *sidecar.ConfigHead, rows *sidecar.ConfigCompileRows) (*protocol.AclRows, error) {
			input, err := sidecar.NewAclCompileInput(head, rows)
			if err != nil {
				return nil, err
			}
			return sidecar.CompileAcl(input)
		})
		t.Cleanup(restore)
		world.started()
		client := world.client()
		world.caughtUp(client)
		writer := world.writer(world.owner, client, nil, 0, nil)
		tagId := testWriterId("tag " + c.tag)
		tags, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{{Name: c.tag, AtomId: tagId.Bytes()}}})
		if err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(time.Second)
		if _, err := writer.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			return head.WithFile(sidecar.ConfigHeadTagsPath, tags)
		}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		created, err := world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: world.header(), RepoId: testWriterId("mailcfg").Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG,
		}))
		if err != nil {
			t.Fatal(err)
		}
		world.caughtUp(client)
		world.clock.Advance(time.Second)

		if c.enable {
			if err := sidecar.EnableMailOverConfigForTest(t, client); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		} else if pin, err := writer.FoldForMailIndexers(world.ctx); err != nil || (pin != nil) != c.fold {
			t.Fatalf("%s: turning mail on published %v: %v", c.name, pin, err)
		}
		state := world.caughtUp(client)
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		named := slices.ContainsFunc(acl.Rows().GetRules(), func(rule *protocol.AclRule) bool {
			return slices.ContainsFunc(rule.GetSrcAtoms(), func(atom []byte) bool { return bytes.Equal(atom, tagId.Bytes()) })
		})
		if named != c.fold || c.fold && state.Base().GetFoldedThrough() < created.GetVersion() {
			t.Errorf("%s: a base folding through %d of a mailcfg at %d names its indexers %t", c.name, state.Base().GetFoldedThrough(), created.GetVersion(), named)
		}
		if again, err := writer.FoldForMailIndexers(world.ctx); again != nil || err != nil {
			t.Errorf("%s: a second call published %v: %v", c.name, again, err)
		}
	}
}
