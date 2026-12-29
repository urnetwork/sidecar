//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// EVS1-M2-34's tests of what an update carries (DESIGN-DETAILS 8.2.3, 8.2.5): the tree reader over git cat-file
// --batch; 8.1's C, a pull of other sidecars' commits that names their ref as its one source and carries only the
// merge; past 16 sources the seventeenth side carried and held to the new-commit rule; each carried commit sealed with
// its changes against its first parent; and the new-commit rule's refusals. And the re-creating push's tainted token
// paths (8.5; 8.2.4's chain row, amendment 16-D): a tainted path the net change writes is one checkpoint, chunks past
// 8 MiB included; a rename from a tainted path uploads its blob again; a merged file at a tainted path is a checkpoint
// and cites no source; a taint of another path epoch refuses before any request; and with no taint the plan is as it
// was.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A mount's bare repository the tests build history in: objects written by git hash-object, refs by git update-ref.
type evsTestMount struct {
	t       *testing.T
	repo    *EvsLocalRepo
	history *evsTestGitHistory
	// the objects written already
	synced map[EvsGitOid]bool
}

func newEvsTestMount(t *testing.T) *evsTestMount {
	t.Helper()
	git := evsTestGitRunner(t)
	dir := filepath.Join(t.TempDir(), "mount.git")
	if _, err := git.Run(context.Background(), "", "init", "--bare", "--quiet", "--object-format=sha1", "--template=", dir); err != nil {
		t.Fatal(err)
	}
	repo := &EvsLocalRepo{BareDir: dir, git: git, locks: NewEvsRefLocks(DefaultEvsSettings(), nil)}
	return &evsTestMount{t: t, repo: repo, history: &evsTestGitHistory{t: t, store: newEvsTestGitStore()}, synced: map[EvsGitOid]bool{}}
}

// Writes every object the history made that the repository lacks.
func (self *evsTestMount) sync() {
	self.t.Helper()
	for oid, object := range self.history.store.objects {
		if self.synced[oid] {
			continue
		}
		self.synced[oid] = true
		command := exec.Command(self.repo.git.gitPath, "-C", self.repo.BareDir, "hash-object", "-w", "--literally", "-t", object.kind, "--stdin")
		command.Env = self.repo.git.environment()
		command.Stdin = bytes.NewReader(object.content)
		out, err := command.Output()
		if err != nil || strings.TrimSpace(string(out)) != hex.EncodeToString(oid[:]) {
			self.t.Fatalf("hash-object: %v %s", err, out)
		}
	}
}

// Points refs/ur/evs/<refId> at oid, as replay leaves a ref's tip as evs holds it.
func (self *evsTestMount) evsTip(refId Id, oid EvsGitOid) {
	self.t.Helper()
	self.sync()
	if _, err := self.repo.Git(context.Background(), "update-ref", evsLocalEvsRefPrefix+evsUrlId(refId), hex.EncodeToString(oid[:])); err != nil {
		self.t.Fatal(err)
	}
}

// A commit by email on parents whose tree holds files.
func (self *evsTestMount) commit(email string, files map[string]string, parents ...EvsGitOid) EvsGitOid {
	entries := map[string]EvsGitOid{}
	for name, content := range files {
		entries[name] = self.history.blob(content)
	}
	oid, _ := self.history.commit(self.history.tree(entries, nil), email, parents...)
	return oid
}

// Replay's state in a test: the refs it holds, by id, and every version's tip it applied, by ref.
type evsTestSourceState struct {
	refs map[Id]*EvsGitSourceRef
	tips map[Id]map[uint64]EvsGitOid
}

func (self *evsTestSourceState) SourceRef(ctx context.Context, refId Id) (*EvsGitSourceRef, bool, error) {
	source, ok := self.refs[refId]
	return source, ok, nil
}

func (self *evsTestSourceState) Refs(ctx context.Context) ([]*EvsGitSourceRef, error) {
	refs := []*EvsGitSourceRef{}
	for _, ref := range self.refs {
		refs = append(refs, ref)
	}
	return refs, nil
}

func (self *evsTestSourceState) TipsOf(ctx context.Context, oid EvsGitOid) ([]*EvsGitSourceRef, error) {
	found := []*EvsGitSourceRef{}
	for refId, versions := range self.tips {
		for version, tip := range versions {
			if tip == oid {
				ref := *self.refs[refId]
				ref.Version, ref.Tip = version, tip
				found = append(found, &ref)
			}
		}
	}
	return found, nil
}

func (self *evsTestSourceState) TipAt(ctx context.Context, refId Id, version uint64) (EvsGitOid, bool, error) {
	tip, ok := self.tips[refId][version]
	return tip, ok, nil
}

// Notes a ref's version and its tip as applied.
func (self *evsTestSourceState) applied(source *EvsGitSourceRef) {
	self.refs[source.RefId] = source
	if self.tips == nil {
		self.tips = map[Id]map[uint64]EvsGitOid{}
	}
	if self.tips[source.RefId] == nil {
		self.tips[source.RefId] = map[uint64]EvsGitOid{}
	}
	self.tips[source.RefId][source.Version] = source.Tip
}

// The tree reader reads each kind of object, its oid checked, streams a blob, and answers a missing object as such.
func TestEvsLocalObjectsReadThroughCatFile(t *testing.T) {
	mount := newEvsTestMount(t)
	tip := mount.commit("me@example.invalid", map[string]string{"a.txt": "a\n", "b.txt": strings.Repeat("b", 100000)})
	mount.sync()
	objects, err := mount.repo.Objects(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer objects.Close()
	for oid, object := range mount.history.store.objects {
		kind, content, err := objects.ReadGitObject(context.Background(), oid)
		if err != nil || kind != object.kind || !bytes.Equal(content, object.content) {
			t.Fatalf("%x: %s %v", oid[:], kind, err)
		}
	}
	blob := mount.history.blob(strings.Repeat("b", 100000))
	out := &bytes.Buffer{}
	if size, err := objects.CopyBlob(context.Background(), blob, out); err != nil || size != 100000 || out.Len() != 100000 {
		t.Fatalf("a streamed blob: %d %v", size, err)
	}
	if _, err := objects.CopyBlob(context.Background(), tip, io.Discard); !errors.Is(err, ErrEvsGitObjectInvalid) {
		t.Fatalf("a commit streamed as a blob: %v", err)
	}
	if _, _, err := objects.ReadGitObject(context.Background(), EvsGitOid(evsTestBytes("no such object", 20))); !errors.Is(err, ErrEvsGitObjectMissing) {
		t.Fatalf("a missing object: %v", err)
	}
	// the reader goes on after a miss
	if kind, _, err := objects.ReadGitObject(context.Background(), tip); err != nil || kind != evsGitCommitKind {
		t.Fatalf("after a miss: %s %v", kind, err)
	}
}

// 8.1's C: main holds two other sidecars' commits, which this device's owned ref pulls into a merge of its own. The
// update carries the merge alone, names main at the version replay holds as its one source, and carries only the
// blob the merge brought.
func TestEvsLocalCarriedNamesAPulledRefAsItsSource(t *testing.T) {
	mount := newEvsTestMount(t)
	mainRefId, workRefId := evsTestId("main ref"), evsTestId("work ref")
	m1 := mount.commit("a@example.invalid", map[string]string{"shared.txt": "one\n"})
	m2 := mount.commit("b@example.invalid", map[string]string{"shared.txt": "two\n"}, m1)
	w1 := mount.commit("me@example.invalid", map[string]string{"shared.txt": "one\n", "mine.txt": "mine\n"}, m1)
	merge := mount.commit("me@example.invalid", map[string]string{"shared.txt": "two\n", "mine.txt": "mine\n", "merged.txt": "merged\n"}, w1, m2)
	mount.evsTip(mainRefId, m2)
	mount.evsTip(workRefId, w1)
	mount.sync()
	state := &evsTestSourceState{refs: map[Id]*EvsGitSourceRef{
		mainRefId: {RefId: mainRefId, Kind: protocol.EvsRefKind_EVS_REF_SHARED, Version: 7, Tip: m2, AppliedOrder: 3},
		workRefId: {RefId: workRefId, Kind: protocol.EvsRefKind_EVS_REF_OWNED, Version: 2, Tip: w1, AppliedOrder: 4},
	}}
	carried, err := mount.repo.carried(context.Background(), workRefId, merge, []EvsGitOid{w1}, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(carried.commits) != 1 || carried.commits[0] != merge {
		t.Fatalf("carried %x", carried.commits)
	}
	if len(carried.sources) != 1 || carried.sources[0].RefId != mainRefId || carried.sources[0].Version != 7 {
		t.Fatalf("sources %+v", carried.sources)
	}
	if len(carried.blobs) != 1 || !carried.blobs[mount.history.blob("merged\n")] {
		t.Fatalf("blobs %v", carried.blobs)
	}
}

// A merge of 17 refs' tips at once names 16 of them, the shared refs and the most recently applied first, and carries
// the seventeenth's commits, which must then be this sidecar's own.
func TestEvsLocalCarriedPastSixteenSources(t *testing.T) {
	mount := newEvsTestMount(t)
	base := mount.commit("me@example.invalid", map[string]string{"base.txt": "base\n"})
	state := &evsTestSourceState{refs: map[Id]*EvsGitSourceRef{}}
	parents := []EvsGitOid{base}
	for i := 0; i < 17; i += 1 {
		refId := evsTestId(fmt.Sprint("side ", i))
		tip := mount.commit("other@example.invalid", map[string]string{"base.txt": "base\n", fmt.Sprintf("side-%02d.txt", i): fmt.Sprint(i)}, base)
		parents = append(parents, tip)
		mount.evsTip(refId, tip)
		state.refs[refId] = &EvsGitSourceRef{RefId: refId, Kind: protocol.EvsRefKind_EVS_REF_SHARED, Version: uint64(i + 1), Tip: tip, AppliedOrder: uint64(100 - i)}
	}
	files := map[string]string{"base.txt": "base\n"}
	for i := 0; i < 17; i += 1 {
		files[fmt.Sprintf("side-%02d.txt", i)] = fmt.Sprint(i)
	}
	octopus := mount.commit("me@example.invalid", files, parents...)
	mount.sync()
	carried, err := mount.repo.carried(context.Background(), evsTestId("octopus ref"), octopus, []EvsGitOid{base}, state, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(carried.sources) != EvsGitMaxSourceCount {
		t.Fatalf("%d sources", len(carried.sources))
	}
	// the side no source names is carried before the octopus, and its foreign commit fails the new-commit rule
	named := map[Id]bool{}
	for _, source := range carried.sources {
		named[source.RefId] = true
	}
	var unnamed *EvsGitSourceRef
	for refId, source := range state.refs {
		if !named[refId] {
			unnamed = source
		}
	}
	if unnamed == nil || len(carried.commits) != 2 || carried.commits[0] != unnamed.Tip || carried.commits[1] != octopus {
		t.Fatalf("carried %x", carried.commits)
	}
	objects, err := mount.repo.Objects(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer objects.Close()
	sealed, _, err := evsGitSealCommit(context.Background(), objects, unnamed.Tip)
	if err != nil {
		t.Fatal(err)
	}
	if err := evsGitCheckNewCommit(unnamed.Tip, sealed, func(clientId Id) bool { return true }); !errors.Is(err, ErrEvsGitUpdateInvalid) {
		t.Fatalf("the unnamed side's foreign commit: %v", err)
	}
}

// Each carried commit is sealed with its changes against its first parent's tree, as the builder rebuilds it, and a
// tree no path can name refuses the commit naming the tree.
func TestEvsLocalSealsACommitWithItsChanges(t *testing.T) {
	mount := newEvsTestMount(t)
	first := mount.commit("me@example.invalid", map[string]string{"a.txt": "a\n", "b.txt": "b\n"})
	second := mount.commit("me@example.invalid", map[string]string{"a.txt": "a2\n", "c.txt": "c\n"}, first)
	mount.sync()
	objects, err := mount.repo.Objects(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer objects.Close()
	sealed, parents, err := evsGitSealCommit(context.Background(), objects, second)
	if err != nil || len(parents) != 1 || parents[0] != first {
		t.Fatalf("sealed: %v %x", err, parents)
	}
	paths := []string{}
	for _, change := range sealed.GetChanges() {
		paths = append(paths, string(bytes.Join(change.GetPath(), []byte{'/'}))+fmt.Sprint(" ", len(change.GetGitOid()) == 0))
	}
	if strings.Join(paths, ",") != "a.txt false,b.txt true,c.txt false" {
		t.Fatalf("changes %v", paths)
	}
	// a tree holding a slashed name, which git stores and no path names
	slashed := append([]byte("100644 a/b\x00"), evsTestBytes("blob", 20)...)
	slashedOid, _ := mount.history.store.WriteGitObject(evsGitTreeKind, slashed)
	ident, _ := (&EvsGitIdent{Name: []byte("me"), Email: []byte("me@example.invalid"), TimeSeconds: 1767225600, TimeZone: "+0000"}).Encode()
	object, err := (&EvsGitCommit{TreeOid: slashedOid, ParentOids: []EvsGitOid{first}, Author: ident, Committer: ident, Message: []byte("slashed\n")}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := mount.history.store.WriteGitObject(evsGitCommitKind, object)
	mount.sync()
	if _, _, err := evsGitSealCommit(context.Background(), objects, bad); !errors.Is(err, ErrEvsGitObjectInvalid) ||
		!strings.Contains(err.Error(), hex.EncodeToString(slashedOid[:])) {
		t.Fatalf("a slashed tree: %v", err)
	}
}

// 8.2.3's rule for a new commit: canonical, a strict committer who is a client of this sidecar, no raw tree.
func TestEvsLocalNewCommitRule(t *testing.T) {
	history := &evsTestGitHistory{t: t, store: newEvsTestGitStore()}
	own := evsTestId("own client")
	ownEmail := own.String() + evsCommitterDomain
	isOwn := func(clientId Id) bool { return clientId == own }
	tree := history.tree(map[string]EvsGitOid{"a": history.blob("a\n")}, nil)
	oid, sealed := history.commit(tree, ownEmail)
	if err := evsGitCheckNewCommit(oid, sealed, isOwn); err != nil {
		t.Fatalf("an own commit: %v", err)
	}
	foreignOid, foreign := history.commit(tree, evsTestId("other client").String()+evsCommitterDomain)
	if err := evsGitCheckNewCommit(foreignOid, foreign, isOwn); !errors.Is(err, ErrEvsGitUpdateInvalid) {
		t.Fatalf("a foreign committer: %v", err)
	}
	nul := &protocol.EvsSealedCommit{Object: bytes.Replace(sealed.GetObject(), []byte("\ncommitter "), []byte("\x00x\ncommitter "), 1)}
	if err := evsGitCheckNewCommit(oid, nul, isOwn); !errors.Is(err, ErrEvsGitUpdateInvalid) {
		t.Fatalf("a NUL in a header: %v", err)
	}
	raw := &protocol.EvsSealedCommit{Object: sealed.GetObject(), Trees: []*protocol.EvsSealedTree{{Object: []byte("040000 x\x00")}}}
	if err := evsGitCheckNewCommit(oid, raw, isOwn); !errors.Is(err, ErrEvsGitUpdateInvalid) {
		t.Fatalf("a raw tree: %v", err)
	}
}

// A device that publishes a mount's refs to the stand-in evs: the world's writer, the mount, and replay's state as the
// tests apply each committed push, which EVS1-M2-35's sync engine does for real: each ref's tip, version and chain,
// its refs/ur/evs/ tip, and its row in the source state.
type evsTestPublisher struct {
	t      *testing.T
	writer *evsTestWriter
	mount  *evsTestMount
	state  *evsTestSourceState
	refs   map[string]*evsTestPublishedRef
	email  string
	order  uint64
}

// One ref as the tests' replay applied it.
type evsTestPublishedRef struct {
	refId   Id
	tip     *EvsGitOid
	lastTip *EvsGitOid
	version uint64
	chain   [32]byte
	deleted bool
	// an overlay's base, as replay keeps it from the head
	base *protocol.EvsOverlay
}

func newEvsTestPublisher(t *testing.T) *evsTestPublisher {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	// a repo admin, who may FORCE and DELETE a shared ref (§11.8's refs table) and sign an import
	writer.world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: writer.world.signer.sidecarId.Bytes()}}
	mount := newEvsTestMount(t)
	mount.repo.RepoId = writer.world.repoId
	return &evsTestPublisher{
		t: t, writer: writer, mount: mount, state: &evsTestSourceState{refs: map[Id]*EvsGitSourceRef{}},
		refs: map[string]*evsTestPublishedRef{}, email: evsTestId("world client").String() + evsCommitterDomain,
	}
}

// The ref of name, its world made on first use so the stand-in serves it.
func (self *evsTestPublisher) ref(name string) *evsTestPublishedRef {
	ref := self.refs[name]
	if ref == nil {
		world := self.writer.world
		if name != string(EvsMainRefName) {
			world = world.otherRef([]byte(name))
		}
		ref = &evsTestPublishedRef{refId: world.refId, chain: EvsChainStart(world.repoId, world.refId)}
		self.refs[name] = ref
	}
	return ref
}

// A tree of files by path, its directories nested as git builds them; a gitlink's content is the hex of its oid
// after "gitlink:".
func (self *evsTestPublisher) tree(files map[string]string) EvsGitOid {
	self.t.Helper()
	type node struct {
		files    map[string]string
		children map[string]*node
	}
	root := &node{files: map[string]string{}, children: map[string]*node{}}
	for path, content := range files {
		names := strings.Split(path, "/")
		at := root
		for _, name := range names[:len(names)-1] {
			if at.children[name] == nil {
				at.children[name] = &node{files: map[string]string{}, children: map[string]*node{}}
			}
			at = at.children[name]
		}
		at.files[names[len(names)-1]] = content
	}
	var build func(at *node) EvsGitOid
	build = func(at *node) EvsGitOid {
		tree := &EvsGitTree{}
		for name, content := range at.files {
			if oidText, ok := strings.CutPrefix(content, "gitlink:"); ok {
				oid, err := evsGitOidDecodeHex([]byte(oidText))
				if err != nil {
					self.t.Fatal(err)
				}
				tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeGitlink, Name: []byte(name), Oid: oid})
				continue
			}
			tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeFile, Name: []byte(name), Oid: self.mount.history.blob(content)})
		}
		for name, child := range at.children {
			tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: []byte(name), Oid: build(child)})
		}
		encoded, err := tree.Encode()
		if err != nil {
			self.t.Fatal(err)
		}
		oid, _ := self.mount.history.store.WriteGitObject(evsGitTreeKind, encoded)
		return oid
	}
	// the stand-in maps each change's token path back to its plaintext path
	paths := []string{}
	for path := range files {
		paths = append(paths, path)
	}
	self.writer.server.know(paths...)
	return build(root)
}

// A commit of files by this device's client on parents.
func (self *evsTestPublisher) commit(files map[string]string, parents ...EvsGitOid) EvsGitOid {
	oid, _ := self.mount.history.commit(self.tree(files), self.email, parents...)
	return oid
}

// Publishes the ref of name to new, nil deleting it, from the tip the tests' replay applied, and applies what
// commits.
func (self *evsTestPublisher) publish(name string, new *EvsGitOid, configure ...func(args *EvsLocalPublishArgs)) (*EvsLocalPublishResult, error) {
	self.t.Helper()
	self.mount.sync()
	ref := self.ref(name)
	args := &EvsLocalPublishArgs{
		Mount: self.mount.repo, Repo: self.writer.repo, RefName: []byte(name), Old: ref.tip, New: new,
		BaseVersion: ref.version, BaseChain: ref.chain, Deleted: ref.deleted, LastTip: ref.lastTip, State: self.state,
		Base: ref.base,
	}
	for _, f := range configure {
		f(args)
	}
	result, err := EvsLocalPublish(context.Background(), args)
	if err != nil {
		return nil, err
	}
	ref.base = result.Base
	self.apply(name, result.Version, new)
	return result, nil
}

// Applies version of the ref of name, its tip now tip (nil: deleted), as replay does after a commit: its record, its
// refs/ur/evs/ tip and its source row.
func (self *evsTestPublisher) apply(name string, version uint64, tip *EvsGitOid) {
	self.t.Helper()
	ref := self.ref(name)
	world := self.writer.server.worldOf(ref.refId)
	world.stateLock.Lock()
	ref.version, ref.chain = version, world.commits[version-1].chain
	world.stateLock.Unlock()
	if tip == nil {
		ref.lastTip, ref.tip, ref.deleted = ref.tip, nil, true
		return
	}
	ref.tip, ref.deleted, ref.lastTip = tip, false, nil
	self.mount.evsTip(ref.refId, *tip)
	self.order += 1
	kind := protocol.EvsRefKind_EVS_REF_SHARED
	if _, ok := EvsOwnedRefOwner([]byte(name)); ok {
		kind = protocol.EvsRefKind_EVS_REF_OWNED
	}
	self.state.applied(&EvsGitSourceRef{
		RefId: ref.refId, Kind: kind, Version: version, Tip: *tip, AppliedOrder: self.order,
		Tag: strings.HasPrefix(name, evsGitTagRefPrefix),
	})
}

// Exports the repo through a fresh reader's verifying replay, its refs of names, into a new repository, failing on
// any refused version or alarm: what a second device's replay would hold.
func (self *evsTestPublisher) export(names ...string) (string, *EvsExportResult) {
	self.t.Helper()
	dir := filepath.Join(self.t.TempDir(), "export.git")
	reader := self.writer.world.reader(self.t, evsTestId("export reader"))
	refNames := [][]byte{}
	for _, name := range names {
		refNames = append(refNames, []byte(name))
	}
	result, err := reader.client.Repo(self.writer.world.repoId).Export(context.Background(), &EvsExportArgs{Dir: dir, RefNames: refNames})
	if err != nil {
		self.t.Fatal(err)
	}
	for _, exported := range result.Refs {
		for _, refusal := range exported.Refused {
			self.t.Fatalf("%s refused at version %d: %s", exported.GitRef, refusal.Version, refusal.Reason)
		}
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
		self.t.Fatalf("alarms %v", alarms)
	}
	return dir, result
}

// The posted statements' count, each a push or a seal.
func (self *evsTestPublisher) posted() int {
	self.writer.server.stateLock.Lock()
	defer self.writer.server.stateLock.Unlock()
	return len(self.writer.server.postedStatements)
}

// The sealed metadata of the ref's committed version.
func (self *evsTestPublisher) metadata(name string, version uint64) *protocol.EvsSealedMetadata {
	self.t.Helper()
	world := self.writer.server.worldOf(self.ref(name).refId)
	world.stateLock.Lock()
	commit := world.commits[version-1]
	world.stateLock.Unlock()
	var checked *EvsCheckedPayload
	var err error
	if 0 < len(commit.built.Parts) {
		checked, _, err = EvsCheckSeal(commit.parsed, commit.built.Parts, commit.built.SlotBodies)
	} else {
		checked, err = EvsCheckPayload(commit.parsed, commit.built.Payload)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	keys := evsTestKeys(self.t, world.repoId, commit.parsed.Push.GetGeneration())
	metadata, err := EvsOpenMetadata(keys.manifest, checked.SealedMetadata)
	if err != nil {
		self.t.Fatal(err)
	}
	return metadata
}

// 8.1's A: two commits pushed at once, the middle blob carried by a history blob alone; the push creates main with its
// name sealed; a second push adds a directory and removes a file. A second device's export holds every oid and git
// fsck is clean, and reads the middle blob back.
func TestEvsLocalPublishCarriesTheMiddleBlobAsAHistoryBlob(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"README": "hello\n", "plan.md": "plan one\n"})
	c2 := publisher.commit(map[string]string{"README": "hello\n", "plan.md": "plan two\n"}, c1)
	result, err := publisher.publish("main", &c2)
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 1 || len(result.Commits) != 2 || result.HistoryBlobCount != 1 || result.Flags != 0 || len(result.Sources) != 0 {
		t.Fatalf("result %+v", result)
	}
	metadata := publisher.metadata("main", 1)
	git := metadata.GetGit()
	planOne := publisher.mount.history.blob("plan one\n")
	if !bytes.Equal(metadata.GetRefName(), EvsMainRefName) || len(git.GetOldTip()) != 0 || !bytes.Equal(git.GetNewTip(), c2[:]) ||
		len(git.GetBlobs()) != 1 || !bytes.Equal(git.GetBlobs()[0].GetGitOid(), planOne[:]) {
		t.Fatalf("the sealed update %v", git)
	}
	c3 := publisher.commit(map[string]string{"plan.md": "plan two\n", "docs/a.md": "a\n", "docs/deep/b.md": "b\n"}, c2)
	result, err = publisher.publish("main", &c3)
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 2 || len(result.Commits) != 1 || result.HistoryBlobCount != 0 {
		t.Fatalf("result %+v", result)
	}
	if len(publisher.metadata("main", 2).GetRefName()) != 0 {
		t.Fatal("a ref name on a push that does not create its ref")
	}
	dir, exported := publisher.export("main")
	if len(exported.Refs) != 1 || exported.Refs[0].Tip != c3 {
		t.Fatalf("exported %+v", exported.Refs)
	}
	if fsck := evsTestFsck(t, dir); strings.Join(fsck, "") != "" {
		t.Fatalf("fsck %v", fsck)
	}
	if content := evsTestGit(t, dir, "cat-file", "-p", hex.EncodeToString(c1[:])+":plan.md"); content != "plan one\n" {
		t.Fatalf("the history blob %q", content)
	}
	if content := evsTestGit(t, dir, "cat-file", "-p", hex.EncodeToString(c3[:])+":docs/deep/b.md"); content != "b\n" {
		t.Fatalf("a nested file %q", content)
	}
}

// A DELETE carries nothing and states no tip; the push that re-creates the ref states its net change against the tree
// the deleted ref's entries stand at, carries its name again, and exports.
func TestEvsLocalPublishDeleteAndRecreate(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "a\n", "b.txt": "b\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	deleted, err := publisher.publish("main", nil)
	if err != nil {
		t.Fatal(err)
	}
	if deleted.Shape != protocol.EvsGitShape_EVS_GIT_DELETE || deleted.Flags != uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) || len(deleted.Commits) != 0 {
		t.Fatalf("the DELETE %+v", deleted)
	}
	if git := publisher.metadata("main", 2).GetGit(); !bytes.Equal(git.GetOldTip(), c1[:]) || len(git.GetNewTip()) != 0 {
		t.Fatalf("the DELETE's update %v", git)
	}
	c2 := publisher.commit(map[string]string{"a.txt": "a again\n", "c.txt": "c\n"}, c1)
	recreated, err := publisher.publish("main", &c2)
	if err != nil {
		t.Fatal(err)
	}
	metadata := publisher.metadata("main", 3)
	if recreated.Version != 3 || !bytes.Equal(metadata.GetRefName(), EvsMainRefName) || len(metadata.GetGit().GetOldTip()) != 0 {
		t.Fatalf("the re-creation %+v %v", recreated, metadata.GetGit())
	}
	// against the deleted tree: a.txt written over its standing version, b.txt removed, c.txt created
	world := publisher.writer.world
	world.stateLock.Lock()
	removal := world.paths["b.txt"].removal
	aVersion := world.paths["a.txt"].newest
	world.stateLock.Unlock()
	if removal == nil || aVersion != 2 {
		t.Fatalf("b.txt's removal %v, a.txt's version %d", removal, aVersion)
	}
	dir, exported := publisher.export("main")
	if exported.Refs[0].Tip != c2 {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
	if fsck := evsTestFsck(t, dir); strings.Join(fsck, "") != "" {
		t.Fatalf("fsck %v", fsck)
	}
}

// A forced rewind to an ancestor carries no commit, sets FORCE and states the net change back to the old tree.
func TestEvsLocalPublishForcedRewind(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "a\n"})
	c2 := publisher.commit(map[string]string{"a.txt": "a two\n", "b.txt": "b\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	rewound, err := publisher.publish("main", &c1)
	if err != nil {
		t.Fatal(err)
	}
	if rewound.Flags != uint32(protocol.EvsPushFlag_EVS_PUSH_FORCE) || len(rewound.Commits) != 0 || rewound.HistoryBlobCount != 0 {
		t.Fatalf("the rewind %+v", rewound)
	}
	dir, exported := publisher.export("main")
	if exported.Refs[0].Tip != c1 {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
	if content := evsTestGit(t, dir, "cat-file", "-p", hex.EncodeToString(c2[:])+":b.txt"); content != "b\n" {
		t.Fatalf("the rewound commit's blob %q", content)
	}
}

// 8.1's N: a file replaced by a directory, then the directory by a file again, each one push on a git-mode ref; a
// gitlink, a file entry with an empty chain; every oid rebuilt by the export.
func TestEvsLocalPublishFileAndDirectoryKindsAndAGitlink(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	link := hex.EncodeToString(evsTestBytes("a submodule commit", 20))
	c1 := publisher.commit(map[string]string{"docs": "a file\n", "keep.txt": "k\n", "sub": "gitlink:" + link})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	c2 := publisher.commit(map[string]string{"docs/one.md": "one\n", "docs/two/three.md": "three\n", "keep.txt": "k\n", "sub": "gitlink:" + link}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	c3 := publisher.commit(map[string]string{"docs": "a file again\n", "keep.txt": "k\n"}, c2)
	if _, err := publisher.publish("main", &c3); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	world.stateLock.Lock()
	removed := world.paths["docs/two/three.md"].removal != nil && world.paths["docs/two"].removal != nil
	world.stateLock.Unlock()
	if !removed {
		t.Fatal("the paths below the replaced directory stand")
	}
	_, exported := publisher.export("main")
	if exported.Refs[0].Tip != c3 {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
}

// A rename keeps the removed file's file_id and chain and uploads nothing: the created path's entry cites the removed
// path's segment.
func TestEvsLocalPublishRenameUploadsNothing(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	big := strings.Repeat("a large file that rides in a segment\n", 1024)
	c1 := publisher.commit(map[string]string{"old/name.txt": big, "other.txt": "o\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	removed := publisher.writer.entry(t, "old/name.txt")
	uploads := len(publisher.writer.server.uploads)
	c2 := publisher.commit(map[string]string{"new/name.txt": big, "other.txt": "o\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	if len(publisher.writer.server.uploads) != uploads {
		t.Fatalf("a rename uploaded %d segments", len(publisher.writer.server.uploads)-uploads)
	}
	created := publisher.writer.entry(t, "new/name.txt")
	if len(created.GetChain()) != len(removed.GetChain()) || !proto.Equal(created.GetChain()[0], removed.GetChain()[0]) {
		t.Fatal("the renamed path does not cite the removed path's chain")
	}
	_, exported := publisher.export("main")
	if exported.Refs[0].Tip != c2 {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
}

// A branch at a commit main holds and a lightweight and an annotated tag of it: one push each, no commit, no change,
// no upload, naming main as their source; the tags IMMUTABLE, the annotated one's tag object sealed; a second push to
// a tag refused before anything is sent.
func TestEvsLocalPublishBranchesAndTagsAtHeldCommits(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "a\n"})
	c2 := publisher.commit(map[string]string{"a.txt": "a two\n"}, c1)
	main, err := publisher.publish("main", &c2)
	if err != nil {
		t.Fatal(err)
	}
	uploads := len(publisher.writer.server.uploads)
	mainSource := &protocol.EvsOverlay{RefId: publisher.ref("main").refId.Bytes(), Version: main.Version}
	feature, err := publisher.publish("feature", &c1)
	if err != nil {
		t.Fatal(err)
	}
	if len(feature.Commits) != 0 || feature.Flags != 0 || len(feature.Sources) != 1 || !proto.Equal(feature.Sources[0], mainSource) {
		t.Fatalf("the branch %+v", feature)
	}
	light, err := publisher.publish("refs/tags/v1", &c2)
	if err != nil {
		t.Fatal(err)
	}
	if light.Flags != uint32(protocol.EvsPushFlag_EVS_PUSH_IMMUTABLE) || len(light.Commits) != 0 || len(light.Sources) != 1 {
		t.Fatalf("the lightweight tag %+v", light)
	}
	tagObject := evsTestTag(c2, evsGitCommitKind, "v2")
	tagOid, _ := publisher.mount.history.store.WriteGitObject(evsGitTagKind, tagObject)
	annotated, err := publisher.publish("refs/tags/v2", &tagOid)
	if err != nil {
		t.Fatal(err)
	}
	if tags := publisher.metadata("refs/tags/v2", annotated.Version).GetGit().GetTags(); len(tags) != 1 || !bytes.Equal(tags[0], tagObject) {
		t.Fatalf("the tag objects %d", len(tags))
	}
	if len(publisher.writer.server.uploads) != uploads {
		t.Fatal("a branch or tag at a held commit uploaded")
	}
	posted := publisher.posted()
	if _, err := publisher.publish("refs/tags/v2", &c1); !errors.Is(err, ErrEvsGitUpdateInvalid) || publisher.posted() != posted {
		t.Fatalf("a second push to a tag: %v", err)
	}
	_, exported := publisher.export("main", "feature", "refs/tags/v1", "refs/tags/v2")
	if len(exported.Refs) != 4 || exported.Refs[1].Tip != c1 || exported.Refs[3].Tip != tagOid {
		t.Fatalf("exported %+v", exported.Refs)
	}
}

// §11.19's bounds on the new tree, and a foreign commit with no import, each refused before any evs write.
func TestEvsLocalPublishRefusesBeforeAnyWrite(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	files := map[string]string{}
	for i := 0; i <= EvsDirectoryMaxChildCount; i += 1 {
		files[fmt.Sprintf("wide/%05d", i)] = "x"
	}
	wide := publisher.commit(files)
	if _, err := publisher.publish("main", &wide); !errors.Is(err, ErrEvsDirectoryFull) || publisher.posted() != 0 {
		t.Fatalf("a directory past 4,096 children: %v", err)
	}
	foreign, _ := publisher.mount.history.commit(publisher.tree(map[string]string{"a.txt": "a\n"}), evsTestId("another client").String()+evsCommitterDomain)
	if _, err := publisher.publish("main", &foreign); !errors.Is(err, ErrEvsGitUpdateInvalid) || publisher.posted() != 0 ||
		len(publisher.writer.server.uploads) != 0 {
		t.Fatalf("a foreign commit: %v", err)
	}
}

// A history blob is a diff against the same path's blob in its commit's first parent, which the readers hold, when the
// delta is smaller: the export applies it.
func TestEvsLocalPublishHistoryBlobDiffsOnItsFirstParent(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	text := strings.Repeat("a line of the plan that does not change\n", 64)
	c1 := publisher.commit(map[string]string{"plan.md": text})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	c2 := publisher.commit(map[string]string{"plan.md": text + "one more line\n"}, c1)
	c3 := publisher.commit(map[string]string{"plan.md": text + "the last line\n"}, c2)
	result, err := publisher.publish("main", &c3)
	if err != nil || result.HistoryBlobCount != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	blob := publisher.metadata("main", 2).GetGit().GetBlobs()[0]
	base := publisher.mount.history.blob(text)
	if !bytes.Equal(blob.GetBaseOid(), base[:]) || len(blob.GetRecords()) != 1 {
		t.Fatalf("the history blob %v", blob)
	}
	dir, _ := publisher.export("main")
	if content := evsTestGit(t, dir, "cat-file", "-p", hex.EncodeToString(c2[:])+":plan.md"); content != text+"one more line\n" {
		t.Fatalf("the history diff's blob %q", content)
	}
}

// 8.1's D: sealed commits past what one part holds go in parts, the slices past the changes in changeless parts after
// them, committed and read back by the export.
func TestEvsLocalPublishSealedCommitsPastOnePartGoInParts(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	publisher.mount.history.messagePad = strings.Repeat("a long commit message\n", 1500)
	tip := publisher.commit(map[string]string{"a.txt": "0\n"})
	for i := 1; i < 40; i += 1 {
		tip = publisher.commit(map[string]string{"a.txt": fmt.Sprint(i, "\n")}, tip)
	}
	result, err := publisher.publish("main", &tip)
	if err != nil || len(result.Commits) != 40 {
		t.Fatalf("%+v %v", result, err)
	}
	world := publisher.writer.world
	world.stateLock.Lock()
	parts := len(world.commits[0].built.Parts)
	world.stateLock.Unlock()
	if parts < 2 {
		t.Fatalf("%d parts", parts)
	}
	if publisher.writer.server.leases == 0 {
		t.Fatal("a git-mode push in parts took no seal lease")
	}
	_, exported := publisher.export("main")
	if exported.Refs[0].Tip != tip {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
}

// An import's push carries a foreign committer's commits under an EvsImport this admin signs over the push's own
// commits (QD-603), which the export's check verifies; the same commits without the import are refused before any
// write.
func TestEvsLocalPublishImportSignsItsOwnCommits(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	publisher.email = "someone@example.invalid"
	c1 := publisher.commit(map[string]string{"lib.c": "int lib;\n"})
	c2 := publisher.commit(map[string]string{"lib.c": "int lib2;\n"}, c1)
	if _, err := publisher.publish("main", &c2); !errors.Is(err, ErrEvsGitUpdateInvalid) {
		t.Fatalf("foreign commits with no import: %v", err)
	}
	result, err := publisher.publish("main", &c2, func(args *EvsLocalPublishArgs) { args.Import = true })
	if err != nil || len(result.Commits) != 2 {
		t.Fatalf("%+v %v", result, err)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(publisher.metadata("main", 1).GetSignedImport(), signed); err != nil {
		t.Fatal(err)
	}
	evsImport := &protocol.EvsImport{}
	if err := proto.Unmarshal(signed.GetBody(), evsImport); err != nil {
		t.Fatal(err)
	}
	list := sha256.Sum256(append(bytes.Clone(c1[:]), c2[:]...))
	if evsImport.GetCount() != 2 || !bytes.Equal(evsImport.GetTipOid(), c2[:]) || !bytes.Equal(evsImport.GetOidListSha256(), list[:]) ||
		!bytes.Equal(evsImport.GetRefId(), publisher.ref("main").refId.Bytes()) {
		t.Fatalf("the import %v", evsImport)
	}
	_, exported := publisher.export("main")
	if exported.Refs[0].Tip != c2 {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
}

// A head past the update's base: a REKEY alone between leaves the tip, so the update is built again on the new head
// and commits; an UPDATE between moved the tip, ErrEvsGitTipMoved, with nothing more sent (8.2.5's 409 row).
func TestEvsLocalPublishJudgesAHeadPastItsBase(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "a\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	// a rekey of a.txt from a head-mode device: version 2, the tip still c1
	rekeyed := uint64(1)
	if _, err := publisher.writer.repo.WritePaths(context.Background(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: "a.txt", Content: bytes.NewReader([]byte("a\n")), ForceCheckpoint: true, IfVersion: &rekeyed,
	}}}); err != nil {
		t.Fatal(err)
	}
	c2 := publisher.commit(map[string]string{"a.txt": "a two\n"}, c1)
	result, err := publisher.publish("main", &c2)
	if err != nil || result.Version != 3 {
		t.Fatalf("after a rekey: %+v %v", result, err)
	}
	stale := *publisher.ref("main")
	c3 := publisher.commit(map[string]string{"a.txt": "a three\n"}, c2)
	if _, err := publisher.publish("main", &c3); err != nil {
		t.Fatal(err)
	}
	// a sibling built on version 3, which another update moved past
	*publisher.ref("main") = stale
	sibling := publisher.commit(map[string]string{"a.txt": "a sibling\n"}, c2)
	posted := publisher.posted()
	if _, err := publisher.publish("main", &sibling); !errors.Is(err, ErrEvsGitTipMoved) || publisher.posted() != posted {
		t.Fatalf("a sibling of a committed update: %v", err)
	}
}

// The checked payload of the ref's committed version.
func (self *evsTestPublisher) payload(name string, version uint64) *EvsCheckedPayload {
	self.t.Helper()
	world := self.writer.server.worldOf(self.ref(name).refId)
	world.stateLock.Lock()
	commit := world.commits[version-1]
	world.stateLock.Unlock()
	if 0 < len(commit.built.Parts) {
		checked, _, err := EvsCheckSeal(commit.parsed, commit.built.Parts, commit.built.SlotBodies)
		if err != nil {
			self.t.Fatal(err)
		}
		return checked
	}
	checked, err := EvsCheckPayload(commit.parsed, commit.built.Payload)
	if err != nil {
		self.t.Fatal(err)
	}
	return checked
}

// FS-5's overlay and 8.1's H: a branch created at a commit main holds is an overlay of main at that version, which the
// base search finds; its first push writes the one file it changed, a diff on main's entry that a reuse item cites,
// and no directory; removing an inherited file writes its directory whole without it and nothing for the file. The
// export, which replays the base first, holds every oid.
func TestEvsLocalPublishOverlayHoldsOnlyWhatItWrites(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	text := strings.Repeat("an inherited line\n", 64)
	m1 := publisher.commit(map[string]string{"src/a.go": text, "src/b.go": "b\n", "docs/readme": "r\n"})
	if _, err := publisher.publish("main", &m1); err != nil {
		t.Fatal(err)
	}
	mainRefId := publisher.ref("main").refId
	f1 := publisher.commit(map[string]string{"src/a.go": text + "a change\n", "src/b.go": "b\n", "docs/readme": "r\n"}, m1)
	created, err := publisher.publish("feature", &f1)
	if err != nil {
		t.Fatal(err)
	}
	base := &protocol.EvsOverlay{RefId: mainRefId.Bytes(), Version: 1}
	if !proto.Equal(created.Base, base) || !proto.Equal(publisher.metadata("feature", 1).GetBase(), base) {
		t.Fatalf("the overlay's base %v", created.Base)
	}
	payload := publisher.payload("feature", 1)
	if len(payload.Changes) != 1 || len(payload.ReuseList) != 1 || payload.ReuseList[0].RefId != mainRefId || !proto.Equal(payload.Base, base) {
		t.Fatalf("the overlay's first push: %d changes, %d reuse items", len(payload.Changes), len(payload.ReuseList))
	}
	feature := publisher.writer.server.worldOf(publisher.ref("feature").refId)
	feature.stateLock.Lock()
	if !proto.Equal(feature.base, base) || feature.paths["src"] != nil || feature.paths["src/a.go"] == nil {
		feature.stateLock.Unlock()
		t.Fatal("the overlay holds what it did not write")
	}
	feature.stateLock.Unlock()
	f2 := publisher.commit(map[string]string{"src/a.go": text + "a change\n", "docs/readme": "r\n"}, f1)
	if _, err := publisher.publish("feature", &f2); err != nil {
		t.Fatal(err)
	}
	feature.stateLock.Lock()
	src := feature.paths["src"]
	removedFile := feature.paths["src/b.go"]
	feature.stateLock.Unlock()
	if src == nil || len(src.rows) != 1 || removedFile != nil {
		t.Fatalf("the inherited file's directory, held whole: %v; the file's own state %v", src, removedFile)
	}
	dir, exported := publisher.export("main", "feature")
	if len(exported.Refs) != 2 || exported.Refs[1].Tip != f2 {
		t.Fatalf("exported %+v", exported.Refs)
	}
	if fsck := evsTestFsck(t, dir); strings.Join(fsck, "") != "" {
		t.Fatalf("fsck %v", fsck)
	}
}

// The base search: the nearest tip on the new tip's first-parent line that the tip index holds, and any other branch
// whose tip the new tip descends from, the one leaving the fewest commits chosen; a tag is never a base, and no
// candidate leaves the branch with none.
func TestEvsLocalOverlayBaseSearch(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	m1 := publisher.commit(map[string]string{"a": "1\n"})
	m2 := publisher.commit(map[string]string{"a": "2\n"}, m1)
	if _, err := publisher.publish("main", &m2); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.publish("refs/tags/v2", &m2); err != nil {
		t.Fatal(err)
	}
	f1 := publisher.commit(map[string]string{"a": "2\n", "f": "f\n"}, m2)
	f2 := publisher.commit(map[string]string{"a": "2\n", "f": "f2\n"}, f1)
	publisher.mount.sync()
	found, err := publisher.mount.repo.overlayBase(context.Background(), evsTestId("new branch"), f2, publisher.state, 10000)
	if err != nil || found == nil || found.RefId != publisher.ref("main").refId || found.Version != 1 {
		t.Fatalf("found %+v: %v", found, err)
	}
	lone := publisher.commit(map[string]string{"z": "z\n"})
	publisher.mount.sync()
	if found, err := publisher.mount.repo.overlayBase(context.Background(), evsTestId("new branch"), lone, publisher.state, 10000); err != nil || found != nil {
		t.Fatalf("a branch sharing no commit: %+v %v", found, err)
	}
}

// §22.8's pushes row at the unit leg's size: a commit of 1,100 files on a new ref goes as one push in parts, past one
// part's 1,024 entry writes, and exports.
func TestEvsLocalPublishAWideCommitGoesInParts(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	files := map[string]string{}
	for i := 0; i < 1100; i += 1 {
		files[fmt.Sprintf("d%02d/f%04d.txt", i%20, i)] = fmt.Sprint("file ", i, "\n")
	}
	tip := publisher.commit(files)
	if _, err := publisher.publish("main", &tip); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	world.stateLock.Lock()
	parts := len(world.commits[0].built.Parts)
	world.stateLock.Unlock()
	if parts < 2 {
		t.Fatalf("%d parts", parts)
	}
	if _, exported := publisher.export("main"); exported.Refs[0].Tip != tip {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
}

// §11.19's bounds on a new tree, checked on the changes before any read: a directory's names past 448 KiB, and a path
// of 33 components.
func TestEvsGitCheckLimitsRefusesNamesAndDepth(t *testing.T) {
	children := []*EvsGitChild{}
	for i := 0; i < 1000; i += 1 {
		children = append(children, &EvsGitChild{Name: []byte(fmt.Sprintf("%0500d", i)), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	}
	wide := &EvsGitPathChange{Path: "wide", Kind: protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY, Children: children}
	if err := evsGitCheckLimits([]*EvsGitPathChange{wide}); !errors.Is(err, ErrEvsDirectoryFull) {
		t.Fatalf("names past 448 KiB: %v", err)
	}
	wide.Children = children[:100]
	if err := evsGitCheckLimits([]*EvsGitPathChange{wide}); err != nil {
		t.Fatalf("names within the bound: %v", err)
	}
	deep := &EvsGitPathChange{Path: strings.Repeat("d/", 32) + "f", Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE}
	if err := evsGitCheckLimits([]*EvsGitPathChange{deep}); !errors.Is(err, ErrEvsDirectoryFull) {
		t.Fatalf("a path of 33 components: %v", err)
	}
}

// A merge of main into a branch: the file main changed is cited whole from main's standing entry, a reuse item naming
// it, so nothing is uploaded for it, and the push names main as its source and carries the merge alone.
func TestEvsLocalPublishCitesAMergedFileFromItsSource(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	big := strings.Repeat("main's large file, in a segment\n", 1024)
	m1 := publisher.commit(map[string]string{"shared.txt": "shared one\n", "other.txt": "o\n"})
	if _, err := publisher.publish("main", &m1); err != nil {
		t.Fatal(err)
	}
	f1 := publisher.commit(map[string]string{"shared.txt": "shared one\n", "other.txt": "o\n", "mine.txt": "mine\n"}, m1)
	if _, err := publisher.publish("feature", &f1); err != nil {
		t.Fatal(err)
	}
	m2 := publisher.commit(map[string]string{"shared.txt": big, "other.txt": "o\n"}, m1)
	if _, err := publisher.publish("main", &m2); err != nil {
		t.Fatal(err)
	}
	uploads := len(publisher.writer.server.uploads)
	merge := publisher.commit(map[string]string{"shared.txt": big, "other.txt": "o\n", "mine.txt": "mine\n"}, f1, m2)
	result, err := publisher.publish("feature", &merge)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Commits) != 1 || len(result.Sources) != 1 || Id(result.Sources[0].GetRefId()) != publisher.ref("main").refId {
		t.Fatalf("the merge %+v", result)
	}
	payload := publisher.payload("feature", result.Version)
	if len(payload.ReuseList) != 1 || payload.ReuseList[0].RefId != publisher.ref("main").refId {
		t.Fatalf("reuse %d", len(payload.ReuseList))
	}
	if len(publisher.writer.server.uploads) != uploads {
		t.Fatalf("a cited file uploaded %d segments", len(publisher.writer.server.uploads)-uploads)
	}
	if _, exported := publisher.export("main", "feature"); exported.Refs[1].Tip != merge {
		t.Fatalf("exported %+v", exported.Refs)
	}
}

// A file that another branch holds goes with a push as its own content where evs can't take the citation of it
// (DESIGN-DETAILS 8.2.4's reuse row), so git's push lands and is told nothing of it. That branch's files stand under their
// older names until evs has copied them, once the repo's keys turned, as when a device was removed: a merge of the branch
// and a new branch that starts on it cite none of them, and cite as before once the copy is over. And where evs refuses a
// citation that the plan had read, the push that is built again carries none.
func TestEvsLocalPublishAFileThatEvsCantTakeByItsCitation(t *testing.T) {
	big := strings.Repeat("a large file, in a segment\n", 1024)
	started := map[string]string{"shared.txt": "shared\n", "big.txt": big}
	merged := map[string]string{"shared.txt": "shared\n", "big.txt": big, "mine.txt": big + "mine\n"}
	// main, a branch with a file of its own, and the merge of the branch into main
	open := func(t *testing.T) (*evsTestPublisher, EvsGitOid, EvsGitOid) {
		publisher := newEvsTestPublisher(t)
		m1 := publisher.commit(started)
		if _, err := publisher.publish("main", &m1); err != nil {
			t.Fatal(err)
		}
		f1 := publisher.commit(merged, m1)
		if _, err := publisher.publish("feature", &f1); err != nil {
			t.Fatal(err)
		}
		return publisher, m1, publisher.commit(merged, m1, f1)
	}
	turn := func(publisher *evsTestPublisher, name string) *evsTestWorld {
		world := publisher.writer.server.worldOf(publisher.ref(name).refId)
		publisher.writer.gkm.newest = 2
		world.cutOverTo(2)
		return world
	}
	for _, c := range []struct {
		name string
		// what stands in the way of the citation, before the merge is pushed
		arrange func(publisher *evsTestPublisher)
		cited   int
		posts   int
	}{
		{name: "nothing", arrange: func(*evsTestPublisher) {}, cited: 1, posts: 1},
		{name: "the branch's copy has not run", arrange: func(publisher *evsTestPublisher) { turn(publisher, "feature") }, posts: 1},
		{name: "the branch's copy is over", arrange: func(publisher *evsTestPublisher) { turn(publisher, "feature").copyAll() }, cited: 1, posts: 1},
		{name: "evs refuses it", arrange: func(publisher *evsTestPublisher) {
			publisher.writer.server.pushRefusals = []*evsTestRefusal{{status: http.StatusConflict,
				reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE, Recorded: true}}}
		}, posts: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			publisher, _, merge := open(t)
			c.arrange(publisher)
			posted := publisher.posted()
			result, err := publisher.publish("main", &merge)
			if err != nil {
				t.Fatalf("the merge, after %d posts: %v", publisher.posted()-posted, err)
			}
			if cited := len(publisher.payload("main", result.Version).ReuseList); cited != c.cited || publisher.posted()-posted != c.posts {
				t.Errorf("the merge cites %d files after %d posts, want %d after %d", cited, publisher.posted()-posted, c.cited, c.posts)
			}
			if read, _, err := publisher.writer.read(t, "mine.txt"); err != nil || string(read) != merged["mine.txt"] {
				t.Errorf("the merged file on main reads as %d bytes: %v", len(read), err)
			}
		})
	}
	t.Run("a branch that starts while main's copy has not run", func(t *testing.T) {
		publisher, m1, _ := open(t)
		turn(publisher, "main")
		posted := publisher.posted()
		next := publisher.commit(map[string]string{"shared.txt": "shared\n", "big.txt": big + "and more\n"}, m1)
		created, err := publisher.publish("agent", &next)
		if err != nil {
			t.Fatalf("the branch, after %d posts: %v", publisher.posted()-posted, err)
		}
		if payload := publisher.payload("agent", created.Version); len(payload.ReuseList) != 0 || payload.Base == nil || publisher.posted()-posted != 1 {
			t.Errorf("the branch cites %d files on base %v after %d posts", len(payload.ReuseList), payload.Base, publisher.posted()-posted)
		}
	})
}

// A file added and removed inside one push is in no net change, so its blob is a history blob.
func TestEvsLocalPublishAFileAddedAndRemovedInsideAPush(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"keep.txt": "k\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	c2 := publisher.commit(map[string]string{"keep.txt": "k\n", "scratch.txt": "a passing thought\n"}, c1)
	c3 := publisher.commit(map[string]string{"keep.txt": "k2\n"}, c2)
	result, err := publisher.publish("main", &c3)
	if err != nil || result.HistoryBlobCount != 1 {
		t.Fatalf("%+v %v", result, err)
	}
	dir, _ := publisher.export("main")
	if content := evsTestGit(t, dir, "cat-file", "-p", hex.EncodeToString(c2[:])+":scratch.txt"); content != "a passing thought\n" {
		t.Fatalf("the passing file %q", content)
	}
}

// QD-658 end to end: a tag over a long history no ref holds carries commits past 1 MiB and no change, so it goes in
// parts, every part changeless, and exports.
func TestEvsLocalPublishATagOverALongUnheldHistoryGoesInParts(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "0\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	publisher.mount.history.messagePad = strings.Repeat("a long commit message\n", 1500)
	tip := c1
	for i := 1; i <= 40; i += 1 {
		tip = publisher.commit(map[string]string{"a.txt": fmt.Sprint(i, "\n")}, tip)
	}
	result, err := publisher.publish("refs/tags/long", &tip)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Commits) != 40 || result.Flags != uint32(protocol.EvsPushFlag_EVS_PUSH_IMMUTABLE) {
		t.Fatalf("result %+v", result)
	}
	payload := publisher.payload("refs/tags/long", result.Version)
	world := publisher.writer.server.worldOf(publisher.ref("refs/tags/long").refId)
	world.stateLock.Lock()
	statement := world.commits[result.Version-1].parsed
	world.stateLock.Unlock()
	if statement.Push.GetPartCount() < 2 || statement.Push.GetChangeCount() != 0 || len(payload.Changes) != 0 {
		t.Fatalf("the tag's push: %d parts, count %d", statement.Push.GetPartCount(), statement.Push.GetChangeCount())
	}
	if _, exported := publisher.export("main", "refs/tags/long"); exported.Refs[1].Tip != tip {
		t.Fatalf("exported %+v", exported.Refs)
	}
}

// Whether two chains share a locator: a version citing what another wrote.
func evsTestChainsShare(chain []*protocol.EvsLocator, other []*protocol.EvsLocator) bool {
	for _, locator := range chain {
		for _, otherLocator := range other {
			if proto.Equal(locator, otherLocator) {
				return true
			}
		}
	}
	return false
}

// The taints every replaying reader records for a version that changed paths, in epoch 1: each token path's key form,
// the root's empty.
func (self *evsTestPublisher) taintsOf(paths ...string) []EvsTaintedPath {
	tainted := []EvsTaintedPath{}
	for _, path := range paths {
		tainted = append(tainted, EvsTaintedPath{Epoch: 1, Key: self.writer.world.tokensAt(path, 1).KeyString()})
	}
	return tainted
}

// 8.6's sentence for the fix track (8.2.4's chain row, amendment 16-D): a tainted path the net change writes is one
// checkpoint of the tree's blob, and past 8 MiB fresh chunks, with nothing of the entry a refused version left there
// diffed on or kept. a.txt, which the plan would diff on the forged version, is one record; big.bin, whose middle
// chunk the forged version kept and the new tree holds again, is chunked anew. The writer is stopped by hand, as every
// reader stops it, and given the taints a reader records, since a device's replay of a file past 8 MiB is not what
// this test is of.
func TestEvsLocalPublishWritesATaintedPathAsOneCheckpoint(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	text := strings.Repeat("a line of a.txt that a diff would rest on\n", 64)
	bigByteCount := 9 * 1024 * 1024
	c1 := publisher.commit(map[string]string{"a.txt": text, "big.bin": string(evsTestContent("past the chunk bound", bigByteCount))})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	firstBig := publisher.writer.entry(t, "big.bin")
	forged, _ := publisher.mount.history.commit(publisher.tree(map[string]string{
		"a.txt": text + "forged\n", "big.bin": string(evsTestEdited("past the chunk bound", bigByteCount, 100)),
	}), evsTestId("another client").String()+evsCommitterDomain, c1)
	if _, err := publisher.publish("main", &forged, func(args *EvsLocalPublishArgs) { args.OwnClient = func(Id) bool { return true } }); err != nil {
		t.Fatal(err)
	}
	forgedText, forgedBig := publisher.writer.entry(t, "a.txt"), publisher.writer.entry(t, "big.bin")
	if len(forgedBig.GetChain()) != 3 || !proto.Equal(forgedBig.GetChain()[1], firstBig.GetChain()[1]) {
		// the middle chunk the forged entry cites is one the next tree holds again, which a plan resting on that
		// entry would keep
		t.Fatal("the forged version keeps no middle chunk")
	}
	ref := publisher.ref("main")
	ref.tip = &c1
	publisher.mount.evsTip(ref.refId, c1)
	if _, err := publisher.publish("main", nil); err != nil {
		t.Fatal(err)
	}
	next := publisher.commit(map[string]string{
		"a.txt": text + "a change\n", "big.bin": string(evsTestEdited("past the chunk bound", bigByteCount, bigByteCount-100)),
	}, c1)
	tainted := publisher.taintsOf("a.txt", "big.bin")
	if _, err := publisher.publish("main", &next, func(args *EvsLocalPublishArgs) { args.Tainted = tainted }); err != nil {
		t.Fatal(err)
	}
	rewritten := publisher.writer.entry(t, "a.txt")
	if len(rewritten.GetChain()) != 1 || evsTestChainsShare(rewritten.GetChain(), forgedText.GetChain()) {
		t.Fatalf("a.txt written as a chain of %d", len(rewritten.GetChain()))
	}
	chunked := publisher.writer.entry(t, "big.bin")
	if len(chunked.GetChain()) != 3 || evsTestChainsShare(chunked.GetChain(), forgedBig.GetChain()) {
		t.Fatalf("big.bin's %d chunks, one kept from the forged version: %v", len(chunked.GetChain()), evsTestChainsShare(chunked.GetChain(), forgedBig.GetChain()))
	}
	content, _, err := publisher.writer.read(t, "big.bin")
	if err != nil || !bytes.Equal(content, evsTestEdited("past the chunk bound", bigByteCount, bigByteCount-100)) {
		t.Fatalf("big.bin read back: %v", err)
	}
}

// A rename whose removed side is tainted (8.2.4's chain row): the forged version left another blob in old/name.txt's
// entry, so the created path takes neither its file_id nor its chain, and its blob is uploaded again, where a rename
// uploads nothing (TestEvsLocalPublishRenameUploadsNothing). Device b applies the push and reads the file back.
func TestEvsLocalPublishARenameFromATaintedPathUploadsTheBlob(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	big := strings.Repeat("a large file that rides in a segment\n", 1024)
	c1 := publisher.commit(map[string]string{"old/name.txt": big, "other.txt": "o\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := publisher.stopAndDelete("main", c1, map[string]string{"old/name.txt": big + "forged\n", "other.txt": "o\n"}, nil)
	forged := publisher.writer.entry(t, "old/name.txt")
	uploads := len(publisher.writer.server.uploads)
	c2 := publisher.commit(map[string]string{"new/name.txt": big, "other.txt": "o\n"}, c1)
	if _, err := publisher.publish("main", &c2, func(args *EvsLocalPublishArgs) { args.Tainted = device.ref("main").Tainted }); err != nil {
		t.Fatal(err)
	}
	if len(publisher.writer.server.uploads) == uploads {
		t.Fatal("a rename from a tainted path uploaded nothing")
	}
	created := publisher.writer.entry(t, "new/name.txt")
	if evsTestChainsShare(created.GetChain(), forged.GetChain()) {
		t.Fatal("the created path cites the chain the forged version wrote")
	}
	device.replay("main")
	if ref := device.ref("main"); ref.StuckAt != 0 || !evsOidEqual(ref.Tip, &c2) || len(ref.Tainted) != 0 {
		t.Fatalf("device b %+v", ref)
	}
	if content := evsTestGit(t, device.mount.BareDir, "cat-file", "-p", hex.EncodeToString(c2[:])+":new/name.txt"); content != big {
		t.Fatal("the renamed file reads back otherwise")
	}
}

// A merged file at a tainted path (8.2.4's chain row): main's re-creation merges feature, whose entries hold both
// files main gains. mine.txt is cited whole from feature, a reuse item naming it; shared.txt, whose path on main the
// forged version wrote, is a checkpoint uploaded, with no reuse item. Device b, replaying feature as the source,
// applies the push.
func TestEvsLocalPublishAMergedFileAtATaintedPathIsACheckpoint(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	big := strings.Repeat("feature's large file, in a segment\n", 1024)
	mine := strings.Repeat("feature's own file, in a segment\n", 1024)
	m1 := publisher.commit(map[string]string{"shared.txt": "shared one\n", "other.txt": "o\n"})
	if _, err := publisher.publish("main", &m1); err != nil {
		t.Fatal(err)
	}
	f1 := publisher.commit(map[string]string{"shared.txt": big, "other.txt": "o\n", "mine.txt": mine}, m1)
	if _, err := publisher.publish("feature", &f1); err != nil {
		t.Fatal(err)
	}
	device := publisher.stopAndDelete("main", m1, map[string]string{"shared.txt": "forged\n", "other.txt": "o\n"}, nil)
	uploads := len(publisher.writer.server.uploads)
	merge := publisher.commit(map[string]string{"shared.txt": big, "other.txt": "o\n", "mine.txt": mine}, m1, f1)
	result, err := publisher.publish("main", &merge, func(args *EvsLocalPublishArgs) { args.Tainted = device.ref("main").Tainted })
	if err != nil {
		t.Fatal(err)
	}
	featureId := publisher.ref("feature").refId
	if len(result.Sources) != 1 || Id(result.Sources[0].GetRefId()) != featureId {
		t.Fatalf("the merge's sources %v", result.Sources)
	}
	reuseList := publisher.payload("main", result.Version).ReuseList
	mineTokens := publisher.writer.world.tokensAt("mine.txt", 1)
	if len(reuseList) != 1 || reuseList[0].RefId != featureId || !reuseList[0].TokenPath.Equal(mineTokens) {
		t.Fatalf("%d reuse items", len(reuseList))
	}
	if len(publisher.writer.server.uploads) == uploads {
		t.Fatal("the merged file at a tainted path uploaded nothing")
	}
	if chain := publisher.writer.entry(t, "shared.txt").GetChain(); len(chain) != 1 {
		t.Fatalf("shared.txt written as a chain of %d", len(chain))
	}
	device.replay("main")
	if ref := device.ref("main"); ref.StuckAt != 0 || !evsOidEqual(ref.Tip, &merge) || len(ref.Tainted) != 0 {
		t.Fatalf("device b %+v", ref)
	}
}

// A transport that counts the requests it carries.
type evsTestCountingTransport struct {
	inner     http.RoundTripper
	stateLock sync.Mutex
	count     int
}

func (self *evsTestCountingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	self.count += 1
	self.stateLock.Unlock()
	return self.inner.RoundTrip(request)
}

// The requests carried so far.
func (self *evsTestCountingTransport) requests() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.count
}

// A taint of another path epoch (8.5): main is stopped in epoch 1, and a path epoch commits before its DELETE, so a
// re-creation is in epoch 2, where every reader fails closed on the taint. The design device refuses with no request
// to evs, its client having seen the ref in epoch 2. A taint of an epoch the push is not in that this client's state
// cannot rule out, one above the ref's, is refused by the plan once it read the head, before anything is sent.
func TestEvsLocalPublishRefusesATaintOfAnotherEpochBeforeAnyRequest(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"a.txt": "a\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	device := publisher.stopAndDelete("main", c1, map[string]string{"a.txt": "forged\n"}, func() {
		publisher.writer.gkm.newest = 2
		publisher.writer.world.cutOverTo(2)
	})
	tainted := device.ref("main").Tainted
	if len(tainted) != 1 || tainted[0].Epoch != 1 {
		t.Fatalf("taints %v", tainted)
	}
	client := publisher.writer.test.client
	counting := &evsTestCountingTransport{inner: client.args.Transport}
	client.args.Transport = counting
	client.http.transport = wrapSidecarApiTransport(counting)
	next := publisher.commit(map[string]string{"a.txt": "a again\n"}, c1)
	posted, uploads := publisher.posted(), len(publisher.writer.server.uploads)
	if _, err := publisher.publish("main", &next, func(args *EvsLocalPublishArgs) { args.Tainted = tainted }); !errors.Is(err, ErrEvsGitTaintedPath) ||
		counting.requests() != 0 {
		t.Fatalf("a taint of epoch 1: %v, %d requests", err, counting.requests())
	}
	above := []EvsTaintedPath{{Epoch: 3, Key: tainted[0].Key}}
	if _, err := publisher.publish("main", &next, func(args *EvsLocalPublishArgs) { args.Tainted = above }); !errors.Is(err, ErrEvsGitTaintedPath) ||
		counting.requests() == 0 || publisher.posted() != posted || len(publisher.writer.server.uploads) != uploads {
		t.Fatalf("a taint of epoch 3: %v, %d requests", err, counting.requests())
	}
}

// A ref deleted with no version refused holds no taint, and its re-creation plans as it did: a.txt's change is a diff
// on the entry that stands, citing its chain.
func TestEvsLocalPublishARecreationWithNoTaintPlansAsItDid(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	text := strings.Repeat("a line of a.txt that a diff rests on\n", 64)
	c1 := publisher.commit(map[string]string{"a.txt": text, "b.txt": "b\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	standing := publisher.writer.entry(t, "a.txt")
	if _, err := publisher.publish("main", nil); err != nil {
		t.Fatal(err)
	}
	c2 := publisher.commit(map[string]string{"a.txt": text + "one more line\n", "b.txt": "b\n"}, c1)
	if _, err := publisher.publish("main", &c2, func(args *EvsLocalPublishArgs) { args.Tainted = nil }); err != nil {
		t.Fatal(err)
	}
	chain := publisher.writer.entry(t, "a.txt").GetChain()
	if len(chain) != len(standing.GetChain())+1 || !proto.Equal(chain[0], standing.GetChain()[0]) {
		t.Fatalf("a.txt's chain of %d on %d", len(chain), len(standing.GetChain()))
	}
	if _, exported := publisher.export("main"); exported.Refs[0].Tip != c2 {
		t.Fatalf("exported %+v", exported.Refs[0])
	}
}

// EVS1-M6-06's writer tests (DESIGN-DETAILS 8.6's git-to-evs row as amended for section 16 and QD-801), on a device held
// to agents/build and docs/inner: publish's own check, before anything is planned, sealed or sent.

// The stand-in's sent statements and uploads, and the reads it served: what a refusal before any request leaves as it
// was.
func (self *evsTestGitRules) requests() [3]int {
	statements, uploads := self.publisher.writer.server.sentCounts()
	world := self.publisher.writer.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	return [3]int{statements, uploads, world.reads}
}

// EVS_PREFIX_RULE's detail and path, empty for any other error.
func evsTestPrefixRefusal(err error) (EvsPrefixDetail, string) {
	var ruleErr *EvsPrefixRuleError
	if errors.As(err, &ruleErr) {
		return ruleErr.Detail, ruleErr.Path
	}
	return "", ""
}

// A held device's update that changes a file outside its prefixes ends with EVS_PREFIX_RULE, detail refused, naming
// the first file in the tree reader's order, with no request to evs; one under its prefixes, and the same change by a
// device the set names for every path, publish; and an owned ref of the held device asks nothing.
func TestEvsLocalPublishPrefixRefusesAFileOutsideBeforeAnyRequest(t *testing.T) {
	rules := newEvsTestGitRules(t)
	c1 := rules.commitAs(rules.admin, map[string]string{"README": "readme\n", "agents/build/out": "built\n"})
	rules.mustPublish(rules.admin, false, "main", &c1)
	outside := rules.commitAs(rules.held, map[string]string{"README": "changed\n", "agents/build/out": "built two\n", "src/x": "x\n"}, c1)
	before := rules.requests()
	_, err := rules.publishAs(rules.held, false, "main", &outside)
	if detail, path := evsTestPrefixRefusal(err); detail != EvsPrefixDetailRefused || path != "README" || !errors.Is(err, ErrEvsPrefixRule) || strings.Contains(err.Error(), "README") {
		t.Fatalf("a file outside: %v", err)
	}
	if after := rules.requests(); after != before {
		t.Fatalf("requests %v, before %v", after, before)
	}
	under := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "built two\n"}, c1)
	rules.mustPublish(rules.held, false, "main", &under)
	byAdmin := rules.commitAs(rules.admin, map[string]string{"README": "changed\n", "agents/build/out": "built two\n", "src/x": "x\n"}, under)
	rules.drawn = nil
	rules.mustPublish(rules.admin, false, "main", &byAdmin)
	if len(rules.drawn) != 0 {
		t.Fatalf("a device named for every path drew %q", rules.drawn)
	}
	own := rules.ownedRef(rules.held, "scratch")
	mine := rules.commitAs(rules.held, map[string]string{"src/anything": "x\n"}, c1)
	rules.mustPublish(rules.held, false, own, &mine)
	if len(rules.drawn) != 0 {
		t.Fatalf("an owned ref drew %q", rules.drawn)
	}
}

// A held device's new branch takes its base from the shared branches alone, on every parent line: its work of two
// commits merged main's newer tip on a second-parent line, so main at that version is chosen though its own branch,
// which the first-parent walk reaches first, leaves fewer commits; the branch is measured from main's tree and publishes. With no shared branch among its ancestors
// the branch is measured from nothing: refused with detail base and the first file outside, with no request, and
// published where every file of its tree lies under the prefixes. A device the set names for every path keeps the
// nearest base and draws no path.
func TestEvsLocalPublishPrefixHeldDeviceBase(t *testing.T) {
	rules := newEvsTestGitRules(t)
	c1 := rules.commitAs(rules.admin, map[string]string{"README": "readme\n", "agents/build/out": "built\n"})
	rules.mustPublish(rules.admin, false, "main", &c1)
	c2 := rules.commitAs(rules.admin, map[string]string{"README": "readme two\n", "agents/build/out": "built\n"}, c1)
	rules.mustPublish(rules.admin, false, "main", &c2)
	own := rules.ownedRef(rules.held, "work")
	w1 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "built\n", "agents/build/w": "w\n"}, c1)
	w2 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "built\n", "agents/build/w": "w two\n"}, w1)
	rules.mustPublish(rules.held, false, own, &w2)
	merged, _ := rules.publisher.mount.history.commit(rules.publisher.tree(map[string]string{"README": "readme two\n", "agents/build/out": "built\n", "agents/build/w": "w two\n"}),
		rules.clientOf(rules.held).String()+evsCommitterDomain, w2, c2)
	mainId := rules.publisher.ref("main").refId
	ownId := rules.publisher.ref(own).refId
	// the first-parent walk, which a device not held takes, finds its own branch nearer
	rules.publisher.mount.sync()
	nearest, err := rules.publisher.mount.repo.overlayBase(context.Background(), evsTestId("any ref"), merged, rules.publisher.state, 100)
	if err != nil || nearest == nil || nearest.RefId != ownId {
		t.Fatalf("the nearest base %+v %v", nearest, err)
	}
	feature := rules.mustPublish(rules.held, false, "feature", &merged)
	if feature.Base == nil || Id(feature.Base.GetRefId()) != mainId || feature.Base.GetVersion() != 2 {
		t.Fatalf("feature's base %v", feature.Base)
	}
	// no shared branch among its ancestors: measured from nothing
	orphan := rules.commitAs(rules.held, map[string]string{"agents/build/y": "y\n", "docs/inner/z": "z\n", "src/x": "x\n"})
	before := rules.requests()
	_, err = rules.publishAs(rules.held, false, "orphan", &orphan)
	if detail, path := evsTestPrefixRefusal(err); detail != EvsPrefixDetailBase || path != "src/x" {
		t.Fatalf("an orphan with a file outside: %v", err)
	}
	if after := rules.requests(); after != before {
		t.Fatalf("requests %v, before %v", after, before)
	}
	inside := rules.commitAs(rules.held, map[string]string{"agents/build/y": "y\n", "docs/inner/z": "z\n"})
	if result := rules.mustPublish(rules.held, false, "inside", &inside); result.Base != nil {
		t.Fatalf("an orphan under the prefixes has the base %v", result.Base)
	}
	// the admin keeps the nearest base, its own branch, and draws no path
	adminOwn := rules.ownedRef(rules.admin, "work")
	a1 := rules.commitAs(rules.admin, map[string]string{"README": "readme two\n", "agents/build/out": "built\n", "src/a": "a\n"}, c2)
	rules.mustPublish(rules.admin, false, adminOwn, &a1)
	rules.drawn = nil
	adminBranch := rules.mustPublish(rules.admin, false, "admin-branch", &a1)
	if adminBranch.Base == nil || Id(adminBranch.Base.GetRefId()) != rules.publisher.ref(adminOwn).refId || len(rules.drawn) != 0 {
		t.Fatalf("the admin's branch: base %v, drew %q", adminBranch.Base, rules.drawn)
	}
}

// A held device names its tag's proof first among the sources: a tag of main's tip carries nothing; a tag of a tip
// that a forced update dropped names that version and carries the commit again. A tag of a commit no shared branch
// held as its tip, its own unpublished commit or the middle commit of a push to main, is measured from nothing and
// refused with detail tag before any request; the admin tags the same commits with no proof named.
func TestEvsLocalPublishPrefixHeldDeviceTags(t *testing.T) {
	rules := newEvsTestGitRules(t)
	c1 := rules.commitAs(rules.admin, map[string]string{"README": "readme\n", "agents/build/out": "built\n"})
	rules.mustPublish(rules.admin, false, "main", &c1)
	h2 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "built two\n"}, c1)
	rules.mustPublish(rules.held, false, "main", &h2)
	mainId := rules.publisher.ref("main").refId
	tip := rules.mustPublish(rules.held, false, "refs/tags/tip", &h2)
	if len(tip.Sources) != 1 || Id(tip.Sources[0].GetRefId()) != mainId || tip.Sources[0].GetVersion() != 2 || len(tip.Commits) != 0 {
		t.Fatalf("a tag of main's tip: sources %v, carried %d", tip.Sources, len(tip.Commits))
	}
	// main gains h3, then the admin forces it back to h2: h3 is a past tip no evs tip reaches
	h3 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "built three\n"}, h2)
	rules.mustPublish(rules.held, false, "main", &h3)
	rules.mustPublish(rules.admin, false, "main", &h2)
	dropped := rules.mustPublish(rules.held, false, "refs/tags/dropped", &h3)
	if len(dropped.Sources) == 0 || Id(dropped.Sources[0].GetRefId()) != mainId || dropped.Sources[0].GetVersion() != 3 || len(dropped.Commits) != 1 {
		t.Fatalf("a tag of a dropped tip: sources %v, carried %d", dropped.Sources, len(dropped.Commits))
	}
	// no proof: the device's own unpublished commit, and the middle commit of a push of three
	unpublished := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "unpublished\n"}, c1)
	m1 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "m1\n"}, h2)
	m2 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "m2\n"}, m1)
	m3 := rules.commitAs(rules.held, map[string]string{"README": "readme\n", "agents/build/out": "m3\n"}, m2)
	rules.mustPublish(rules.held, false, "main", &m3)
	for name, commit := range map[string]EvsGitOid{"refs/tags/unpublished": unpublished, "refs/tags/middle": m2} {
		before := rules.requests()
		_, err := rules.publishAs(rules.held, false, name, &commit)
		if detail, path := evsTestPrefixRefusal(err); detail != EvsPrefixDetailTag || path != "README" {
			t.Fatalf("%s: %v", name, err)
		}
		if after := rules.requests(); after != before {
			t.Fatalf("%s: requests %v, before %v", name, after, before)
		}
	}
	rules.drawn = nil
	rules.mustPublish(rules.admin, false, "refs/tags/middle", &m2)
	if len(rules.drawn) != 0 {
		t.Fatalf("the admin's tag drew %q", rules.drawn)
	}
	// a device replays the tags, each passing on its proof, and main, whose FORCE by the admin is outside the rules
	device := rules.device("device b")
	for _, name := range []string{"refs/tags/tip", "refs/tags/dropped", "refs/tags/middle", "main"} {
		device.replay(name)
		if ref := device.ref(name); ref.StuckAt != 0 || ref.Tip == nil {
			t.Fatalf("%s: %+v", name, ref)
		}
	}
	if ref := device.ref("main"); ref.Version != 5 || *ref.Tip != m3 {
		t.Fatalf("main past the FORCE: %+v", ref)
	}
}

// A git push while an import takes the ref back below the version the push is built on, after its plan read the ref's
// head and before it has the content of the file it changes: the push is planned again and refused as one whose tip
// moved, which has the person fetch first, with nothing sent. It ended as a stale read.
func TestEvsLocalPublishPlansAgainAfterAnImport(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	writer := publisher.writer
	writer.countRangesAsked(t)
	world, client := writer.world, writer.test.client
	c1 := publisher.commit(map[string]string{"a.txt": "in the export\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	export := world.snapshot()
	version, chain := world.head()
	// past what an entry holds inline, so the next push's plan asks for it in a round of its own
	c2 := publisher.commit(map[string]string{"a.txt": string(evsReadWorkingSetContent("after the export", 256*1024))}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	segmentId := evsTestVersionlessId(t, world, "a.txt")
	c3 := publisher.commit(map[string]string{"a.txt": "after the import\n"}, c2)
	posted := publisher.posted()
	var fetched atomic.Bool
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		if len(read.GetRanges()) == 0 || !fetched.CompareAndSwap(false, true) {
			return
		}
		world.restore(export)
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			delete(world.segments, segmentId)
		}()
		// as another call of the client settles the import (settleImport)
		pin := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}
		if err := client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), writer.test.clock.Now(), 1); err != nil {
			t.Error(err)
		}
		client.forgetRefHead(world.repoId, world.refId, version)
	}
	if _, err := publisher.publish("main", &c3); !errors.Is(err, ErrEvsGitTipMoved) || !fetched.Load() {
		t.Errorf("the push: %v, the content of what it changes fetched %t", err, fetched.Load())
	}
	if got := publisher.posted() - posted; got != 0 {
		t.Errorf("%d pushes sent", got)
	}
	if alarms := writer.test.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

// A publisher whose main stands on a commit past an export, version 2, while the store in use holds the export and what
// another device pushed after it, pushCount versions. The publisher's client is the one that made the commit, its import
// settled, or, where fell is false, the other device, whose pin of main never fell. Answers the commit.
func evsLocalPublishTestLostBase(t *testing.T, pushCount int, fell bool) (*evsTestPublisher, EvsGitOid) {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	writer := publisher.writer
	world := writer.world
	c1 := publisher.commit(map[string]string{"a.txt": "in the export\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	export := world.snapshot()
	version, chain := world.head()
	lost := publisher.commit(map[string]string{"a.txt": "after the export\n"}, c1)
	if _, err := publisher.publish("main", &lost); err != nil {
		t.Fatal(err)
	}
	// as the replay that applied it did, which raises the pin of main to it
	if _, err := writer.repo.readHeadAlone(t.Context(), world.refId, true); err != nil {
		t.Fatal(err)
	}
	own, ownRepo, ownState, base := writer.test, writer.repo, publisher.state, *publisher.ref("main")

	evsLocalReseededTestLose(t, publisher, export, c1)
	tip := c1
	for index := range pushCount {
		tip = publisher.commit(map[string]string{"a.txt": "in the export\n", "c.txt": fmt.Sprintf("another device's push %d\n", index)}, tip)
		if _, err := publisher.publish("main", &tip); err != nil {
			t.Fatal(err)
		}
	}
	if fell {
		writer.test, writer.repo = own, ownRepo
		evsLocalPublishTestSettle(t, publisher, version, chain)
	}
	publisher.state = ownState
	*publisher.ref("main") = base
	publisher.mount.evsTip(base.refId, lost)
	return publisher, lost
}

// Has the publisher's client settle an import that ends main at version with chain (settleImport).
func evsLocalPublishTestSettle(t *testing.T, publisher *evsTestPublisher, version uint64, chain [sha256.Size]byte) {
	t.Helper()
	world, test := publisher.writer.world, publisher.writer.test
	pin := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}
	if err := test.client.pins.lowerByReseed(pin, evsTestId("migration").Bytes(), test.clock.Now(), 1); err != nil {
		t.Error(err)
	}
	test.client.forgetRefHead(world.repoId, world.refId, version)
}

// Calls before ahead of the publisher's client's first read of evs's log from now on.
func evsLocalPublishTestBeforeLog(publisher *evsTestPublisher, before func()) {
	var once sync.Once
	server := publisher.writer.server
	publisher.writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{
		handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if evsTestIsLog(request) {
				once.Do(before)
			}
			server.ServeHTTP(writer, request)
		}),
	})
}

// A git push of a ref whose base an import took, once the store in use has gone on past the base's version, is refused as
// one whose tip moved, which has the person fetch first: nothing is sent, and nothing alarms. The versions were walked
// from the lost base's chain, which they do not follow, and the push ended in a version rule alarm.
func TestEvsLocalPublishPastABaseAnImportTook(t *testing.T) {
	publisher, lost := evsLocalPublishTestLostBase(t, 2, true)
	next := publisher.commit(map[string]string{"a.txt": "after the export\n", "b.txt": "on the lost commit\n"}, lost)
	posted := publisher.posted()
	if _, err := publisher.publish("main", &next); !errors.Is(err, ErrEvsGitTipMoved) {
		t.Errorf("the push: %v", err)
	}
	if got := publisher.posted() - posted; got != 0 {
		t.Errorf("%d pushes sent", got)
	}
	if alarms := publisher.writer.test.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

// An import that takes the base after the push's plan read a head past it, and before the versions between are read, is
// judged at the head of the store in use: the tip moved, nothing is sent and nothing alarms.
func TestEvsLocalPublishJudgesAgainAfterAnImport(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	publish := func(files map[string]string, parents ...EvsGitOid) EvsGitOid {
		t.Helper()
		oid := publisher.commit(files, parents...)
		if _, err := publisher.publish("main", &oid); err != nil {
			t.Fatal(err)
		}
		return oid
	}
	own, ownRepo, ownState := publisher.writer.test, publisher.writer.repo, publisher.state
	c1 := publish(map[string]string{"a.txt": "in the export\n"})
	export := world.snapshot()
	version, chain := world.head()
	lost := publish(map[string]string{"a.txt": "after the export\n"}, c1)
	base := *publisher.ref("main")
	publish(map[string]string{"a.txt": "after the export, again\n"}, lost)
	before := world.snapshot()

	evsLocalReseededTestLose(t, publisher, export, c1)
	publish(map[string]string{"a.txt": "in the store in use, again\n"}, publish(map[string]string{"a.txt": "in the store in use\n"}, c1))
	inUse := world.snapshot()

	world.restore(before)
	publisher.writer.test, publisher.writer.repo, publisher.state = own, ownRepo, ownState
	*publisher.ref("main") = base
	publisher.mount.evsTip(base.refId, lost)
	next := publisher.commit(map[string]string{"a.txt": "after the export\n", "b.txt": "on the lost commit\n"}, lost)
	posted, settled := publisher.posted(), false
	evsLocalPublishTestBeforeLog(publisher, func() {
		world.restore(inUse)
		evsLocalPublishTestSettle(t, publisher, version, chain)
		settled = true
	})
	if _, err := publisher.publish("main", &next); !errors.Is(err, ErrEvsGitTipMoved) || !settled {
		t.Errorf("the push: %v, the import settled %t", err, settled)
	}
	if got := publisher.posted() - posted; got != 0 {
		t.Errorf("%d pushes sent", got)
	}
	if alarms := own.alarms(); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}

// Versions that do not follow a push's base are refused with a version rule alarm, and never as a tip that moved, where
// no pin of the ref fell, and where one fell before the base was applied and the log evs serves is not the head's.
func TestEvsLocalPublishAlarmsOnAHistoryItsBaseIsNotOf(t *testing.T) {
	check := func(label string, publisher *evsTestPublisher, next EvsGitOid) {
		t.Helper()
		posted := publisher.posted()
		if _, err := publisher.publish("main", &next); !errors.Is(err, ErrEvsChainBroken) || errors.Is(err, ErrEvsGitTipMoved) {
			t.Errorf("%s: the push: %v", label, err)
		}
		if got := publisher.posted() - posted; got != 0 {
			t.Errorf("%s: %d pushes sent", label, got)
		}
		if alarms := publisher.writer.test.alarms(); len(alarms) != 1 || alarms[0].EvsAlarm != SidecarEvsAlarmVersionRule {
			t.Errorf("%s: alarms %v", label, alarms)
		}
	}
	publisher, lost := evsLocalPublishTestLostBase(t, 2, false)
	check("no pin fell", publisher, publisher.commit(map[string]string{"a.txt": "after the export\n", "b.txt": "on the lost commit\n"}, lost))

	publisher = newEvsTestPublisher(t)
	world := publisher.writer.world
	publish := func(content string, parents ...EvsGitOid) EvsGitOid {
		t.Helper()
		oid := publisher.commit(map[string]string{"a.txt": content}, parents...)
		if _, err := publisher.publish("main", &oid); err != nil {
			t.Fatal(err)
		}
		return oid
	}
	c1 := publish("in the export\n")
	export := world.snapshot()
	version, chain := world.head()
	publish("after the export, again\n", publish("after the export\n", c1))
	before := world.snapshot()
	world.restore(export)
	evsLocalPublishTestSettle(t, publisher, version, chain)
	publisher.apply("main", version, &c1)
	c2 := publish("in the store in use\n", c1)
	base := *publisher.ref("main")
	publish("in the store in use, again\n", c2)
	*publisher.ref("main") = base
	evsLocalPublishTestBeforeLog(publisher, func() { world.restore(before) })
	check("the pin fell before the base", publisher, publisher.commit(map[string]string{"a.txt": "in the store in use\n", "b.txt": "a sibling\n"}, c2))
}

// A git push of a ref whose base went, where the store in use holds another push at the base's own version, is refused as
// one whose tip moved, with nothing sent, whether this device settled the import or never knew of the base. It was sent
// with the lost commit as its old tip and committed, and every reader stopped at it.
func TestEvsLocalPublishOnAVersionMadeAgainAfterAnImport(t *testing.T) {
	for _, fell := range []bool{true, false} {
		publisher, lost := evsLocalPublishTestLostBase(t, 1, fell)
		next := publisher.commit(map[string]string{"a.txt": "after the export\n", "b.txt": "on the lost commit\n"}, lost)
		posted := publisher.posted()
		if _, err := publisher.publish("main", &next); !errors.Is(err, ErrEvsGitTipMoved) {
			t.Errorf("the pin fell %t: the push: %v", fell, err)
		}
		if got := publisher.posted() - posted; got != 0 {
			t.Errorf("the pin fell %t: %d pushes sent", fell, got)
		}
		if alarms := publisher.writer.test.alarms(); len(alarms) != 0 {
			t.Errorf("the pin fell %t: alarms %v", fell, alarms)
		}
	}
}
