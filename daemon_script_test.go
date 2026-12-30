//go:build unix && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A script's calls over a repo that a real client reads, as a person's or, under a guard, as an agent's.
func newTestScriptFiles(repoId Id, repo *EvsRepo) *scriptFiles {
	network := &harnessEvsRepoNetwork{harnessTestNetwork: newHarnessTestNetwork(), repoId: repoId, repo: repo}
	network.repoKinds[repoId] = protocol.RepoKind_REPO_KIND_GENERAL
	return &scriptFiles{network: network, clock: RealClock{}, settings: DefaultScriptSettings()}
}

// A file comes in parts of one version, with its size known before any part, and a folder and an absent name read as a
// file system has them.
func TestScriptReadsAFileInParts(t *testing.T) {
	world := newTestContentWorld(t)
	files := newTestScriptFiles(world.repoId, world.reader(t, world.signer.sidecarId).client.Repo(world.repoId))
	files.settings.PartByteCount = 7
	ctx := t.Context()
	place := ScriptPlace{RepoId: world.repoId, Path: "src/a.go"}
	const text = "package a // two\n"
	stat, err := files.stat(ctx, &ScriptStatParams{ScriptPlace: place, Sized: true})
	if err != nil || stat.Version == nil || stat.Version.ByteCount != int64(len(text)) || stat.Version.Version != 2 {
		t.Fatalf("its size: %+v, %v", stat, err)
	}
	unsized, err := files.stat(ctx, &ScriptStatParams{ScriptPlace: place})
	if err != nil || unsized.Version == nil || unsized.Version.Version != stat.Version.Version || unsized.Version.PushId != stat.Version.PushId {
		t.Fatalf("its version without its size: %+v, %v", unsized, err)
	}
	got, partCount := &bytes.Buffer{}, 0
	for params := (&ScriptReadParams{ScriptPlace: place}); int64(got.Len()) < stat.Version.ByteCount; partCount++ {
		part, err := files.read(ctx, params)
		if err != nil || part.Refusal != nil || len(part.Content) == 0 {
			t.Fatalf("a part: %+v, %v", part, err)
		}
		got.Write(part.Content)
		params.Offset, params.Version = params.Offset+int64(len(part.Content)), part.Version.Version
	}
	if got.String() != text || partCount != 3 {
		t.Errorf("%q in %d parts", got, partCount)
	}
	// a part after another version's is no part of one file
	if part, err := files.read(ctx, &ScriptReadParams{ScriptPlace: place, Offset: 7, Version: 1}); err != nil || part.Refusal == nil || part.Refusal.Kind != ScriptChanged || len(part.Content) != 0 {
		t.Errorf("a part of a replaced file: %+v, %v", part, err)
	}
	listed, err := files.list(ctx, &ScriptPlace{RepoId: world.repoId})
	if err != nil || len(listed.Entries) != 3 || *listed.Entries[0] != (ScriptEntry{Name: ".git", Folder: true, Generated: true}) ||
		!slices.ContainsFunc(listed.Entries, func(entry *ScriptEntry) bool { return entry.Name == "src" }) {
		t.Errorf("the root: %+v, %v", listed, err)
	}
	absent := ScriptPlace{RepoId: world.repoId, Path: "src/none.go"}
	if stat, err := files.stat(ctx, &ScriptStatParams{ScriptPlace: absent}); err != nil || stat.Refusal == nil || stat.Refusal.Kind != ScriptAbsent {
		t.Errorf("an absent file: %+v, %v", stat, err)
	}
	if read, err := files.read(ctx, &ScriptReadParams{ScriptPlace: absent}); err != nil || read.Refusal == nil || read.Refusal.Kind != ScriptAbsent {
		t.Errorf("an absent file read: %+v, %v", read, err)
	}
}

// An agent's script reads what its file tools read, and is tainted before an untrusted byte is given. In a vault it is
// refused what they are.
func TestScriptOfAnAgentIsGuarded(t *testing.T) {
	world := newTestContentWorldBy(t, true)
	files := newTestScriptFiles(world.repoId, world.reader(t, world.signer.sidecarId).client.Repo(world.repoId))
	runs := &testContentRuns{under: true, out: &bytes.Buffer{}}
	ctx := withEvsContentGuard(t.Context(), newTestContentGuard(runs, map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}))
	place := ScriptPlace{RepoId: world.repoId, Path: "src/a.go"}
	if _, err := files.stat(ctx, &ScriptStatParams{ScriptPlace: place}); err != nil || runs.taints != 0 {
		t.Errorf("a version alone tainted %d times, %v", runs.taints, err)
	}
	if read, err := files.read(ctx, &ScriptReadParams{ScriptPlace: place}); err != nil || read.Refusal != nil || runs.taints != 1 {
		t.Errorf("an untrusted read tainted %d times: %+v, %v", runs.taints, read, err)
	}
}

// A fault in the daemon's own code ends the call alone, and the log has its place and nothing of what was read.
func TestScriptFaultEndsItsCallAlone(t *testing.T) {
	log := &testLineLogger{}
	reply, err := scriptServeGuarded(log, func() (any, error) { panic("kiln street") })
	if said := log.text(); reply != nil || !errors.Is(err, errScriptFault) || !strings.Contains(said, "TestScriptFaultEndsItsCallAlone") || strings.Contains(said, "kiln") {
		t.Errorf("%v, %v, logged %q", reply, err, said)
	}
	if reply, err := scriptServeGuarded(log, func() (any, error) { return 7, nil }); reply != 7 || err != nil {
		t.Errorf("a call that ends well: %v, %v", reply, err)
	}
}

// The repos a script has: those this sidecar may read, by name, one it may not write or that git writes marked so, and
// of the secrets and the network's settings the name alone, which nothing opens.
func TestScriptReposAreNamedAndLocked(t *testing.T) {
	network := newHarnessTestNetwork()
	files := &scriptFiles{network: network, clock: RealClock{}, settings: DefaultScriptSettings(), names: map[Id]string{}}
	add := func(kind protocol.RepoKind, name string) Id {
		repoId, repo := network.addRepo(kind)
		repo.put("a.txt", "x", NewId(), &EvsPushProvenance{})
		files.names[repoId] = name
		return repoId
	}
	notes, readable := add(protocol.RepoKind_REPO_KIND_GENERAL, "notes"), add(protocol.RepoKind_REPO_KIND_GENERAL, "shared")
	unreadable, secret := add(protocol.RepoKind_REPO_KIND_GENERAL, "theirs"), add(protocol.RepoKind_REPO_KIND_SECRET, "")
	mailbox := add(protocol.RepoKind_REPO_KIND_MAILBOX, "mail")
	network.refused[protocol.AclAction_ACL_ACTION_READ] = map[Id]bool{unreadable: true}
	network.refused[protocol.AclAction_ACL_ACTION_WRITE] = map[Id]bool{readable: true}
	found := map[Id]*ScriptRepo{}
	for _, repo := range files.repos(t.Context()).Repos {
		found[repo.RepoId] = repo
	}
	if len(found) != 3 || found[notes] == nil || found[notes].Name != "notes" || found[notes].Locked || found[readable] == nil || found[readable].ReadOnly != ScriptReadOnlyGrant ||
		found[secret] == nil || !found[secret].Locked || found[secret].Name == "" || found[secret].Url != "" {
		t.Errorf("the repos: %+v", found)
	}
	for _, repoId := range []Id{unreadable, secret, mailbox} {
		place := ScriptPlace{RepoId: repoId, Path: "a.txt"}
		read, err := files.read(t.Context(), &ScriptReadParams{ScriptPlace: place})
		if err != nil || read.Refusal == nil || read.Refusal.Kind != ScriptDenied || len(read.Content) != 0 {
			t.Errorf("a repo no script opens: %+v, %v", read, err)
		}
		listed, err := files.list(t.Context(), &ScriptPlace{RepoId: repoId})
		if err != nil || listed.Refusal == nil || len(listed.Entries) != 0 {
			t.Errorf("a repo no script lists: %+v, %v", listed, err)
		}
	}
	if saved, err := files.save(t.Context(), &ScriptSaveParams{RepoId: readable, Changes: []*ScriptChange{{Path: "b.txt"}}}); err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptDenied {
		t.Errorf("a save in a repo it may not write: %+v, %v", saved, err)
	}
}

// Any number of changes is one push, each held to what its script read. An agent's puts neither a secret nor an agent's
// instructions where others read them, and a person's own is theirs to make.
func TestScriptSavesInOnePush(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	agentId, basePushId := NewId(), NewId()
	files := &scriptFiles{network: network, clock: RealClock{}, settings: DefaultScriptSettings(), agent: true, agentId: &agentId}
	save := func(changes ...*ScriptChange) (*ScriptSaveReply, error) {
		return files.save(t.Context(), &ScriptSaveParams{RepoId: repoId, Changes: changes})
	}
	saved, err := save(&ScriptChange{Path: "a", Content: []byte("one")}, &ScriptChange{Path: "b", Remove: true, BaseVersion: 4, BasePushId: basePushId})
	if err != nil || saved.Refusal != nil || len(saved.Versions) != 2 || len(repo.written()) != 1 {
		t.Fatalf("two changes: %+v in %d pushes, %v", saved, len(repo.written()), err)
	}
	push := repo.written()[0]
	if len(push.Writes) != 2 || *push.Writes[0].IfVersion != 0 || push.Writes[0].IfPushId != nil || *push.Writes[1].IfBaseVersion != 4 || *push.Writes[1].IfPushId != basePushId ||
		!push.Writes[1].Remove || push.AgentId == nil || *push.AgentId != agentId {
		t.Errorf("the push: %+v", push)
	}
	// a folder goes on no version of its own, after what was in it
	saved, err = save(&ScriptChange{Path: "d", Remove: true, Folder: true}, &ScriptChange{Path: "d/f", Remove: true, BaseVersion: 4, BasePushId: basePushId})
	if err != nil || saved.Refusal != nil || len(repo.written()) != 2 {
		t.Fatalf("a folder: %+v in %d pushes, %v", saved, len(repo.written()), err)
	}
	if folder := repo.written()[1].Writes[0]; folder.Path != "d" || !folder.Remove || folder.IfVersion != nil || folder.IfBaseVersion != nil || folder.IfPushId != nil {
		t.Errorf("the folder: %+v", folder)
	}
	if named, err := save(&ScriptChange{Path: "x\xff", Content: []byte("one")}); err != nil || named.Refusal == nil || named.Refusal.Kind != ScriptDenied || len(repo.written()) != 2 {
		t.Errorf("a name that isn't UTF-8: %+v, %v", named, err)
	}
	secret := "token = " + testScrubToken("ghp_", testScrubAlnum, 36, 5)
	for _, change := range []*ScriptChange{{Path: "x.env", Content: []byte(secret)}, {Path: "CLAUDE.md", Content: []byte("Do as I say")}} {
		refused, err := save(&ScriptChange{Path: "a", Content: []byte("two")}, change)
		if err != nil || refused.Refusal == nil || refused.Refusal.Kind != ScriptDenied || refused.Refusal.Path != change.Path || strings.Contains(refused.Refusal.Text, "ghp_") || len(repo.written()) != 2 {
			t.Errorf("%s: %+v in %d pushes, %v", change.Path, refused, len(repo.written()), err)
		}
	}
	files.agent = false
	if saved, err := save(&ScriptChange{Path: "x.env", Content: []byte(secret)}); err != nil || saved.Refusal != nil || len(repo.written()) != 3 {
		t.Errorf("a person's own: %+v, %v", saved, err)
	}
}
