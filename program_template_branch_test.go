//go:build !ios_extension && !sidecar_http

// The branch a template's run keeps, built over a repository in memory whose guest may lie.
package sidecar

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// When the tests' branches are committed, a time git can write.
var templateTestCommitted = time.Unix(1_797_206_400, 0)

// One stored object.
type templateTestObject struct {
	kind    string
	content []byte
}

// A member's repository: objects by id and branches by name. swap answers other bytes for an id.
type templateTestRepository struct {
	objects map[string]templateTestObject
	refs    map[string]string
	swap    map[string][]byte
	kept    int
}

var _ ProgramTemplateRepositoryGuest = (*templateTestRepository)(nil)

// An empty repository.
func newTemplateTestRepository() *templateTestRepository {
	return &templateTestRepository{objects: map[string]templateTestObject{}, refs: map[string]string{}, swap: map[string][]byte{}}
}

// Keeps the object under its real id.
func (self *templateTestRepository) add(kind string, content []byte) EvsGitOid {
	oid := evsGitObjectOid(kind, content)
	self.objects[oid.String()] = templateTestObject{kind: kind, content: content}
	return oid
}

// The object, or the other bytes swapped in for it.
func (self *templateTestRepository) TemplateObject(ctx context.Context, checkout ProgramTemplateCheckout, oid string) (string, []byte, error) {
	object, ok := self.objects[oid]
	if !ok {
		return "", nil, errors.New("no object " + oid)
	}
	if swapped, ok := self.swap[oid]; ok {
		return object.kind, swapped, nil
	}
	return object.kind, slices.Clone(object.content), nil
}

// Unpacks the branch's objects and moves it from its old head.
func (self *templateTestRepository) KeepTemplateBranch(ctx context.Context, checkout ProgramTemplateCheckout, branch *ProgramTemplateBranch) error {
	if self.refs[branch.Name] == branch.Head {
		return nil
	}
	if self.refs[branch.Name] != branch.Old {
		return errors.New("the branch moved")
	}
	objects, err := templateTestUnpack(branch.Pack)
	if err != nil {
		return err
	}
	for _, object := range objects {
		self.add(object.kind, object.content)
	}
	if _, ok := self.objects[branch.Head]; !ok {
		return errors.New("the pack has no head")
	}
	self.refs[branch.Name] = branch.Head
	self.kept++
	return nil
}

// The whole objects of a version 2 pack.
func templateTestUnpack(pack []byte) ([]templateTestObject, error) {
	if len(pack) < 32 || string(pack[:4]) != "PACK" || binary.BigEndian.Uint32(pack[4:8]) != 2 {
		return nil, errors.New("not a version 2 pack")
	}
	reader := bufio.NewReader(bytes.NewReader(pack[12:]))
	objects := []templateTestObject{}
	for range binary.BigEndian.Uint32(pack[8:12]) {
		first, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		for next := first; next&0x80 != 0; {
			if next, err = reader.ReadByte(); err != nil {
				return nil, err
			}
		}
		kind := map[byte]string{1: evsGitCommitKind, 2: evsGitTreeKind, 3: evsGitBlobKind}[first>>4&7]
		if kind == "" {
			return nil, errors.New("a pack entry that is no whole object")
		}
		inflated, err := zlib.NewReader(reader)
		if err != nil {
			return nil, err
		}
		content, err := io.ReadAll(inflated)
		if err != nil {
			return nil, err
		}
		objects = append(objects, templateTestObject{kind: kind, content: content})
	}
	return objects, nil
}

// Commits a tree of plain files, run.sh executable, and answers the commit.
func (self *templateTestRepository) commit(t *testing.T, files map[string]string, parents ...string) string {
	t.Helper()
	oid := self.tree(t, files)
	who, err := (&EvsGitIdent{Name: []byte("dana"), Email: []byte("dana@example.com"), TimeSeconds: 1, TimeZone: "+0000"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	commit := &EvsGitCommit{TreeOid: oid, Author: who, Committer: who, Message: []byte("work\n")}
	for _, parent := range parents {
		at, err := evsGitOidDecodeHex([]byte(parent))
		if err != nil {
			t.Fatal(err)
		}
		commit.ParentOids = append(commit.ParentOids, at)
	}
	content, err := commit.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return self.add(evsGitCommitKind, content).String()
}

// Keeps files as a tree, run.sh executable, and answers its id.
func (self *templateTestRepository) tree(t *testing.T, files map[string]string) EvsGitOid {
	t.Helper()
	below, tree := map[string]map[string]string{}, &EvsGitTree{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if directory, rest, ok := strings.Cut(name, "/"); ok {
			if below[directory] == nil {
				below[directory] = map[string]string{}
			}
			below[directory][rest] = files[name]
			continue
		}
		mode := EvsGitModeFile
		if name == "run.sh" {
			mode = EvsGitModeExecutable
		}
		tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: mode, Name: []byte(name), Oid: self.add(evsGitBlobKind, []byte(files[name]))})
	}
	for _, directory := range slices.Sorted(maps.Keys(below)) {
		tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: []byte(directory), Oid: self.tree(t, below[directory])})
	}
	content, err := tree.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return self.add(evsGitTreeKind, content)
}

// Every file of a commit by its path, and the modes that are not a plain file's.
func (self *templateTestRepository) read(t *testing.T, commit string) (map[string]string, map[string]uint32) {
	t.Helper()
	files, modes := map[string]string{}, map[string]uint32{}
	tree, _, err := EvsGitCommitGraph(self.objects[commit].content)
	if err != nil {
		t.Fatal(err)
	}
	var walk func(oid EvsGitOid, prefix string)
	walk = func(oid EvsGitOid, prefix string) {
		object, ok := self.objects[oid.String()]
		if !ok {
			t.Fatalf("the repository has no object for %q", prefix)
		}
		rows, err := EvsGitTreeRead(object.content)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			name := prefix + string(row.Name)
			if row.CanonMode == EvsGitModeDirectory {
				walk(row.Oid, name+"/")
				continue
			}
			files[name] = string(self.objects[row.Oid.String()].content)
			if row.CanonMode != EvsGitModeFile {
				modes[name] = row.CanonMode
			}
		}
	}
	walk(tree, "")
	return files, modes
}

// The repository's objects as a delivery reads them.
func (self *templateTestRepository) reader() *templateObjects {
	return &templateObjects{guest: self, settings: DefaultProgramTemplateDeliverySettings()}
}

// The files of the repository at the base commit.
func templateTestTree() map[string]string {
	return map[string]string{"run.sh": "go test ./...\n", "api/user.go": "one\ntwo\nthree\nfour\nfive\n", "api/item.go": "item\n", "web/page.ts": "page\n"}
}

// The branch a run delivers changes the run's own files and modes and nothing else, and its pack carries no file the
// run left alone.
func TestTemplateBranchHoldsTheRunsChangeAlone(t *testing.T) {
	ctx := context.Background()
	repository, files := newTemplateTestRepository(), templateTestTree()
	base := repository.commit(t, files)
	candidate := maps.Clone(files)
	candidate["api/user.go"] = "one\ntwo\nthree\nfour\nfixed\n"
	candidate["run.sh"] = "go test -race ./...\n"
	candidate["api/store/new.go"] = "new\n"
	delete(candidate, "web/page.ts")
	clientId := NewId()
	built, err := repository.reader().build(ctx, &templateCommit{branch: "ur/guardrails/20261214", base: base, files: files, candidate: candidate,
		message: "Guardrails: 3 fixes", name: "Guardrails", clientId: clientId, now: templateTestCommitted})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"api/store/new.go", "api/user.go", "run.sh", "web/page.ts"}; !slices.Equal(built.files, want) {
		t.Fatalf("the branch changes %v, want %v", built.files, want)
	}
	objects, err := templateTestUnpack(built.branch.Pack)
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range objects {
		if string(object.content) == "item\n" {
			t.Fatal("the pack carries a file the run did not change")
		}
	}
	if err := repository.KeepTemplateBranch(ctx, ProgramTemplateCheckout{}, &built.branch); err != nil {
		t.Fatal(err)
	}
	kept, modes := repository.read(t, built.branch.Head)
	if !maps.Equal(kept, candidate) || modes["run.sh"] != EvsGitModeExecutable || len(modes) != 1 {
		t.Fatalf("the branch holds %v with modes %v", kept, modes)
	}
	content := string(repository.objects[built.branch.Head].content)
	if !strings.Contains(content, "\nparent "+base+"\n") || strings.Count(content, "\nparent ") != 1 ||
		!strings.Contains(content, "committer Guardrails <"+SidecarCommitterEmail(clientId)+"> 1797206400 +0000") {
		t.Fatalf("the commit is %q", content)
	}
}

// A guest whose file is not in the base commit, or whose bytes are not the id's, gets no branch.
func TestTemplateBranchRefusesAGuestThatLies(t *testing.T) {
	ctx := context.Background()
	repository, files := newTemplateTestRepository(), templateTestTree()
	base := repository.commit(t, files)
	candidate := maps.Clone(files)
	candidate["api/user.go"] = "fixed\n"
	commit := func(files map[string]string) error {
		_, err := repository.reader().build(ctx, &templateCommit{branch: "ur/guardrails/20261214", base: base, files: files, candidate: candidate, message: "fix", name: "Guardrails", now: templateTestCommitted})
		return err
	}
	// the checks saw another text of a changed file than the base commit has
	shown := maps.Clone(files)
	shown["api/user.go"] = "one\nshown\n"
	if err := commit(shown); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("a file the base doesn't hold: %v", err)
	}
	// the base commit's bytes are another commit's
	repository.swap[base] = repository.objects[repository.commit(t, map[string]string{"run.sh": "other\n"})].content
	if err := commit(files); !errors.Is(err, ErrEvsGitObjectInvalid) {
		t.Fatalf("bytes that aren't the id's: %v", err)
	}
	delete(repository.swap, base)
	if err := commit(files); err != nil {
		t.Fatalf("the honest guest: %v", err)
	}
}

// A run takes up its open branch over a base that went on: it merges what lies elsewhere, leaves nothing of a branch
// main already holds, and gives up on a conflict.
func TestTemplateBranchTakesUpItsOpenWork(t *testing.T) {
	ctx := context.Background()
	repository, files := newTemplateTestRepository(), templateTestTree()
	fork := repository.commit(t, files)
	work := maps.Clone(files)
	work["api/user.go"] = "ONE\ntwo\nthree\nfour\nfive\n"
	delete(work, "api/item.go")
	head := repository.commit(t, work, fork)
	free := func(string) bool { return false }

	// main went on in the same file, elsewhere
	main := maps.Clone(files)
	main["api/user.go"], main["web/page.ts"] = "one\ntwo\nthree\nfour\nFIVE\n", "newer\n"
	taken, err := repository.reader().takeUp(ctx, main, fork, head, free)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"run.sh": files["run.sh"], "api/user.go": "ONE\ntwo\nthree\nfour\nFIVE\n", "web/page.ts": "newer\n"}
	if !maps.Equal(taken, want) {
		t.Fatalf("the run starts from %v, want %v", taken, want)
	}
	// main has the same fix by now
	if taken, err := repository.reader().takeUp(ctx, work, fork, head, free); err != nil || !maps.Equal(taken, work) {
		t.Fatalf("a merged branch leaves %v, %v", taken, err)
	}
	// main changed the same line another way
	main["api/user.go"] = "uno\ntwo\nthree\nfour\nfive\n"
	if _, err := repository.reader().takeUp(ctx, main, fork, head, free); !errors.Is(err, errTemplateBranchConflict) {
		t.Fatalf("a conflict: %v", err)
	}
	// the branch touches a check's own file
	if _, err := repository.reader().takeUp(ctx, files, fork, head, func(name string) bool { return name == "api/user.go" }); !errors.Is(err, errTemplateBranchConflict) {
		t.Fatalf("a controlled file: %v", err)
	}
}

// Two runs nobody answered: the second push carries both commits, each object the host lacks once, and only moves on.
func TestTemplateBranchCarriesWhatTheHostLacks(t *testing.T) {
	ctx := context.Background()
	repository, files := newTemplateTestRepository(), templateTestTree()
	base := repository.commit(t, files)
	first := maps.Clone(files)
	first["api/user.go"] = "first\n"
	built, err := repository.reader().build(ctx, &templateCommit{branch: "ur/guardrails/20261214", base: base, files: files, candidate: first, message: "one", name: "Guardrails", now: templateTestCommitted})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.KeepTemplateBranch(ctx, ProgramTemplateCheckout{}, &built.branch); err != nil {
		t.Fatal(err)
	}
	second := maps.Clone(first)
	second["web/page.ts"] = "second\n"
	again, err := repository.reader().build(ctx, &templateCommit{branch: "ur/guardrails/20261214", old: built.branch.Head, unpushed: built.commits,
		base: base, files: files, candidate: second, contained: true, message: "two", name: "Guardrails", now: templateTestCommitted})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{built.branch.Head, again.branch.Head}; !slices.Equal(again.commits, want) || again.branch.Old != built.branch.Head {
		t.Fatalf("the branch's commits are %v from %q, want %v", again.commits, again.branch.Old, want)
	}
	// the host has the default branch alone
	host := newTemplateTestRepository()
	host.commit(t, files)
	branch := again.branch
	branch.Old = ""
	if err := host.KeepTemplateBranch(ctx, ProgramTemplateCheckout{}, &branch); err != nil {
		t.Fatal(err)
	}
	if held, _ := host.read(t, again.branch.Head); !maps.Equal(held, second) {
		t.Fatalf("the host holds %v", held)
	}
	if held, _ := host.read(t, built.branch.Head); !maps.Equal(held, first) {
		t.Fatalf("the host's earlier commit holds %v", held)
	}
	if _, err := repository.reader().build(ctx, &templateCommit{branch: "ur/guardrails/20261214", old: built.branch.Head, unpushed: []string{base},
		base: base, files: files, candidate: second, contained: true, message: "two", name: "Guardrails", now: templateTestCommitted}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("commits that don't end at the branch's head: %v", err)
	}
}

// A suppression that the branch only moved, and the default branch has dropped since, doesn't come back with the branch.
// One the branch's own run was allowed stays.
func TestTemplateBranchBringsNoDroppedSuppressionBack(t *testing.T) {
	ctx := context.Background()
	repository := newTemplateTestRepository()
	free := func(string) bool { return false }
	const quiet = "\tclose(file) //nolint:errcheck\n"
	lines := "a\nb\nc\nd\ne\nf\ng\nh\n"
	files := map[string]string{"api/user.go": quiet + lines}
	fork := repository.commit(t, files)
	moved := repository.commit(t, map[string]string{"api/user.go": lines + quiet}, fork)
	if taken, err := repository.reader().takeUp(ctx, files, fork, moved, free); err != nil || taken["api/user.go"] != lines+quiet {
		t.Fatalf("a moved suppression leaves %v, %v", taken, err)
	}
	if taken, err := repository.reader().takeUp(ctx, map[string]string{"api/user.go": lines}, fork, moved, free); !errors.Is(err, errTemplateBranchConflict) {
		t.Fatalf("a dropped suppression came back in %v, %v", taken, err)
	}
	added := repository.commit(t, map[string]string{"api/user.go": quiet + lines + "\topen(file) //nolint:errcheck\n"}, fork)
	if taken, err := repository.reader().takeUp(ctx, map[string]string{"api/user.go": lines}, fork, added, free); err != nil || taken["api/user.go"] != lines+"\topen(file) //nolint:errcheck\n" {
		t.Fatalf("the branch's own suppression leaves %v, %v", taken, err)
	}
}
