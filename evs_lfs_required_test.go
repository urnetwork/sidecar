//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// R(c) on real git repositories (EVS2-M10-26): nested .gitattributes, a later pattern overriding an earlier one, a
// pointer outside filter=lfs and a non-pointer under it, a .gitattributes-only commit bringing a stored pointer under
// filter=lfs (FS-73's clause), a tag peeled to its commit, the repository's own info/attributes not counting, a
// rename needing nothing, a 100,000-path tree's diff judging only the changed paths, git-lfs's pointer spec, and the
// same answers from git 2.34 where UR_TEST_GIT_2_34 names one.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A bare repository commits are written into by fast-import, each commit's tree exactly its files.
type evsTestLfsRepo struct {
	t       *testing.T
	git     *EvsGitRunner
	dir     string
	commits int
}

// A new bare repository on the system git.
func newEvsTestLfsRepo(t *testing.T) *evsTestLfsRepo {
	git := evsTestGitRunner(t)
	dir := filepath.Join(t.TempDir(), "repo.git")
	if _, err := git.Run(context.Background(), "", "init", "-q", "--bare", dir); err != nil {
		t.Fatal(err)
	}
	return &evsTestLfsRepo{t: t, git: git, dir: dir}
}

// A commit whose tree is exactly files, path to content; a content of "@<n>" is mode 120000, a symlink to n.
func (self *evsTestLfsRepo) commit(files map[string]string) EvsGitOid {
	self.t.Helper()
	self.commits += 1
	branch := fmt.Sprintf("refs/heads/c%d", self.commits)
	stream := &bytes.Buffer{}
	fmt.Fprintf(stream, "commit %s\ncommitter T <t@x.example> 1700000000 +0000\ndata 1\nc\ndeleteall\n", branch)
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		content := files[path]
		mode := "100644"
		if target, isLink := strings.CutPrefix(content, "@"); isLink {
			mode, content = "120000", target
		}
		fmt.Fprintf(stream, "M %s inline %s\ndata %d\n%s\n", mode, path, len(content), content)
	}
	self.fastImport(stream)
	return self.revParse(branch)
}

// Runs fast-import over stream.
func (self *evsTestLfsRepo) fastImport(stream *bytes.Buffer) {
	self.t.Helper()
	if _, err := self.git.RunWith(context.Background(), &EvsGitRunArgs{Dir: self.dir, Args: []string{"fast-import", "--quiet"}, Input: stream}); err != nil {
		self.t.Fatal(err)
	}
}

// The oid a name resolves to.
func (self *evsTestLfsRepo) revParse(name string) EvsGitOid {
	self.t.Helper()
	out, err := self.git.Run(context.Background(), self.dir, "rev-parse", "--verify", name)
	if err != nil {
		self.t.Fatal(err)
	}
	oid, err := evsGitOidDecodeHex(bytes.TrimSpace(out))
	if err != nil {
		self.t.Fatal(err)
	}
	return oid
}

// The repository as R reads it.
func (self *evsTestLfsRepo) lfs() *EvsLfsGitRepo {
	return &EvsLfsGitRepo{Git: self.git, Dir: self.dir, Settings: DefaultEvsSettings()}
}

// A canonical v1 pointer to content named by n.
func evsTestLfsPointer(n int) string {
	return fmt.Sprintf("version %s\noid sha256:%064x\nsize %d\n", evsLfsPointerVersions[0], n, 1000+n)
}

// The oid evsTestLfsPointer(n) names.
func evsTestLfsOid(n int) EvsLfsOid {
	oid, err := EvsLfsOidDecodeHex(fmt.Sprintf("%064x", n))
	if err != nil {
		panic(err)
	}
	return oid
}

// The oids and paths of requirements, as "<n>@<path>" in oid order, for comparing.
func evsTestLfsNames(required []*EvsLfsRequirement) []string {
	names := []string{}
	for _, requirement := range required {
		names = append(names, fmt.Sprintf("%s@%s", strings.TrimLeft(requirement.Oid.String(), "0"), requirement.Path))
	}
	return names
}

// Fails unless R(c) is want.
func evsTestLfsExpect(t *testing.T, required []*EvsLfsRequirement, err error, want ...string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if got := evsTestLfsNames(required); !slices.Equal(got, want) {
		t.Fatalf("required %q, want %q", got, want)
	}
}

// Attributes nest by directory: a deeper .gitattributes overrides the root's for its subtree, and a directory without
// one takes its parent's.
func TestEvsLfsRequiredNestedAttributes(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	c := repo.commit(map[string]string{
		".gitattributes":            "*.bin filter=lfs diff=lfs merge=lfs -text\n",
		"a.bin":                     evsTestLfsPointer(1),
		"plain/b.bin":               evsTestLfsPointer(2),
		"off/.gitattributes":        "*.bin -filter\n",
		"off/c.bin":                 evsTestLfsPointer(3),
		"off/on/.gitattributes":     "d.bin filter=lfs\n",
		"off/on/d.bin":              evsTestLfsPointer(4),
		"off/on/e.bin":              evsTestLfsPointer(5),
		"other/.gitattributes":      "*.bin filter=other\n",
		"other/f.bin":               evsTestLfsPointer(6),
		"deep/er/still/g.bin":       evsTestLfsPointer(7),
		"deep/er/still/notbin.data": evsTestLfsPointer(8),
	})
	required, err := EvsLfsRequired(context.Background(), repo.lfs(), c)
	evsTestLfsExpect(t, required, err, "1@a.bin", "2@plain/b.bin", "4@off/on/d.bin", "7@deep/er/still/g.bin")
}

// Within one file a later line overrides an earlier one for the paths both match.
func TestEvsLfsRequiredLaterPatternOverrides(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	c := repo.commit(map[string]string{
		".gitattributes": "*.bin filter=lfs\nskip.bin -filter\n*.dat -filter\nkeep.dat filter=lfs\nunset.bin !filter\n",
		"a.bin":          evsTestLfsPointer(1),
		"skip.bin":       evsTestLfsPointer(2),
		"x.dat":          evsTestLfsPointer(3),
		"keep.dat":       evsTestLfsPointer(4),
		"unset.bin":      evsTestLfsPointer(5),
	})
	required, err := EvsLfsRequired(context.Background(), repo.lfs(), c)
	evsTestLfsExpect(t, required, err, "1@a.bin", "4@keep.dat")
}

// A stored pointer under no filter=lfs requires nothing, a filter=lfs blob that is no pointer requires nothing and
// is no error, and neither does a symlink whose target reads as a pointer, nor an empty file.
func TestEvsLfsRequiredOnlyPointersUnderFilter(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	c := repo.commit(map[string]string{
		".gitattributes": "*.bin filter=lfs\n",
		"plain.txt":      evsTestLfsPointer(1),
		"text.bin":       "just bytes, not a pointer\n",
		"large.bin":      strings.Repeat("x", 4096),
		"empty.bin":      "",
		"link.bin":       "@" + evsTestLfsPointer(2),
		"real.bin":       evsTestLfsPointer(3),
	})
	required, err := EvsLfsRequired(context.Background(), repo.lfs(), c)
	evsTestLfsExpect(t, required, err, "3@real.bin")
}

// FS-73's clause: a commit that changes only .gitattributes brings a stored pointer under filter=lfs, so the diff
// takes both trees whole and the unchanged pointer is required; the reverse requires nothing new.
func TestEvsLfsRequiredDiffAttributesOnlyCommit(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	files := map[string]string{"data.dat": evsTestLfsPointer(1), "other.dat": evsTestLfsPointer(2)}
	before := repo.commit(files)
	files[".gitattributes"] = "data.dat filter=lfs\n"
	after := repo.commit(files)
	required, err := EvsLfsRequiredDiff(context.Background(), repo.lfs(), &before, after)
	evsTestLfsExpect(t, required, err, "1@data.dat")
	required, err = EvsLfsRequiredDiff(context.Background(), repo.lfs(), &after, before)
	evsTestLfsExpect(t, required, err)
	// a nested .gitattributes alone does the same
	files["sub/.gitattributes"] = "*.dat filter=lfs\n"
	files["sub/x.dat"] = evsTestLfsPointer(3)
	nested := repo.commit(files)
	files["sub/.gitattributes"] = "*.dat -filter\n"
	turnedOff := repo.commit(files)
	required, err = EvsLfsRequiredDiff(context.Background(), repo.lfs(), &turnedOff, nested)
	evsTestLfsExpect(t, required, err, "3@sub/x.dat")
}

// An annotated tag requires what the commit it peels to requires, and a diff from no old tip is R(new) whole.
func TestEvsLfsRequiredTagPeeled(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	c := repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "a.bin": evsTestLfsPointer(1)})
	stream := &bytes.Buffer{}
	fmt.Fprintf(stream, "tag v1\nfrom %s\ntagger T <t@x.example> 1700000000 +0000\ndata 1\nt\n", c)
	repo.fastImport(stream)
	// a tag of the tag, once the first is a ref
	stream.Reset()
	fmt.Fprintf(stream, "tag v2\nfrom refs/tags/v1\ntagger T <t@x.example> 1700000000 +0000\ndata 1\nt\n")
	repo.fastImport(stream)
	for _, name := range []string{"refs/tags/v1", "refs/tags/v2"} {
		tag := repo.revParse(name)
		if tag == c {
			t.Fatalf("%s is no annotated tag", name)
		}
		required, err := EvsLfsRequired(context.Background(), repo.lfs(), tag)
		evsTestLfsExpect(t, required, err, "1@a.bin")
		required, err = EvsLfsRequiredDiff(context.Background(), repo.lfs(), nil, tag)
		evsTestLfsExpect(t, required, err, "1@a.bin")
	}
}

// The bare repository's info/attributes and a system attributes file do not count: attributes come from the tree.
func TestEvsLfsRequiredIgnoresRepositoryAttributes(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	c := repo.commit(map[string]string{".gitattributes": "kept.bin filter=lfs\n", "kept.bin": evsTestLfsPointer(1), "loose.bin": evsTestLfsPointer(2)})
	if err := os.MkdirAll(filepath.Join(repo.dir, "info"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo.dir, "info", "attributes"), []byte("loose.bin filter=lfs\nkept.bin -filter\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	required, err := EvsLfsRequired(context.Background(), repo.lfs(), c)
	evsTestLfsExpect(t, required, err, "1@kept.bin")
	// nothing is left behind in the repository
	entries, err := os.ReadDir(repo.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "ur-lfs-") {
			t.Fatalf("scratch %s left in the repository", entry.Name())
		}
	}
}

// A pointer moved to another path requires nothing new, one copied requires its object (the superset the header
// names), and a pointer changed in place requires its new object alone.
func TestEvsLfsRequiredDiffRenameAndChange(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	attributes := "*.bin filter=lfs\n"
	before := repo.commit(map[string]string{".gitattributes": attributes, "a.bin": evsTestLfsPointer(1), "b.bin": evsTestLfsPointer(2)})
	moved := repo.commit(map[string]string{".gitattributes": attributes, "dir/moved.bin": evsTestLfsPointer(1), "b.bin": evsTestLfsPointer(2)})
	required, err := EvsLfsRequiredDiff(context.Background(), repo.lfs(), &before, moved)
	evsTestLfsExpect(t, required, err)
	changed := repo.commit(map[string]string{".gitattributes": attributes, "a.bin": evsTestLfsPointer(1), "b.bin": evsTestLfsPointer(3)})
	required, err = EvsLfsRequiredDiff(context.Background(), repo.lfs(), &before, changed)
	evsTestLfsExpect(t, required, err, "3@b.bin")
	copied := repo.commit(map[string]string{".gitattributes": attributes, "a.bin": evsTestLfsPointer(1), "b.bin": evsTestLfsPointer(2), "c.bin": evsTestLfsPointer(1)})
	required, err = EvsLfsRequiredDiff(context.Background(), repo.lfs(), &before, copied)
	evsTestLfsExpect(t, required, err, "1@c.bin")
	required, err = EvsLfsRequiredDiff(context.Background(), repo.lfs(), &before, before)
	evsTestLfsExpect(t, required, err)
}

// A 100,000-path tree's diff asks attributes of, and reads, only the paths that changed, and finds what they need.
func TestEvsLfsRequiredDiffJudgesOnlyChangedPaths(t *testing.T) {
	repo := newEvsTestLfsRepo(t)
	const pathCount = 100000
	stream := &bytes.Buffer{}
	pointer := evsTestLfsPointer(1)
	fmt.Fprintf(stream, "blob\nmark :1\ndata %d\n%s\n", len(pointer), pointer)
	fmt.Fprintf(stream, "commit refs/heads/big\nmark :2\ncommitter T <t@x.example> 1700000000 +0000\ndata 1\nc\n")
	fmt.Fprintf(stream, "M 100644 inline .gitattributes\ndata 17\n*.bin filter=lfs\n\n")
	for i := 0; i < pathCount; i += 1 {
		fmt.Fprintf(stream, "M 100644 :1 d%03d/e%03d/f%d.bin\n", i%100, (i/100)%100, i)
	}
	fmt.Fprintf(stream, "commit refs/heads/next\ncommitter T <t@x.example> 1700000001 +0000\ndata 1\nn\nfrom :2\n")
	added, changed := evsTestLfsPointer(2), evsTestLfsPointer(3)
	fmt.Fprintf(stream, "M 100644 inline d007/e000/new.bin\ndata %d\n%s\n", len(added), added)
	fmt.Fprintf(stream, "M 100644 inline d042/e000/f42.bin\ndata %d\n%s\n", len(changed), changed)
	fmt.Fprintf(stream, "D d099/e000/f99.bin\n")
	repo.fastImport(stream)
	old, new := repo.revParse("refs/heads/big"), repo.revParse("refs/heads/next")
	judged := []string{}
	lfs := repo.lfs()
	lfs.judged = func(path string) { judged = append(judged, path) }
	required, err := EvsLfsRequiredDiff(context.Background(), lfs, &old, new)
	evsTestLfsExpect(t, required, err, "2@d007/e000/new.bin", "3@d042/e000/f42.bin")
	slices.Sort(judged)
	want := []string{"d007/e000/new.bin", "d042/e000/f42.bin", "d042/e000/f42.bin", "d099/e000/f99.bin"}
	if !slices.Equal(judged, want) {
		t.Fatalf("judged %q, want %q", judged, want)
	}
}

// git-lfs's pointer spec: the canonical form and the pre-release version pass, as do extensions in order; anything
// else is no pointer.
func TestEvsLfsParsePointer(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	// the spec's version strings, from the parser's own list
	v1, prerelease := "version "+evsLfsPointerVersions[0], "version "+evsLfsPointerVersions[1]
	v2 := strings.TrimSuffix(v1, "1") + "2"
	canonical := v1 + "\noid sha256:" + hex + "\nsize 12345\n"
	oid := "\noid sha256:" + hex
	cases := []struct {
		data string
		ok   bool
	}{
		{data: canonical, ok: true},
		{data: prerelease + oid + "\nsize 0\n", ok: true},
		{data: "version " + evsLfsPointerVersions[2] + oid + "\nsize 1\n", ok: true},
		{data: v1 + "\next-0-foo sha256:" + hex + "\next-1-bar sha256:" + hex + oid + "\nsize 1\n", ok: true},
		// as an editor, a script or another system's line ends leave one
		{data: v1 + "\next-1-bar sha256:" + hex + "\next-0-foo sha256:" + hex + oid + "\nsize 1\n", ok: true},
		{data: v1 + oid + "\next-0-Foo_1.x sha256:" + hex + "\nsize 1\n", ok: true},
		{data: strings.TrimSuffix(canonical, "\n"), ok: true},
		{data: strings.ReplaceAll(canonical, "\n", "\r\n"), ok: true},
		{data: " \t" + strings.ReplaceAll(canonical, "\n", "\n\n") + " \t\n", ok: true},
		{data: v1 + oid + "\nsize +5\n", ok: true},
		{data: v1 + oid + "\nsize 05\n", ok: true},
		{data: strings.Replace(canonical, hex, strings.ToUpper(hex), 1), ok: false},
		{data: v2 + oid + "\nsize 1\n", ok: false},
		{data: v1 + " " + oid + "\nsize 1\n", ok: false},
		{data: v1 + "\noid sha1:" + hex[:40] + "\nsize 1\n", ok: false},
		{data: v1 + "\noid sha256:" + hex[:62] + "\nsize 1\n", ok: false},
		{data: v1 + oid + "ab\nsize 1\n", ok: false},
		{data: v1 + oid + "\n", ok: false},
		{data: v1 + oid + "\nsize -1\n", ok: false},
		{data: v1 + oid + "\nsize 1x\n", ok: false},
		{data: v1 + oid + "\nsize 1\nextra 1\n", ok: false},
		{data: v1 + oid + "\nsize 1\next-0-foo sha256:" + hex + "\n", ok: false},
		{data: v1 + oid + "\n \nsize 1\n", ok: false},
		{data: v1 + "\nsize 1" + oid + "\n", ok: false},
		{data: "oid sha256:" + hex + "\n" + v1 + "\nsize 1\n", ok: false},
		{data: v1 + "\next-0-foo sha256:" + hex + "\next-0-bar sha256:" + hex + oid + "\nsize 1\n", ok: false},
		{data: v1 + "\next-0-foo sha1:" + hex[:40] + oid + "\nsize 1\n", ok: false},
		{data: v1 + "\next-10-foo sha256:" + hex + oid + "\nsize 1\n", ok: false},
		{data: canonical + strings.Repeat(" ", 1024), ok: false},
		{data: "", ok: false},
	}
	stock, stockErr := exec.LookPath("git-lfs")
	for i, c := range cases {
		pointer, ok := EvsLfsParsePointer([]byte(c.data), 1024)
		if ok != c.ok {
			t.Errorf("case %d: parsed %v, want %v", i, ok, c.ok)
		}
		if ok && pointer.Oid.String() != hex || ok && i == 0 && pointer.Size != 12345 {
			t.Errorf("case %d read as %+v", i, pointer)
		}
		// this host's own git-lfs says the same of each it is given whole
		if stockErr != nil || c.data == "" || 1024 <= len(c.data) {
			continue
		}
		file := filepath.Join(t.TempDir(), "pointer")
		if err := os.WriteFile(file, []byte(c.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command(stock, "pointer", "--check", "--file="+file).Run(); (err == nil) != c.ok {
			t.Errorf("case %d: git-lfs answers %v, want %v", i, err, c.ok)
		}
	}
	// the bound: a pointer padded to 1,024 bytes is no pointer, one byte less still parses if its form holds
	if _, ok := EvsLfsParsePointer([]byte(canonical), int64(len(canonical))); ok {
		t.Error("a pointer at the bound parsed")
	}
	if _, ok := EvsLfsParsePointer([]byte(canonical), int64(len(canonical)+1)); !ok {
		t.Error("a pointer under the bound did not parse")
	}
}

// git 2.34, §22.9's matrix floor, answers as this host's git does, where UR_TEST_GIT_2_34 names its absolute path.
func TestEvsLfsRequiredMatchesGitFloor(t *testing.T) {
	floorPath := os.Getenv("UR_TEST_GIT_2_34")
	if floorPath == "" {
		t.Skip("UR_TEST_GIT_2_34 names no git 2.34")
	}
	repo := newEvsTestLfsRepo(t)
	before := repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\nsub/** -filter\n", "a.bin": evsTestLfsPointer(1), "sub/b.bin": evsTestLfsPointer(2)})
	after := repo.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "a.bin": evsTestLfsPointer(1), "sub/b.bin": evsTestLfsPointer(2), "c.bin": evsTestLfsPointer(3)})
	floor, err := NewEvsGitRunner(context.Background(), floorPath, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, git := range []*EvsGitRunner{repo.git, floor} {
		lfs := &EvsLfsGitRepo{Git: git, Dir: repo.dir, Settings: DefaultEvsSettings()}
		required, err := EvsLfsRequired(context.Background(), lfs, after)
		evsTestLfsExpect(t, required, err, "1@a.bin", "2@sub/b.bin", "3@c.bin")
		required, err = EvsLfsRequiredDiff(context.Background(), lfs, &before, after)
		evsTestLfsExpect(t, required, err, "2@sub/b.bin", "3@c.bin")
	}
}

// A stash's tip requires the objects of the index and of the untracked files it keeps, beside its own tree's: an object
// staged and then dropped from the working tree, and an untracked file that is a pointer by the stash's own attributes.
// So does the diff to it, as the tip check reads a push of one; a plain merge requires its own tree's alone.
func TestEvsLfsRequiredOfAStash(t *testing.T) {
	test := newEvsTestLfsRepo(t)
	ctx := context.Background()
	const attributes = "*.bin filter=lfs\n"
	base := test.commit(map[string]string{".gitattributes": attributes, "base.bin": evsTestLfsPointer(1)})
	tree := func(files map[string]string) string {
		return test.commit(files).String() + "^{tree}"
	}
	commitTree := func(tree string, parents ...EvsGitOid) EvsGitOid {
		t.Helper()
		args := []string{"-c", "user.name=T", "-c", "user.email=t@x.example", "commit-tree", tree, "-m", "c"}
		for _, parent := range parents {
			args = append(args, "-p", parent.String())
		}
		out, err := test.git.Run(ctx, test.dir, args...)
		if err != nil {
			t.Fatal(err)
		}
		oid, err := evsGitOidDecodeHex(bytes.TrimSpace(out))
		if err != nil {
			t.Fatal(err)
		}
		return oid
	}
	worktree := tree(map[string]string{".gitattributes": attributes, "base.bin": evsTestLfsPointer(2)})
	index := commitTree(tree(map[string]string{".gitattributes": attributes, "base.bin": evsTestLfsPointer(3)}), base)
	untracked := commitTree(tree(map[string]string{"new.bin": evsTestLfsPointer(4), "plain.txt": evsTestLfsPointer(5)}))
	otherLine := commitTree(tree(map[string]string{".gitattributes": attributes, "base.bin": evsTestLfsPointer(6)}), index)
	for _, c := range []struct {
		what string
		tip  EvsGitOid
		want []int
	}{
		{what: "a stash", tip: commitTree(worktree, base, index), want: []int{2, 3}},
		{what: "a stash with untracked files", tip: commitTree(worktree, base, index, untracked), want: []int{2, 3, 4}},
		{what: "a merge of a longer line", tip: commitTree(worktree, base, otherLine), want: []int{2}},
		{what: "a merge of three lines", tip: commitTree(worktree, base, index, otherLine), want: []int{2}},
	} {
		want := []EvsLfsOid{}
		for _, n := range c.want {
			want = append(want, evsTestLfsOid(n))
		}
		oidsOf := func(requirements []*EvsLfsRequirement) []EvsLfsOid {
			oids := []EvsLfsOid{}
			for _, requirement := range requirements {
				oids = append(oids, requirement.Oid)
			}
			return oids
		}
		whole, err := EvsLfsRequired(ctx, test.lfs(), c.tip)
		if err != nil || !slices.Equal(oidsOf(whole), want) {
			t.Errorf("%s requires %v, %v, want %v", c.what, oidsOf(whole), err, want)
		}
		diff, err := EvsLfsRequiredDiff(ctx, test.lfs(), &base, c.tip)
		if err != nil || !slices.Equal(oidsOf(diff), want) {
			t.Errorf("%s requires past its first parent %v, %v, want %v", c.what, oidsOf(diff), err, want)
		}
		among, err := evsLfsRequiredBy(ctx, test.lfs(), nil, []EvsGitOid{c.tip})
		if got := slices.SortedFunc(maps.Keys(among), func(a EvsLfsOid, b EvsLfsOid) int { return bytes.Compare(a[:], b[:]) }); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s requires among a window's commits %v, %v, want %v", c.what, got, err, want)
		}
	}
}

// Many commits' requirements read together are the union of each one's own, whether a commit is judged by its diff to a
// parent among them or whole, tips too; a commit the repository does not hold fails the read.
func TestEvsLfsRequiredByManyCommits(t *testing.T) {
	test := newEvsTestLfsRepo(t)
	ctx := context.Background()
	stream := &bytes.Buffer{}
	step := func(files map[string]string) {
		fmt.Fprintf(stream, "commit refs/heads/line\ncommitter T <t@x.example> 1700000000 +0000\ndata 1\nc\ndeleteall\n")
		for _, path := range slices.Sorted(maps.Keys(files)) {
			fmt.Fprintf(stream, "M 100644 inline %s\ndata %d\n%s\n", path, len(files[path]), files[path])
		}
	}
	const attributes = "*.bin filter=lfs\n"
	step(map[string]string{".gitattributes": attributes, "a.bin": evsTestLfsPointer(1)})
	step(map[string]string{".gitattributes": attributes, "a.bin": evsTestLfsPointer(2), "c.dat": evsTestLfsPointer(3)})
	// the attributes change, so an unchanged file is a pointer now
	step(map[string]string{".gitattributes": attributes + "*.dat filter=lfs\n", "a.bin": evsTestLfsPointer(2), "c.dat": evsTestLfsPointer(3)})
	step(map[string]string{".gitattributes": attributes, "d.bin": evsTestLfsPointer(4)})
	test.fastImport(stream)
	line := []EvsGitOid{}
	for _, name := range []string{"line~3", "line~2", "line~1", "line"} {
		line = append(line, test.revParse(name))
	}
	for _, c := range []struct {
		tips    []EvsGitOid
		commits []EvsGitOid
	}{
		{commits: line},
		{commits: line[1:3]},
		{commits: []EvsGitOid{line[0], line[2]}},
		{tips: line[3:], commits: line[:2]},
		{tips: line[3:], commits: line},
	} {
		want := map[EvsLfsOid]bool{}
		for _, commit := range append(slices.Clone(c.tips), c.commits...) {
			required, err := EvsLfsRequired(ctx, test.lfs(), commit)
			if err != nil {
				t.Fatal(err)
			}
			for _, requirement := range required {
				want[requirement.Oid] = true
			}
		}
		if got, err := evsLfsRequiredBy(ctx, test.lfs(), c.tips, c.commits); err != nil || !maps.Equal(got, want) {
			t.Errorf("tips %v and commits %v require %v, %v, want %v", c.tips, c.commits, got, err, want)
		}
	}
	if _, err := evsLfsRequiredBy(ctx, test.lfs(), nil, []EvsGitOid{{1}}); err == nil {
		t.Error("a commit the repository does not hold was read")
	}
}
